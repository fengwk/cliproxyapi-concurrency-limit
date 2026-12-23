package plugin

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Pool names carried by a lease. A released slot always returns to the pool it
// was taken from.
const (
	poolAdmission = "admission"
	poolSticky    = "sticky"
)

const (
	maxWarmEntries = 100000
	// completedTTL bounds how long a finished RequestID stays known. A host
	// that reuses one RequestID across several websocket turns (after the
	// lifecycle already completed) must not be limited on those later turns:
	// its completion is already spent, so a lease taken there would never be
	// released. Tombstoned requests are allowed without taking a lease.
	completedTTL        = 10 * time.Minute
	maxCompletedEntries = 100000
)

// lease is one in-flight slot held by a request on one credential.
type lease struct {
	authID     string
	pool       string
	sessionKey string
	acquiredAt time.Time
}

// warmEntry binds one session key to the credential that last served it.
type warmEntry struct {
	authID      string
	lastSuccess time.Time
}

// counts is the in-use slot tally for one credential.
type counts struct {
	admission int
	sticky    int
}

type staleLease struct {
	requestID string
	authID    string
	pool      string
	age       time.Duration
}

// engine owns the live concurrency state: leases, in-use counts and the warm
// session table. Every mutation happens under mu; host callbacks run outside it.
type engine struct {
	mu        sync.Mutex
	leases    map[string]*lease
	counts    map[string]*counts
	warm      map[string]warmEntry
	completed map[string]time.Time
	now       func() time.Time
	logger    func(level, message string, fields map[string]any)
}

func newEngine(now func() time.Time, log func(level, message string, fields map[string]any)) *engine {
	if now == nil {
		now = time.Now
	}
	return &engine{
		leases:    map[string]*lease{},
		counts:    map[string]*counts{},
		warm:      map[string]warmEntry{},
		completed: map[string]time.Time{},
		now:       now,
		logger:    log,
	}
}

// admit evaluates one after-auth attempt. It returns refuse=true when no slot
// is available; the caller then emits the 429 refusal. An empty sessionID means
// the request is cold. The hot path never scans state: warm expiry and lease
// reaping belong to maintain, which the maintenance ticker drives.
func (e *engine) admit(requestID, authID, callerScope, sessionID, parentSessionID string, lim Limits, warmWindow time.Duration) (refuse bool) {
	now := e.now()
	e.mu.Lock()

	if e.isCompletedLocked(requestID, now) {
		// The lifecycle for this RequestID already finished. Completion will
		// not fire again, so a lease taken here would leak until reaped.
		e.mu.Unlock()
		return false
	}

	sessionKey := ""
	if sessionID != "" {
		sessionKey = callerScope + "\x00" + sessionID
	}

	if existing, ok := e.leases[requestID]; ok {
		if existing.authID == authID {
			// The host re-entered after-auth for the same credential and
			// request: the already held slot stays valid.
			e.mu.Unlock()
			return false
		}
		// A retry moved to a different credential: release the old slot first.
		e.releaseLocked(requestID)
	}

	warm := false
	if sessionID != "" {
		warm = e.isWarmLocked(sessionKey, authID, now, warmWindow)
		if !warm && parentSessionID != "" && parentSessionID != sessionID {
			parentKey := callerScope + "\x00" + parentSessionID
			warm = e.isWarmLocked(parentKey, authID, now, warmWindow)
		}
	}

	c := e.counts[authID]
	if c == nil {
		c = &counts{}
		e.counts[authID] = c
	}

	pool := ""
	if warm {
		if lim.Sticky > 0 && c.sticky < lim.Sticky {
			pool = poolSticky
			c.sticky++
		} else if c.admission < lim.Admission {
			pool = poolAdmission
			c.admission++
		}
	} else if c.admission < lim.Admission {
		pool = poolAdmission
		c.admission++
	}
	if pool == "" {
		if c.admission == 0 && c.sticky == 0 {
			delete(e.counts, authID)
		}
		e.mu.Unlock()
		return true
	}

	e.leases[requestID] = &lease{
		authID:     authID,
		pool:       pool,
		sessionKey: sessionKey,
		acquiredAt: now,
	}
	e.mu.Unlock()
	return false
}

// complete releases the lease owned by requestID. Unknown and duplicate
// completions are no-ops for counts. A successful request with a session
// identity also upserts the warm binding; failed, canceled and rejected
// requests never write. Releasing a lease leaves a short-lived tombstone so an
// after-auth racing with completion cannot take a lease nobody would release.
// Requests without a lease (unlimited credentials) store nothing.
func (e *engine) complete(requestID string, succeeded bool) {
	now := e.now()
	e.mu.Lock()
	entry, ok := e.leases[requestID]
	if !ok {
		e.mu.Unlock()
		return
	}
	e.releaseLocked(requestID)
	e.rememberCompletedLocked(requestID, now)
	if !succeeded || entry.sessionKey == "" {
		e.mu.Unlock()
		return
	}
	if _, exists := e.warm[entry.sessionKey]; !exists {
		e.makeWarmRoomLocked()
	}
	e.warm[entry.sessionKey] = warmEntry{authID: entry.authID, lastSuccess: now}
	e.mu.Unlock()
}

// isCompletedLocked reports whether requestID finished recently. Expired
// entries are dropped lazily on lookup; the ticker sweeps the rest.
func (e *engine) isCompletedLocked(requestID string, now time.Time) bool {
	at, ok := e.completed[requestID]
	if !ok {
		return false
	}
	if now.Sub(at) >= completedTTL {
		delete(e.completed, requestID)
		return false
	}
	return true
}

// rememberCompletedLocked records one finished RequestID. The table is bounded:
// when full it evicts an arbitrary entry in O(1) and leaves the real sweep to
// maintain.
func (e *engine) rememberCompletedLocked(requestID string, now time.Time) {
	if requestID == "" {
		return
	}
	if _, exists := e.completed[requestID]; !exists && len(e.completed) >= maxCompletedEntries {
		for key := range e.completed {
			delete(e.completed, key)
			break
		}
	}
	e.completed[requestID] = now
}

func (e *engine) cleanupCompletedLocked(now time.Time) {
	for key, at := range e.completed {
		if now.Sub(at) >= completedTTL {
			delete(e.completed, key)
		}
	}
}

// releaseRequest drops any lease held by requestID. It is used when the
// selected credential has become unlimited so the plugin stops tracking it.
func (e *engine) releaseRequest(requestID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.releaseLocked(requestID)
}

func (e *engine) releaseLocked(requestID string) {
	entry, ok := e.leases[requestID]
	if !ok {
		return
	}
	delete(e.leases, requestID)
	c := e.counts[entry.authID]
	if c == nil {
		return
	}
	switch entry.pool {
	case poolSticky:
		if c.sticky > 0 {
			c.sticky--
		}
	case poolAdmission:
		if c.admission > 0 {
			c.admission--
		}
	}
	if c.admission == 0 && c.sticky == 0 {
		delete(e.counts, entry.authID)
	}
}

func (e *engine) isWarmLocked(key, authID string, now time.Time, warmWindow time.Duration) bool {
	entry, ok := e.warm[key]
	if !ok || entry.authID != authID || warmWindow <= 0 {
		return false
	}
	return now.Sub(entry.lastSuccess) < warmWindow
}

func (e *engine) cleanupWarmLocked(now time.Time, warmWindow time.Duration) {
	for key, entry := range e.warm {
		if warmWindow <= 0 || now.Sub(entry.lastSuccess) >= warmWindow {
			delete(e.warm, key)
		}
	}
}

// makeWarmRoomLocked makes room for one insert in O(1). Expiry happens only in
// maintain; when the table is full an arbitrary entry is evicted so the hot
// path never scans up to maxWarmEntries entries.
func (e *engine) makeWarmRoomLocked() {
	if len(e.warm) < maxWarmEntries {
		return
	}
	for key := range e.warm {
		delete(e.warm, key)
		return
	}
}

func (e *engine) reapLocked(now time.Time, maxLeaseAge time.Duration) []staleLease {
	if maxLeaseAge <= 0 {
		return nil
	}
	var reaped []staleLease
	for requestID, entry := range e.leases {
		age := now.Sub(entry.acquiredAt)
		if age <= maxLeaseAge {
			continue
		}
		reaped = append(reaped, staleLease{requestID: requestID, authID: entry.authID, pool: entry.pool, age: age})
		e.releaseLocked(requestID)
	}
	return reaped
}

// maintain runs the warm cleanup, tombstone cleanup and lease reaper for the
// given config. Only the periodic ticker calls it (plus Manager.maintain for
// tests): per-request calls never scan state.
func (e *engine) maintain(maxLeaseAge, warmWindow time.Duration) {
	now := e.now()
	e.mu.Lock()
	reaped := e.reapLocked(now, maxLeaseAge)
	e.cleanupWarmLocked(now, warmWindow)
	e.cleanupCompletedLocked(now)
	e.mu.Unlock()
	e.logReaped(reaped)
}

func (e *engine) logReaped(reaped []staleLease) {
	if len(reaped) == 0 || e.logger == nil {
		return
	}
	for _, item := range reaped {
		e.logger("warn", "concurrency-limit: reclaimed stale lease", map[string]any{
			"request_id":  item.requestID,
			"auth_id":     item.authID,
			"pool":        item.pool,
			"age_seconds": int64(item.age / time.Second),
		})
	}
}

// log forwards one structured line to the configured logger.
func (e *engine) log(level, message string, fields map[string]any) {
	if e.logger != nil {
		e.logger(level, message, fields)
	}
}

// snapshot returns a copy of the in-use slot tally keyed by auth ID.
func (e *engine) snapshot() map[string]Limits {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]Limits, len(e.counts))
	for authID, c := range e.counts {
		out[authID] = Limits{Admission: c.admission, Sticky: c.sticky}
	}
	return out
}

// stderrLog is the fallback when the host log callback is unavailable. Fields
// are rendered as sorted key=value pairs so reaper warnings stay actionable.
func stderrLog(level, message string, fields map[string]any) {
	var sb strings.Builder
	sb.WriteString("concurrency-limit: ")
	sb.WriteString(level)
	sb.WriteString(": ")
	sb.WriteString(message)
	for _, key := range sortedKeys(fields) {
		sb.WriteString(" ")
		sb.WriteString(key)
		sb.WriteString("=")
		sb.WriteString(fmt.Sprint(fields[key]))
	}
	sb.WriteString("\n")
	_, _ = os.Stderr.WriteString(sb.String())
}
