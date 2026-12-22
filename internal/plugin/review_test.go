package plugin

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// TestHotPathDoesNotScanWarmTable populates the maximum warm table and proves
// admission and completion stay O(1): expired entries are kept until the
// maintenance ticker runs, and a full table evicts exactly one entry per insert
// while accepting new warm writes.
func TestHotPathDoesNotScanWarmTable(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
warm_window: 5m
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	// Fill the warm table to its bound with already-expired entries.
	base := tm.now
	tm.m.eng.mu.Lock()
	for i := 0; i < maxWarmEntries; i++ {
		tm.m.eng.warm["scope\x00sess-"+itoa(i)] = warmEntry{authID: "codex-a", lastSuccess: base.Add(-time.Hour)}
	}
	tm.m.eng.mu.Unlock()

	// Admission must not scan or clean the table.
	for i := 0; i < 100; i++ {
		id := "r-" + itoa(i)
		if r := tm.afterAuth(afterAuthCall{RequestID: id, Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
			t.Fatalf("cold request %d refused", i)
		}
		tm.complete(id, "succeeded")
		tm.m.eng.mu.Lock()
		size := len(tm.m.eng.warm)
		tm.m.eng.mu.Unlock()
		if size != maxWarmEntries {
			t.Fatalf("warm table size changed on the request path: %d", size)
		}
	}

	// A successful warm write into a full table evicts exactly one entry.
	tm.m.eng.mu.Lock()
	_, before := tm.m.eng.warm["scope\x00fresh"]
	if before {
		tm.m.eng.mu.Unlock()
		t.Fatal("unexpected pre-existing entry")
	}
	tm.m.eng.mu.Unlock()
	meta := map[string]any{
		"selected_auth_id":     "codex-a",
		"canonical_session_id": "fresh",
		"caller_scope":         "scope",
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "warm-write", Metadata: meta}); r.Terminate {
		t.Fatal("warm-write request refused")
	}
	tm.complete("warm-write", "succeeded")
	tm.m.eng.mu.Lock()
	size := len(tm.m.eng.warm)
	_, inserted := tm.m.eng.warm["scope\x00fresh"]
	tm.m.eng.mu.Unlock()
	if !inserted {
		t.Fatal("warm binding was not written into a full table")
	}
	if size != maxWarmEntries {
		t.Fatalf("warm table size = %d after one insert, want %d (one eviction)", size, maxWarmEntries)
	}

	// Only the maintenance pass sweeps expired entries; the live binding stays.
	tm.m.maintain(tm.m.config())
	tm.m.eng.mu.Lock()
	size = len(tm.m.eng.warm)
	_, liveKept := tm.m.eng.warm["scope\x00fresh"]
	tm.m.eng.mu.Unlock()
	if size != 1 || !liveKept {
		t.Fatalf("maintain left %d warm entries (live kept=%t), want only the live binding", size, liveKept)
	}
}

// BenchmarkAfterAuthUnlimited100kWarm measures the per-request cost of an
// unconfigured (unlimited) auth against an empty and a full warm table.
func BenchmarkAfterAuthUnlimited100kWarm(b *testing.B) {
	for _, tc := range []struct {
		name string
		fill int
	}{
		{"empty", 0},
		{"100k", maxWarmEntries},
	} {
		b.Run(tc.name, func(b *testing.B) {
			host := &fakeHost{}
			m := NewManager(NewBridge(host.call))
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			m.now = func() time.Time { return now }
			m.eng.now = func() time.Time { return now }
			b.Cleanup(m.shutdown)
			payload, _ := json.Marshal(map[string]any{"config_yaml": []byte(""), "schema_version": 16})
			if _, err := m.HandleCall(pluginabi.MethodPluginRegister, payload); err != nil {
				b.Fatal(err)
			}
			for i := 0; i < tc.fill; i++ {
				m.eng.warm["s\x00"+itoa(i)] = warmEntry{authID: "a", lastSuccess: now}
			}
			req, _ := json.Marshal(afterAuthCall{RequestID: "r", Metadata: sessionMetadata("free.json", "s")})
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := m.HandleCall(pluginabi.MethodRequestInterceptAfter, req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestCompletedRequestIDIsTombstoned proves that an after-auth firing again for
// a RequestID whose lifecycle already completed is allowed without taking a
// lease: completion will not fire again, so a lease there would leak.
func TestCompletedRequestIDIsTombstoned(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	// First request: normal lease, completion releases it and tombstones the ID.
	if r := tm.afterAuth(afterAuthCall{RequestID: "ws-req", Metadata: sessionMetadata("codex-a", "sess-1")}); r.Terminate {
		t.Fatal("first turn refused")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1}) {
		t.Fatalf("first turn counts = %+v", got)
	}
	tm.complete("ws-req", "succeeded")
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Fatalf("completion left counts: %+v", got)
	}

	// Fill the credential completely so a lease attempt would be refused.
	if r := tm.afterAuth(afterAuthCall{RequestID: "holder", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("holder refused")
	}
	// A later turn reusing the completed RequestID is allowed without a lease.
	for i := 0; i < 3; i++ {
		if r := tm.afterAuth(afterAuthCall{RequestID: "ws-req", Metadata: sessionMetadata("codex-a", "sess-1")}); r.Terminate {
			t.Fatalf("reused completed request id refused on turn %d", i)
		}
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1}) {
		t.Fatalf("tombstoned request took a lease: %+v", got)
	}
	if len(tm.m.eng.completed) == 0 {
		t.Fatal("completion did not record a tombstone")
	}

	// Tombstones expire after completedTTL; the ticker sweeps them.
	tm.advance(completedTTL + time.Second)
	if !tm.m.eng.isCompletedLocked("ws-req", tm.now) {
		// isCompletedLocked drops expired entries lazily, so a second call is false.
	}
	if tm.m.eng.isCompletedLocked("ws-req", tm.now) {
		t.Fatal("tombstone did not expire")
	}
}

// TestCompletedTombstoneBounded proves the tombstone table never grows past its
// bound and still keeps the newest entry.
func TestCompletedTombstoneBounded(t *testing.T) {
	eng := newEngine(nil, nil)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	eng.now = func() time.Time { return now }
	for i := 0; i < maxCompletedEntries+500; i++ {
		eng.complete("req-"+itoa(i), false)
	}
	eng.mu.Lock()
	size := len(eng.completed)
	eng.mu.Unlock()
	if size != maxCompletedEntries {
		t.Fatalf("tombstone table size = %d, want %d", size, maxCompletedEntries)
	}
	eng.mu.Lock()
	_, newest := eng.completed["req-"+itoa(maxCompletedEntries+499)]
	eng.mu.Unlock()
	if !newest {
		t.Fatal("newest tombstone was evicted")
	}
	// The maintenance sweep drops expired tombstones.
	now = now.Add(completedTTL + time.Second)
	eng.maintain(time.Hour, time.Minute)
	eng.mu.Lock()
	size = len(eng.completed)
	eng.mu.Unlock()
	if size != 0 {
		t.Fatalf("expired tombstones not swept: %d", size)
	}
}

// TestCompletionWithoutLeaseStillTombstones proves a completion for a request
// that never held a lease (e.g. another plugin or an unlimited attempt) still
// records the tombstone without touching counts.
func TestCompletionWithoutLeaseStillTombstones(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})
	tm.complete("never-leased", "failed")
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Fatalf("completion without lease changed counts: %+v", got)
	}
	tm.m.eng.mu.Lock()
	_, ok := tm.m.eng.completed["never-leased"]
	tm.m.eng.mu.Unlock()
	if !ok {
		t.Fatal("completion without lease did not record a tombstone")
	}
}

// TestNoProviderLookupWithoutProviderConfig proves an empty providers map never
// triggers host.auth.list on the request path, even for unknown auth IDs.
func TestNoProviderLookupWithoutProviderConfig(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
default: 1
auths:
  auth-a: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "auth-a", Provider: "codex"})
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("unknown-auth", "")}); r.Terminate {
		t.Fatal("default request refused")
	}
	// The default admission limit of 1 is enforced without any provider lookup.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("unknown-auth", "")}); !r.Terminate {
		t.Fatal("default limit not enforced")
	}
	// An explicit auth override resolves locally and releases any earlier lease.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("auth-a", "")}); r.Terminate {
		t.Fatal("explicit auth override refused")
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r3", Metadata: sessionMetadata("auth-a", "")}); !r.Terminate {
		t.Fatal("explicit auth limit not enforced")
	}
	if got := tm.host.authListCalls(); got != 0 {
		t.Fatalf("host.auth.list calls = %d, want 0 when providers is empty", got)
	}
}

// TestConcurrentCacheMissWaitsForInFlightRefresh proves refreshes are
// single-flight and that a cache miss arriving during an in-flight
// host.auth.list waits for it instead of resolving the credential as unlimited
// (which would bypass provider-level limits during a startup burst).
func TestConcurrentCacheMissWaitsForInFlightRefresh(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	calls := 0
	var mu sync.Mutex
	host := &fakeHost{}
	host.setEntries(pluginapi.HostAuthFileEntry{ID: "auth-x", Provider: "codex"})
	hostCall := func(method string, payload []byte) ([]byte, error) {
		if method == pluginabi.MethodHostAuthList {
			mu.Lock()
			calls++
			mu.Unlock()
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
		return host.call(method, payload)
	}
	m := NewManager(NewBridge(hostCall))
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m.now = func() time.Time { return now }
	m.eng.now = func() time.Time { return now }
	t.Cleanup(m.shutdown)
	payload, _ := json.Marshal(map[string]any{"config_yaml": []byte("providers:\n  codex:\n    admission: 1\n"), "schema_version": 16})
	if raw, err := m.HandleCall(pluginabi.MethodPluginRegister, payload); err != nil || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("configure failed: %s %v", raw, err)
	}

	first := make(chan []byte, 1)
	go func() {
		req, _ := json.Marshal(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("auth-x", "")})
		raw, _ := m.HandleCall(pluginabi.MethodRequestInterceptAfter, req)
		first <- raw
	}()
	<-entered // the refresh is in flight

	second := make(chan []byte, 1)
	go func() {
		req, _ := json.Marshal(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("auth-x", "")})
		raw, _ := m.HandleCall(pluginabi.MethodRequestInterceptAfter, req)
		second <- raw
	}()
	select {
	case raw := <-second:
		t.Fatalf("second cache miss returned before the in-flight refresh finished: %s", raw)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	results := []string{string(<-first), string(<-second)}
	refused := 0
	for _, raw := range results {
		if strings.Contains(raw, `"TerminateScope":"credential"`) || strings.Contains(raw, `"terminate_scope":"credential"`) {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("refused = %d, want exactly 1 (provider limit admission 1 must apply to both requests): %v", refused, results)
	}
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("auth.list calls = %d, want 1 (single-flight)", got)
	}
}

// TestMaintenanceRestartsAfterShutdown proves the ticker can be restarted when a
// host re-registers the plugin after a shutdown in the same process.
func TestMaintenanceRestartsAfterShutdown(t *testing.T) {
	m := NewManager(nil)
	m.configureForTest(t, "")
	m.shutdown()
	if m.tickStop != nil {
		t.Fatal("shutdown did not clear the ticker")
	}
	m.configureForTest(t, "")
	if m.tickStop == nil {
		t.Fatal("ticker did not restart after shutdown")
	}
	m.shutdown()
	if m.tickStop != nil {
		t.Fatal("second shutdown did not clear the ticker")
	}
}

func (m *Manager) configureForTest(t *testing.T, yaml string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"config_yaml": []byte(yaml), "schema_version": 16})
	raw, err := m.HandleCall(pluginabi.MethodPluginRegister, payload)
	if err != nil || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("configure failed: %s %v", raw, err)
	}
}
