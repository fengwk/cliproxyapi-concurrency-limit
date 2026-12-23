package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	// authRefreshInterval bounds how often one unknown auth ID may trigger a
	// host.auth.list refresh.
	authRefreshInterval = 5 * time.Second
	// maintenanceInterval drives the light ticker that expires warm entries and
	// reclaims stale leases even when no traffic passes through the plugin.
	maintenanceInterval = 30 * time.Second

	metadataSelectedAuthID       = "selected_auth_id"
	metadataCanonicalSessionID   = "canonical_session_id"
	metadataParentSessionID      = "parent_session_id"
	metadataCallerScope          = "caller_scope"
	metadataCountTokensOperation = "_count_tokens_operation"
)

// interceptRequest decodes only the metadata fields this plugin needs. The
// request Body is never part of this struct, so even a host that ignores the
// omit-body capability cannot make the plugin read or buffer payload bytes.
type interceptRequest struct {
	RequestID    string
	SourceFormat string
	CallerScope  string
	Metadata     map[string]any
}

type completionRequest struct {
	RequestID string
	Outcome   string
}

// Manager owns the immutable config snapshot, the state engine, the cached
// credential metadata and every RPC method. It is safe for concurrent use.
type Manager struct {
	bridge *Bridge
	now    func() time.Time
	eng    *engine

	mu  sync.RWMutex
	cfg Config

	authMu      sync.Mutex
	inflight    chan struct{} // closed when the in-flight host.auth.list refresh finishes
	auths       map[string]pluginapi.HostAuthFileEntry
	ordered     []pluginapi.HostAuthFileEntry
	misses      map[string]time.Time // unknown auth ID -> last failed lookup
	refreshFail bool
	tickMu      sync.Mutex
	tickStop    chan struct{}
	tickWG      sync.WaitGroup
}

// NewManager returns a dispatcher whose host callbacks flow through bridge. A
// nil bridge leaves host lookups unavailable and logs on stderr.
func NewManager(bridge *Bridge) *Manager {
	var logFn func(level, message string, fields map[string]any)
	if bridge != nil {
		logFn = func(level, message string, fields map[string]any) {
			if err := bridge.Log(level, message, fields); err != nil {
				stderrLog(level, message, fields)
			}
		}
	} else {
		logFn = stderrLog
	}
	m := &Manager{
		bridge: bridge,
		now:    time.Now,
		auths:  map[string]pluginapi.HostAuthFileEntry{},
		misses: map[string]time.Time{},
	}
	m.eng = newEngine(m.now, logFn)
	m.cfg = defaultConfig()
	return m
}

func (m *Manager) config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Manager) setConfig(cfg Config) {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
}

// HandleCall dispatches one host RPC method and returns the response envelope.
// Panics never escape: request interception fails open with an empty response
// and every other method answers with a plugin_error envelope.
func (m *Manager) HandleCall(method string, request []byte) (resp []byte, err error) {
	defer func() {
		if recover() != nil {
			if method == pluginabi.MethodRequestInterceptAfter || method == pluginabi.MethodRequestInterceptBefore {
				resp, err = okEnvelope(pluginapi.RequestInterceptResponse{})
				return
			}
			resp, err = errorEnvelope("plugin_error", "internal error handling "+method, 0)
			err = nil
		}
	}()
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return m.handleLifecycle(request)
	case pluginabi.MethodPluginQuiesce:
		return okEnvelope(struct{}{})
	case pluginabi.MethodPluginShutdown:
		m.shutdown()
		return okEnvelope(struct{}{})
	case pluginabi.MethodRequestInterceptBefore:
		// The before-auth handler only exists so the host advertises the
		// interceptor with body omission; it never inspects or changes anything.
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	case pluginabi.MethodRequestInterceptAfter:
		return m.handleAfterAuth(request)
	case pluginabi.MethodRequestComplete:
		return m.handleComplete(request)
	case pluginabi.MethodManagementRegister:
		return okEnvelope(managementRegistration())
	case pluginabi.MethodManagementHandle:
		return m.handleManagement(request)
	default:
		return errorEnvelope("unknown_method", "unknown method: "+method, http.StatusBadRequest)
	}
}

func (m *Manager) handleLifecycle(request []byte) ([]byte, error) {
	var req struct {
		ConfigYAML    []byte `json:"config_yaml"`
		SchemaVersion uint32 `json:"schema_version"`
	}
	if len(bytes.TrimSpace(request)) > 0 {
		if err := json.Unmarshal(request, &req); err != nil {
			return errorEnvelope("invalid_request", "malformed lifecycle request", http.StatusBadRequest)
		}
	}
	cfg, errConfig := parseConfig(req.ConfigYAML)
	if errConfig != nil {
		return errorEnvelope("invalid_config", errConfig.Error(), http.StatusBadRequest)
	}
	reg, errRegister := registrationResponse(req.SchemaVersion)
	if errRegister != nil {
		return errorEnvelope("unsupported_schema", errRegister.Error(), http.StatusBadRequest)
	}
	// Reconfigure swaps only the config snapshot: in-use counts, leases and
	// the warm table survive unchanged, and lowered limits never evict
	// running requests. Existing leases release into their original pool.
	m.setConfig(cfg)
	m.startMaintenance()
	return okEnvelope(reg)
}

// startMaintenance starts the light ticker that expires warm entries,
// sweeps tombstones and reclaims stale leases. It is restartable: a host that
// re-registers the plugin after a previous shutdown gets a fresh ticker.
func (m *Manager) startMaintenance() {
	m.tickMu.Lock()
	if m.tickStop != nil {
		m.tickMu.Unlock()
		return
	}
	stop := make(chan struct{})
	m.tickStop = stop
	m.tickWG.Add(1)
	m.tickMu.Unlock()
	go func() {
		defer m.tickWG.Done()
		ticker := time.NewTicker(maintenanceInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				cfg := m.config()
				m.eng.maintain(cfg.MaxLeaseAge, cfg.WarmWindow)
			}
		}
	}()
}

func (m *Manager) shutdown() {
	m.tickMu.Lock()
	stop := m.tickStop
	m.tickStop = nil
	m.tickMu.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	m.tickWG.Wait()
}

// maintain runs warm expiry, tombstone sweep and lease reaping. Only the
// periodic ticker and tests call it: per-request paths never scan state, so a
// full warm table cannot slow down admission or completion.
func (m *Manager) maintain(cfg Config) {
	m.eng.maintain(cfg.MaxLeaseAge, cfg.WarmWindow)
}

func (m *Manager) handleAfterAuth(request []byte) ([]byte, error) {
	var req interceptRequest
	if err := json.Unmarshal(request, &req); err != nil {
		// Unreadable metadata fails open: the request proceeds unmodified.
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" {
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}
	authID := metadataString(req.Metadata, metadataSelectedAuthID)
	if authID == "" {
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}
	if metadataBool(req.Metadata, metadataCountTokensOperation) {
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}

	cfg := m.config()
	provider := ""
	// Only resolve the provider when provider-level entries exist and the auth
	// has no explicit override: an empty providers map never needs a host lookup.
	if len(cfg.Providers) > 0 {
		if _, explicit := cfg.Auths[authID]; !explicit {
			provider = m.providerFor(authID)
		}
	}
	lim, _ := cfg.Resolve(authID, provider)
	if lim.IsUnlimited() {
		// Unlimited credentials are completely untouched: no counting, no
		// refusal, no warm-table writes. A lease from an earlier attempt on
		// another credential is released.
		m.eng.releaseRequest(requestID)
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}

	callerScope := strings.TrimSpace(req.CallerScope)
	if callerScope == "" {
		callerScope = metadataString(req.Metadata, metadataCallerScope)
	}
	sessionID := metadataString(req.Metadata, metadataCanonicalSessionID)
	parentSessionID := metadataString(req.Metadata, metadataParentSessionID)

	if m.eng.admit(requestID, authID, callerScope, sessionID, parentSessionID, lim, cfg.WarmWindow) {
		return okEnvelope(refusalResponse(cfg.RetryAfter, req.SourceFormat))
	}
	return okEnvelope(pluginapi.RequestInterceptResponse{})
}

func (m *Manager) handleComplete(request []byte) ([]byte, error) {
	var req completionRequest
	if len(bytes.TrimSpace(request)) > 0 {
		if err := json.Unmarshal(request, &req); err != nil {
			return okEnvelope(struct{}{})
		}
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" {
		return okEnvelope(struct{}{})
	}
	succeeded := req.Outcome == string(pluginapi.RequestCompletionSucceeded)
	m.eng.complete(requestID, succeeded)
	return okEnvelope(struct{}{})
}

// providerFor returns the provider key for an auth ID. An ID missing from the
// cache triggers a host.auth.list refresh right away, so a newly added
// credential is limited from its first request. An ID that a refresh did not
// find is remembered for authRefreshInterval to bound repeated lookups; until
// then only auths[id] and default apply, which this empty result produces.
func (m *Manager) providerFor(authID string) string {
	m.authMu.Lock()
	for {
		if entry, ok := m.auths[authID]; ok {
			m.authMu.Unlock()
			return strings.TrimSpace(entry.Provider)
		}
		if provider := configAuthProvider(authID); provider != "" {
			m.authMu.Unlock()
			return provider
		}
		at, missed := m.misses[authID]
		if m.bridge == nil || (missed && m.now().Sub(at) < authRefreshInterval) {
			m.authMu.Unlock()
			return ""
		}
		// Wait for a refresh already in flight, then look again: it may have
		// started before this credential was added.
		if wait := m.inflight; wait != nil {
			m.authMu.Unlock()
			<-wait
			m.authMu.Lock()
			continue
		}
		done := m.beginRefreshLocked()
		m.authMu.Unlock()
		m.finishRefresh(done, authID)
		m.authMu.Lock()
	}
}

// configAuthProvider derives the provider key from the ID CPA synthesizes for a
// config.yaml API key ("claude:apikey:<hash>", "openai-compatibility:<name>:<hash>").
// Hosts before v8.1.34 omit these credentials from host.auth.list, so without
// this their provider-level limits would silently not apply.
func configAuthProvider(authID string) string {
	end := strings.LastIndex(authID, ":")
	if end <= 0 {
		return ""
	}
	kind := authID[:end]
	if name, ok := strings.CutPrefix(kind, "openai-compatibility:"); ok {
		// Mirrors the host's OpenAICompatibleProviderKey.
		if name == "openai-compatibility" || strings.HasPrefix(name, "openai-compatible-") {
			return name
		}
		return "openai-compatible-" + name
	}
	if provider, ok := strings.CutSuffix(kind, ":apikey"); ok && !strings.Contains(provider, ":") {
		return provider
	}
	return ""
}

// forceRefreshAuths reloads host.auth.list for the usage management endpoint,
// or waits for a refresh already in flight.
func (m *Manager) forceRefreshAuths() {
	if m == nil || m.bridge == nil {
		return
	}
	m.authMu.Lock()
	if wait := m.inflight; wait != nil {
		m.authMu.Unlock()
		<-wait
		return
	}
	done := m.beginRefreshLocked()
	m.authMu.Unlock()
	m.finishRefresh(done, "")
}

// beginRefreshLocked claims the single in-flight refresh slot.
func (m *Manager) beginRefreshLocked() chan struct{} {
	done := make(chan struct{})
	m.inflight = done
	return done
}

// finishRefresh runs the claimed refresh. If wantID is still unknown afterwards
// it is recorded as a miss before waiters wake up.
func (m *Manager) finishRefresh(done chan struct{}, wantID string) {
	defer func() {
		m.authMu.Lock()
		if _, ok := m.auths[wantID]; !ok && wantID != "" {
			now := m.now()
			for id, at := range m.misses {
				if now.Sub(at) >= authRefreshInterval {
					delete(m.misses, id)
				}
			}
			m.misses[wantID] = now
		}
		m.inflight = nil
		m.authMu.Unlock()
		close(done)
	}()
	m.reloadAuths()
}

func (m *Manager) reloadAuths() {
	entries, errList := m.bridge.AuthList()
	if errList != nil {
		m.authMu.Lock()
		firstFailure := !m.refreshFail
		m.refreshFail = true
		m.authMu.Unlock()
		if firstFailure {
			m.eng.log("warn", "concurrency-limit: host.auth.list failed; only per-auth and default limits apply", nil)
		}
		return
	}
	index := make(map[string]pluginapi.HostAuthFileEntry, len(entries))
	for _, entry := range entries {
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			id = strings.TrimSpace(entry.Name)
		}
		if id == "" {
			continue
		}
		index[id] = entry
	}
	m.authMu.Lock()
	m.auths = index
	m.ordered = append([]pluginapi.HostAuthFileEntry(nil), entries...)
	m.refreshFail = false
	m.authMu.Unlock()
}

// authSnapshot returns the cached credential metadata and live in-use counts.
// ok is false when the latest host.auth.list refresh failed, so the credential
// list may be incomplete.
func (m *Manager) authSnapshot() (entries []pluginapi.HostAuthFileEntry, inUse map[string]Limits, ok bool) {
	m.authMu.Lock()
	ordered := append([]pluginapi.HostAuthFileEntry(nil), m.ordered...)
	ok = !m.refreshFail
	m.authMu.Unlock()
	return ordered, m.eng.snapshot(), ok
}

func metadataString(meta map[string]any, key string) string {
	if len(meta) == 0 {
		return ""
	}
	value, ok := meta[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

func metadataBool(meta map[string]any, key string) bool {
	if len(meta) == 0 {
		return false
	}
	value, ok := meta[key].(bool)
	return ok && value
}

type envelopeError struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

type envelopeResult struct {
	OK    bool           `json:"ok"`
	Error *envelopeError `json:"error,omitempty"`
}

func errorResult(code, message string, status int) envelopeResult {
	return envelopeResult{OK: false, Error: &envelopeError{Code: code, Message: message, HTTPStatus: status}}
}

func errorEnvelope(code, message string, status int) ([]byte, error) {
	raw, err := json.Marshal(errorResult(code, message, status))
	if err != nil {
		return []byte(`{"ok":false,"error":{"code":"plugin_error","message":"internal error"}}`), nil
	}
	return raw, nil
}

func okEnvelope(value any) ([]byte, error) {
	var result json.RawMessage
	if value != nil {
		encoded, errMarshal := json.Marshal(value)
		if errMarshal != nil {
			return nil, fmt.Errorf("encode response")
		}
		result = encoded
	}
	if len(result) == 0 {
		result = json.RawMessage("{}")
	}
	return json.Marshal(pluginabi.Envelope{OK: true, Result: result})
}
