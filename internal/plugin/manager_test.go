package plugin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type fakeHost struct {
	mu      sync.Mutex
	entries []pluginapi.HostAuthFileEntry
	err     error
	calls   int
	logs    []string
}

func (f *fakeHost) call(method string, payload []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodHostAuthList:
		f.mu.Lock()
		f.calls++
		entries, err := f.entries, f.err
		f.mu.Unlock()
		if err != nil {
			return errorEnvelope("host_error", "lookup failed", http.StatusBadGateway)
		}
		result, _ := json.Marshal(map[string]any{"files": entries})
		return json.Marshal(pluginabi.Envelope{OK: true, Result: result})
	case pluginabi.MethodHostLog:
		var req struct {
			Level   string
			Message string
		}
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		f.logs = append(f.logs, req.Level+":"+req.Message)
		f.mu.Unlock()
		return []byte(`{"ok":true,"result":{}}`), nil
	default:
		return errorEnvelope("unknown_method", "unknown", http.StatusBadRequest)
	}
}

func (f *fakeHost) setEntries(entries ...pluginapi.HostAuthFileEntry) {
	f.mu.Lock()
	f.entries = entries
	f.err = nil
	f.mu.Unlock()
}

func (f *fakeHost) setError(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeHost) logCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.logs)
}

func (f *fakeHost) authListCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type testManager struct {
	t    *testing.T
	m    *Manager
	host *fakeHost
	now  time.Time
}

func newTestManager(t *testing.T) *testManager {
	t.Helper()
	host := &fakeHost{}
	m := NewManager(NewBridge(host.call))
	tm := &testManager{t: t, m: m, host: host, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	m.now = func() time.Time { return tm.now }
	m.eng.now = func() time.Time { return tm.now }
	t.Cleanup(m.shutdown)
	return tm
}

func (tm *testManager) advance(d time.Duration) {
	tm.now = tm.now.Add(d)
}

func (tm *testManager) configure(yaml string) {
	tm.t.Helper()
	payload, err := json.Marshal(map[string]any{"config_yaml": []byte(yaml), "schema_version": 16})
	if err != nil {
		tm.t.Fatalf("marshal lifecycle: %v", err)
	}
	raw, err := tm.m.HandleCall(pluginabi.MethodPluginRegister, payload)
	if err != nil {
		tm.t.Fatalf("configure: %v", err)
	}
	if !strings.Contains(string(raw), `"ok":true`) {
		tm.t.Fatalf("configure rejected: %s", raw)
	}
}

type afterAuthCall struct {
	RequestID    string         `json:"RequestID"`
	TraceID      string         `json:"TraceID,omitempty"`
	SourceFormat string         `json:"SourceFormat,omitempty"`
	CallerScope  string         `json:"CallerScope,omitempty"`
	Metadata     map[string]any `json:"Metadata,omitempty"`
	Stream       bool           `json:"Stream,omitempty"`
}

func (tm *testManager) afterAuth(req afterAuthCall) pluginapi.RequestInterceptResponse {
	tm.t.Helper()
	payload, _ := json.Marshal(req)
	raw, err := tm.m.HandleCall(pluginabi.MethodRequestInterceptAfter, payload)
	if err != nil {
		tm.t.Fatalf("after-auth error: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		tm.t.Fatalf("after-auth envelope invalid: %s", raw)
	}
	var resp pluginapi.RequestInterceptResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		tm.t.Fatalf("decode after-auth response: %v", err)
	}
	return resp
}

func (tm *testManager) complete(requestID, outcome string) {
	tm.t.Helper()
	payload, _ := json.Marshal(map[string]any{"RequestID": requestID, "Outcome": outcome})
	raw, err := tm.m.HandleCall(pluginabi.MethodRequestComplete, payload)
	if err != nil || !strings.Contains(string(raw), `"ok":true`) {
		tm.t.Fatalf("complete failed: %s %v", raw, err)
	}
}

func sessionMetadata(authID, sessionID string) map[string]any {
	meta := map[string]any{"selected_auth_id": authID}
	if sessionID != "" {
		meta["canonical_session_id"] = sessionID
	}
	return meta
}

func TestAfterAuthSkipsMissingOrCountTokensOrUnlimited(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
auths:
  unlimited.json: 0
`)
	tm.host.setEntries(
		pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"},
		pluginapi.HostAuthFileEntry{ID: "unlimited.json", Provider: "codex"},
	)

	// Missing RequestID.
	if resp := tm.afterAuth(afterAuthCall{Metadata: sessionMetadata("codex-a", "")}); resp.Terminate {
		t.Errorf("missing request id must skip")
	}
	// Missing selected_auth_id.
	if resp := tm.afterAuth(afterAuthCall{RequestID: "r0", Metadata: map[string]any{}}); resp.Terminate {
		t.Errorf("missing selected_auth_id must skip")
	}
	// count_tokens operation skips.
	meta := sessionMetadata("codex-a", "")
	meta["_count_tokens_operation"] = true
	if resp := tm.afterAuth(afterAuthCall{RequestID: "r-count", Metadata: meta}); resp.Terminate {
		t.Errorf("count_tokens must skip")
	}
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("count_tokens created state: %+v", got)
	}

	// Unlimited auth: never counted, never refused, never writes warm table.
	for i := 0; i < 3; i++ {
		resp := tm.afterAuth(afterAuthCall{
			RequestID:    "u-" + string(rune('a'+i)),
			Metadata:     map[string]any{"selected_auth_id": "unlimited.json", "canonical_session_id": "s1"},
			SourceFormat: "openai",
		})
		if resp.Terminate {
			t.Fatalf("unlimited auth refused req %d", i)
		}
	}
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("unlimited auth created counts: %+v", got)
	}
	tm.complete("u-a", "succeeded")
	if len(tm.m.eng.warm) != 0 {
		t.Errorf("unlimited auth wrote warm table: %+v", tm.m.eng.warm)
	}
}

func TestAfterAuthColdAdmissionAndRefusalBody(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
  claude:
    admission: 1
retry_after: 5
`)
	tm.host.setEntries(
		pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"},
		pluginapi.HostAuthFileEntry{ID: "claude-a", Provider: "claude"},
	)

	if resp := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", ""), SourceFormat: "openai"}); resp.Terminate {
		t.Fatalf("first request refused")
	}
	resp := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("codex-a", ""), SourceFormat: "openai"})
	if !resp.Terminate {
		t.Fatalf("second request allowed on full credential")
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", resp.StatusCode)
	}
	if resp.TerminateScope != "credential" {
		t.Errorf("terminate scope = %q, want credential", resp.TerminateScope)
	}
	if got := resp.ResponseHeaders.Get("Retry-After"); got != "5" {
		t.Errorf("Retry-After = %q, want 5", got)
	}
	if got := resp.ResponseHeaders.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	want := `{"error":{"message":"credential concurrency limit exceeded","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}`
	if string(resp.ResponseBody) != want {
		t.Errorf("OpenAI refusal body = %s, want %s", resp.ResponseBody, want)
	}

	// Claude format.
	if r := tm.afterAuth(afterAuthCall{RequestID: "c1", Metadata: sessionMetadata("claude-a", ""), SourceFormat: "claude"}); r.Terminate {
		t.Fatalf("first claude request refused")
	}
	claude := tm.afterAuth(afterAuthCall{RequestID: "c2", Metadata: sessionMetadata("claude-a", ""), SourceFormat: "claude"})
	wantClaude := `{"type":"error","error":{"type":"rate_limit_error","message":"credential concurrency limit exceeded"}}`
	if string(claude.ResponseBody) != wantClaude {
		t.Errorf("Claude refusal body = %s, want %s", claude.ResponseBody, wantClaude)
	}

	// Completion releases the admission slot.
	tm.complete("r1", "succeeded")
	if resp := tm.afterAuth(afterAuthCall{RequestID: "r3", Metadata: sessionMetadata("codex-a", ""), SourceFormat: "openai"}); resp.Terminate {
		t.Errorf("slot did not recover after completion")
	}
}

func TestRefusalBodyPerFormat(t *testing.T) {
	const (
		openai = `{"error":{"message":"credential concurrency limit exceeded","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}`
		claude = `{"type":"error","error":{"type":"rate_limit_error","message":"credential concurrency limit exceeded"}}`
		gemini = `{"error":{"code":429,"message":"credential concurrency limit exceeded","status":"RESOURCE_EXHAUSTED"}}`
	)
	cases := map[string]string{
		"openai":          openai,
		"openai-response": openai,
		"codex":           openai,
		"":                openai,
		"claude":          claude,
		"claude-code":     claude,
		"gemini":          gemini,
		"gemini-cli":      gemini,
		"antigravity":     gemini,
		"vertex":          gemini,
		"GEMINI-CLI":      gemini,
	}
	for format, want := range cases {
		if got := string(refusalBody(format)); got != want {
			t.Errorf("refusalBody(%q) = %s, want %s", format, got, want)
		}
	}
}

func TestWarmStickySlotAndAdmissionFallback(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
warm_window: 5m
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	// First request is cold and completes successfully, binding the session.
	if r := tm.afterAuth(afterAuthCall{RequestID: "w1", Metadata: sessionMetadata("codex-a", "sess-1")}); r.Terminate {
		t.Fatalf("cold request refused")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1}) {
		t.Fatalf("cold request should use admission slot: %+v", got)
	}
	tm.complete("w1", "succeeded")

	// With the admission slot full, the warm session still takes the sticky slot.
	if r := tm.afterAuth(afterAuthCall{RequestID: "holder", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatalf("cold holder refused")
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "w2", Metadata: sessionMetadata("codex-a", "sess-1")}); r.Terminate {
		t.Fatalf("warm session refused while admission full and sticky free")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1, Sticky: 1}) {
		t.Fatalf("warm session should use sticky slot: %+v", got)
	}
	// Second warm request has no sticky slot left; admission is full too.
	if r := tm.afterAuth(afterAuthCall{RequestID: "w3", Metadata: sessionMetadata("codex-a", "sess-1")}); !r.Terminate {
		t.Fatalf("second warm request allowed without free slot")
	}

	// Completion returns the slot to its original pool.
	tm.complete("w2", "succeeded")
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1, Sticky: 0}) {
		t.Fatalf("sticky slot not returned to sticky pool: %+v", got)
	}
	tm.complete("holder", "succeeded")
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{}) {
		t.Fatalf("admission slot not returned: %+v", got)
	}
}

func TestWarmViaParentSession(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	if r := tm.afterAuth(afterAuthCall{RequestID: "parent-req", Metadata: sessionMetadata("codex-a", "parent-sess")}); r.Terminate {
		t.Fatalf("parent request refused")
	}
	tm.complete("parent-req", "succeeded")

	// Fill the admission slot with an unrelated cold request.
	if r := tm.afterAuth(afterAuthCall{RequestID: "holder", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatalf("holder refused")
	}

	// A subagent session whose parent is warm uses the sticky slot.
	meta := map[string]any{
		"selected_auth_id":     "codex-a",
		"canonical_session_id": "child-sess",
		"parent_session_id":    "parent-sess",
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "child-req", Metadata: meta}); r.Terminate {
		t.Fatalf("child of warm parent refused while sticky free")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1, Sticky: 1}) {
		t.Fatalf("child should consume sticky slot: %+v", got)
	}
}

func TestWarmWindowExpiryAndCallerScopeIsolation(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
warm_window: 1m
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	meta := sessionMetadata("codex-a", "sess-1")
	meta["caller_scope"] = "scope-a"
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: meta}); r.Terminate {
		t.Fatalf("initial request refused")
	}
	tm.complete("r1", "succeeded")

	// Fill admission with a different caller scope to observe the sticky pool.
	other := map[string]any{"selected_auth_id": "codex-a", "caller_scope": "scope-b"}
	if r := tm.afterAuth(afterAuthCall{RequestID: "holder", Metadata: other}); r.Terminate {
		t.Fatalf("holder refused")
	}
	// Same session id under another caller scope is cold and must be refused.
	wrongScope := map[string]any{"selected_auth_id": "codex-a", "caller_scope": "scope-b", "canonical_session_id": "sess-1"}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r-wrong", Metadata: wrongScope}); !r.Terminate {
		t.Fatalf("caller scope did not isolate warm session")
	}

	// After the warm window expires the binding no longer grants the sticky slot.
	tm.advance(2 * time.Minute)
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: meta}); !r.Terminate {
		t.Fatalf("expired warm binding still granted sticky slot")
	}
	// Expiry cleanup happens on the maintenance ticker, not on the request path.
	tm.m.maintain(tm.m.config())
	if len(tm.m.eng.warm) != 0 {
		t.Errorf("expired warm entries not cleaned: %+v", tm.m.eng.warm)
	}
}

func TestCompletionFailureDoesNotWarm(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
    sticky: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})

	for i, outcome := range []string{"failed", "canceled", "rejected"} {
		id := "req-" + string(rune('a'+i))
		if r := tm.afterAuth(afterAuthCall{RequestID: id, Metadata: sessionMetadata("codex-a", "sess-"+outcome)}); r.Terminate {
			t.Fatalf("request %s refused", id)
		}
		tm.complete(id, outcome)
	}
	if len(tm.m.eng.warm) != 0 {
		t.Errorf("failed completions wrote warm entries: %+v", tm.m.eng.warm)
	}
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("leases not released: %+v", got)
	}
}

func TestCompletionUnknownAndDoubleAreNoOps(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})
	tm.complete("never-seen", "succeeded")
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("unknown completion created state: %+v", got)
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "s")}); r.Terminate {
		t.Fatal("r1 refused")
	}
	tm.complete("r1", "succeeded")
	tm.complete("r1", "succeeded")
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("double completion corrupted counts: %+v", got)
	}
}

func TestSameAuthIdempotentAndRetryReleasesOldLease(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
`)
	tm.host.setEntries(
		pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"},
		pluginapi.HostAuthFileEntry{ID: "codex-b", Provider: "codex"},
	)

	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("r1 first attempt refused")
	}
	// Same request, same auth: idempotent, count stays at one.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("same-auth re-entry refused")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1}) {
		t.Fatalf("idempotent re-entry changed counts: %+v", got)
	}
	// Retry moves to codex-b: the old codex-a lease must be released first.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-b", "")}); r.Terminate {
		t.Fatal("retry onto codex-b refused")
	}
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{}) {
		t.Errorf("old lease not released on retry: %+v", got)
	}
	if got := tm.m.eng.snapshot()["codex-b"]; got != (Limits{Admission: 1}) {
		t.Errorf("new lease missing: %+v", got)
	}
	// codex-a is immediately available again.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Error("codex-a slot was not released")
	}
}

func TestUnlimitedRetryReleasesOldLease(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
auths:
  free.json: 0
`)
	tm.host.setEntries(
		pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"},
		pluginapi.HostAuthFileEntry{ID: "free.json", Provider: "codex"},
	)
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("codex-a refused")
	}
	// Retrying onto an unlimited credential releases the old lease.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("free.json", "")}); r.Terminate {
		t.Fatal("unlimited auth refused")
	}
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("old lease not released when moving to unlimited auth: %+v", got)
	}
}

func TestReaperReclaimsStaleLeaseWithWarning(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
max_lease_age: 10m
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("r1 refused")
	}
	tm.advance(11 * time.Minute)
	// The maintenance ticker drives reaping; per-request paths do not scan.
	tm.m.maintain(tm.m.config())
	if len(tm.m.eng.leases) != 0 {
		t.Fatalf("stale lease was not reclaimed: %+v", tm.m.eng.leases)
	}
	if tm.host.logCount() == 0 {
		t.Errorf("reaper did not emit a warning log")
	}
	// A late completion for the reclaimed request must be a no-op for counts.
	tm.complete("r1", "succeeded")
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("late completion corrupted counts: %+v", got)
	}
	if len(tm.m.eng.warm) != 0 {
		t.Errorf("late completion wrote warm table: %+v", tm.m.eng.warm)
	}
	// The next request takes the free slot again.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatalf("fresh request refused after reap")
	}
	if _, ok := tm.m.eng.leases["r2"]; !ok {
		t.Errorf("new lease missing: %+v", tm.m.eng.leases)
	}
}

func TestMaintenanceReapsIdleLease(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 1
max_lease_age: 5m
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})
	if r := tm.afterAuth(afterAuthCall{RequestID: "idle", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("request refused")
	}
	tm.advance(6 * time.Minute)
	tm.m.maintain(tm.m.config())
	if got := tm.m.eng.snapshot(); len(got) != 0 {
		t.Errorf("idle lease not reaped: %+v", got)
	}
	if tm.host.logCount() == 0 {
		t.Errorf("idle reaper did not warn")
	}
}

func TestReconfigureKeepsCountsAndLeases(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
providers:
  codex:
    admission: 3
`)
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex"})
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("r1 refused")
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("r2 refused")
	}
	// Lower the limit below the number of running requests.
	tm.configure(`
providers:
  codex:
    admission: 1
`)
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 2}) {
		t.Fatalf("reconfigure dropped running counts: %+v", got)
	}
	// New requests are refused while the two running requests still hold slots.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r3", Metadata: sessionMetadata("codex-a", "")}); !r.Terminate {
		t.Fatalf("new request allowed over lowered limit")
	}
	// Existing leases still release normally.
	tm.complete("r1", "succeeded")
	if got := tm.m.eng.snapshot()["codex-a"]; got != (Limits{Admission: 1}) {
		t.Errorf("counts after release = %+v", got)
	}
	if len(tm.m.eng.leases) != 1 {
		t.Errorf("existing lease lost on reconfigure: %+v", tm.m.eng.leases)
	}
}

func TestProviderLookupFailureFallsBackToAuthAndDefault(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
default: 0
providers:
  codex:
    admission: 1
auths:
  codex-a:
    admission: 2
`)
	tm.host.setError(errors.New("lookup failed"))
	// Unknown provider: only default (unlimited) applies, so requests pass.
	for i := 0; i < 3; i++ {
		if r := tm.afterAuth(afterAuthCall{RequestID: "x" + string(rune('a'+i)), Metadata: sessionMetadata("codex-b", "")}); r.Terminate {
			t.Fatalf("request refused despite lookup failure: %+v", r)
		}
	}
	// Explicit auth override still applies on lookup failure.
	for i := 0; i < 2; i++ {
		if r := tm.afterAuth(afterAuthCall{RequestID: "y" + string(rune('a'+i)), Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
			t.Fatalf("auth override request %d refused", i)
		}
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "y-c", Metadata: sessionMetadata("codex-a", "")}); !r.Terminate {
		t.Fatalf("auth override limit not enforced")
	}
}

func TestUnknownAuthRefreshesImmediatelyThenBacksOff(t *testing.T) {
	tm := newTestManager(t)
	tm.configure("providers: {codex: 1}")
	a := pluginapi.HostAuthFileEntry{ID: "a", Provider: "codex"}
	b := pluginapi.HostAuthFileEntry{ID: "b", Provider: "codex"}
	tm.host.setEntries(a)
	tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("a", "")})

	// A credential added right after a refresh is limited from its first request.
	tm.host.setEntries(a, b)
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: sessionMetadata("b", "")}); r.Terminate {
		t.Fatal("first request on new auth refused")
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r3", Metadata: sessionMetadata("b", "")}); !r.Terminate {
		t.Fatal("new auth bypassed its provider limit")
	}
	if got := tm.host.authListCalls(); got != 2 {
		t.Fatalf("auth.list calls = %d, want 2", got)
	}

	// An ID the host does not know is looked up at most once per interval.
	for i := 0; i < 3; i++ {
		tm.afterAuth(afterAuthCall{RequestID: "u" + itoa(i), Metadata: sessionMetadata("ghost", "")})
	}
	if got := tm.host.authListCalls(); got != 3 {
		t.Fatalf("auth.list calls = %d, want 3", got)
	}
	tm.advance(authRefreshInterval)
	tm.afterAuth(afterAuthCall{RequestID: "u9", Metadata: sessionMetadata("ghost", "")})
	if got := tm.host.authListCalls(); got != 4 {
		t.Fatalf("auth.list calls = %d, want 4", got)
	}
}

// Hosts before v8.1.34 leave config.yaml API keys out of host.auth.list.
func TestConfigAPIKeyLimitedWhenHostDoesNotListIt(t *testing.T) {
	for id, want := range map[string]string{
		"claude:apikey:15eafae39806":                          "claude",
		"gemini-interactions:apikey:15eafae39806-1":           "gemini-interactions",
		"openai-compatibility:my-compat:69c1143b5944":         "openai-compatible-my-compat",
		"openai-compatibility:a:b:69c1143b5944":               "openai-compatible-a:b",
		"openai-compatibility:openai-compatibility:69c1143b5": "openai-compatibility",
		"openai-compatibility:openai-compatible-x:69c1143b5":  "openai-compatible-x",
		"codex-foo@example.com.json":                          "",
		"other:thing:123":                                     "",
	} {
		if got := configAuthProvider(id); got != want {
			t.Errorf("configAuthProvider(%q) = %q, want %q", id, got, want)
		}
	}
	tm := newTestManager(t)
	tm.configure("providers: {claude: 1}")
	meta := sessionMetadata("claude:apikey:15eafae39806", "")
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: meta}); r.Terminate {
		t.Fatal("first request refused")
	}
	if r := tm.afterAuth(afterAuthCall{RequestID: "r2", Metadata: meta}); !r.Terminate {
		t.Fatal("config API key bypassed its provider limit")
	}
}

func TestBeforeAuthReturnsEmptyResponse(t *testing.T) {
	tm := newTestManager(t)
	raw, err := tm.m.HandleCall(pluginabi.MethodRequestInterceptBefore, []byte(`{"RequestID":"r1","Metadata":{"selected_auth_id":"x"}}`))
	if err != nil {
		t.Fatalf("before-auth error: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		t.Fatalf("before-auth envelope: %s", raw)
	}
	var resp pluginapi.RequestInterceptResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		t.Fatalf("decode before-auth response: %v", err)
	}
	if resp.Terminate || resp.Path != "" || len(resp.Headers) != 0 || len(resp.Body) != 0 || len(resp.ResponseBody) != 0 {
		t.Errorf("before-auth response must be empty: %+v", resp)
	}
}

func TestPanicBoundariesFailOpen(t *testing.T) {
	m := NewManager(nil)
	m.eng.now = func() time.Time { panic("boom") }
	raw, err := m.HandleCall(pluginabi.MethodRequestInterceptAfter, []byte(`{"RequestID":"r1","Metadata":{"selected_auth_id":"a"}}`))
	if err != nil {
		t.Fatalf("after-auth panic returned error: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		t.Fatalf("after-auth panic must fail open with an empty response: %s", raw)
	}
	raw, err = m.HandleCall(pluginabi.MethodRequestComplete, []byte(`{"RequestID":"r1","Outcome":"succeeded"}`))
	if err != nil || strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("non-interceptor panic must return an error envelope: %s %v", raw, err)
	}
}
