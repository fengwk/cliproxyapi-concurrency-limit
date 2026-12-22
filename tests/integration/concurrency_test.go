//go:build integration

package integration

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// upstreamCredential returns the Authorization header of a captured upstream
// call.
func upstreamCredential(call capturedRequest) string {
	return strings.TrimSpace(call.Headers.Get("Authorization"))
}

// job is the result of one client request.
type job struct {
	status int
	body   []byte
	header http.Header
	err    error
}

func (h *harness) sendChat(session string) job {
	body := chatBody(session)
	headers := map[string]string{
		"Authorization":      "Bearer " + clientKey,
		"X-Session-Affinity": session,
	}
	status, hdr, data, err := h.rawRequestWithHeaders(http.MethodPost, "/v1/chat/completions", body, headers)
	return job{status: status, body: data, header: hdr, err: err}
}

func (h *harness) sendChatStream(session string) job {
	body, _ := json.Marshal(map[string]any{
		"model":  "mock-model",
		"stream": true,
		"messages": []any{
			map[string]any{"role": "user", "content": "hello " + session},
		},
	})
	status, hdr, data, err := h.rawRequestWithHeaders(http.MethodPost, "/v1/chat/completions", body, map[string]string{
		"Authorization":      "Bearer " + clientKey,
		"X-Session-Affinity": session,
	})
	return job{status: status, body: data, header: hdr, err: err}
}

func (h *harness) sendClaude(session string) job {
	body := claudeBody(session)
	headers := map[string]string{
		"x-api-key":          clientKey,
		"anthropic-version":  "2023-06-01",
		"X-Session-Affinity": session,
	}
	status, hdr, data, err := h.rawRequestWithHeaders(http.MethodPost, "/v1/messages", body, headers)
	return job{status: status, body: data, header: hdr, err: err}
}

// TestTwoCredentialsRotateAndRecover proves admission 1 across two credentials
// of one provider: while one request is held open on credential A, the next
// request lands on credential B; a third is refused; after completion the slots
// recover.
func TestTwoCredentialsRotateAndRecover(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
`,
		strategy: "fill-first",
	})
	h.wire.reset()
	release := h.wire.hold(0)

	// First request is held open on one credential.
	first := make(chan job, 1)
	go func() { first <- h.sendChat("cold-1") }()
	auth1 := h.wire.waitArrival(t, 10*time.Second)

	// Second request must be pushed onto the other credential.
	second := make(chan job, 1)
	go func() { second <- h.sendChat("cold-2") }()
	auth2 := h.wire.waitArrival(t, 10*time.Second)
	if auth1 == auth2 {
		t.Fatalf("second request reused the full credential %q", auth1)
	}

	// Both credentials are full: the third request is refused.
	third := h.sendChat("cold-3")
	if third.status != http.StatusTooManyRequests {
		t.Fatalf("third request status = %d, want 429 (body %s)", third.status, truncate(third.body, 300))
	}
	if got := third.header.Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want default 1", got)
	}

	// Release and let both in-flight requests complete.
	release()
	for i := 0; i < 2; i++ {
		select {
		case res := <-first:
			first = nil
			if res.status != http.StatusOK {
				t.Fatalf("first request status = %d body %s", res.status, truncate(res.body, 300))
			}
		case res := <-second:
			second = nil
			if res.status != http.StatusOK {
				t.Fatalf("second request status = %d body %s", res.status, truncate(res.body, 300))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("held requests did not complete")
		}
	}

	// Slots recovered: a fresh request succeeds.
	after := h.sendChat("after-release")
	if after.status != http.StatusOK {
		t.Fatalf("post-completion request status = %d body %s", after.status, truncate(after.body, 300))
	}
}

// TestRefusalBodyPerClientFormat fills the available credentials per client
// protocol family and verifies the 429 body, Content-Type and Retry-After for
// OpenAI Chat and Claude clients.
func TestRefusalBodyPerClientFormat(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
  claude:
    admission: 1
retry_after: 7
`,
	})

	// ---- OpenAI Chat format ----
	releaseOpenAI := h.wire.hold(0)
	firstOpenAI := make(chan job, 1)
	go func() { firstOpenAI <- h.sendChat("openai-hold-1") }()
	h.wire.waitArrival(t, 10*time.Second)
	secondOpenAI := make(chan job, 1)
	go func() { secondOpenAI <- h.sendChat("openai-hold-2") }()
	h.wire.waitArrival(t, 10*time.Second)

	refusedOpenAI := h.sendChat("openai-refused")
	if refusedOpenAI.status != http.StatusTooManyRequests {
		t.Fatalf("OpenAI refusal status = %d, want 429 (body %s)", refusedOpenAI.status, truncate(refusedOpenAI.body, 300))
	}
	if got := refusedOpenAI.header.Get("Retry-After"); got != "7" {
		t.Errorf("OpenAI Retry-After = %q, want 7", got)
	}
	if got := refusedOpenAI.header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("OpenAI Content-Type = %q, want application/json", got)
	}
	wantOpenAI := `{"error":{"message":"credential concurrency limit exceeded","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}`
	if strings.TrimSpace(string(refusedOpenAI.body)) != wantOpenAI {
		t.Errorf("OpenAI refusal body = %s, want %s", refusedOpenAI.body, wantOpenAI)
	}
	releaseOpenAI()
	<-firstOpenAI
	<-secondOpenAI

	// ---- Claude format ----
	releaseClaude := h.claude.hold(0)
	firstClaude := make(chan job, 1)
	go func() { firstClaude <- h.sendClaude("claude-hold-1") }()
	h.claude.waitArrival(t, 10*time.Second)
	secondClaude := make(chan job, 1)
	go func() { secondClaude <- h.sendClaude("claude-hold-2") }()
	h.claude.waitArrival(t, 10*time.Second)

	refusedClaude := h.sendClaude("claude-refused")
	if refusedClaude.status != http.StatusTooManyRequests {
		t.Fatalf("Claude refusal status = %d, want 429 (body %s)", refusedClaude.status, truncate(refusedClaude.body, 300))
	}
	if got := refusedClaude.header.Get("Retry-After"); got != "7" {
		t.Errorf("Claude Retry-After = %q, want 7", got)
	}
	if got := refusedClaude.header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Claude Content-Type = %q, want application/json", got)
	}
	wantClaude := `{"type":"error","error":{"type":"rate_limit_error","message":"credential concurrency limit exceeded"}}`
	if strings.TrimSpace(string(refusedClaude.body)) != wantClaude {
		t.Errorf("Claude refusal body = %s, want %s", refusedClaude.body, wantClaude)
	}
	releaseClaude()
	<-firstClaude
	<-secondClaude
}

// TestSessionAffinityWarmStickySlot proves that with session affinity enabled
// and admission 1 / sticky 1, a warm session gets the sticky slot on its bound
// credential while that credential's admission slot is occupied.
func TestSessionAffinityWarmStickySlot(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
    sticky: 1
`,
	})

	// Warm the session with one successful completed request.
	h.wire.reset()
	warm := h.sendChat("warm-session")
	if warm.status != http.StatusOK {
		t.Fatalf("warm-up request status = %d body %s", warm.status, truncate(warm.body, 300))
	}
	calls := h.wire.captured()
	if len(calls) != 1 {
		t.Fatalf("warm-up upstream calls = %d, want 1", len(calls))
	}
	boundCred := upstreamCredential(calls[0])

	// Now hold two concurrent requests from the same warm session. The first
	// takes the admission slot on the bound credential; the second must take
	// the sticky slot on that same credential (same upstream key).
	release := h.wire.hold(0)
	first := make(chan job, 1)
	go func() { first <- h.sendChat("warm-session") }()
	auth1 := h.wire.waitArrival(t, 10*time.Second)
	if auth1 != boundCred {
		t.Fatalf("first warm request used %q, want bound %q", auth1, boundCred)
	}
	second := make(chan job, 1)
	go func() { second <- h.sendChat("warm-session") }()
	auth2 := h.wire.waitArrival(t, 10*time.Second)
	if auth2 != boundCred {
		t.Fatalf("second warm request used %q, want the bound credential %q (sticky slot missed)", auth2, boundCred)
	}
	// Usage shows admission 1 + sticky 1 on the bound auth.
	status, payload, raw := h.usage(t)
	if status != http.StatusOK {
		t.Fatalf("usage status = %d body %s", status, truncate(raw, 300))
	}
	stickySeen := false
	for _, auth := range payload.Auths {
		if auth.InUse.Admission == 1 && auth.InUse.Sticky == 1 {
			stickySeen = true
		}
	}
	if !stickySeen {
		t.Errorf("usage shows no auth with admission 1 and sticky 1 in use: %s", truncate(raw, 400))
	}
	release()
	<-first
	<-second
}

// TestUnconfiguredAuthNeverRefused proves an auth with no configured limit is
// never refused even while a configured provider is fully saturated.
func TestUnconfiguredAuthNeverRefused(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
`,
	})
	// Saturate both OpenAI-compatible credentials.
	release := h.wire.hold(0)
	var wg sync.WaitGroup
	for _, session := range []string{"hold-1", "hold-2"} {
		session := session
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.sendChat(session)
		}()
	}
	h.wire.waitArrival(t, 10*time.Second)
	h.wire.waitArrival(t, 10*time.Second)

	// Confirm the configured provider is indeed refusing requests.
	refused := h.sendChat("should-refuse")
	if refused.status != http.StatusTooManyRequests {
		_, _, usageRaw := h.usage(t)
		var creds []string
		for _, call := range h.wire.captured() {
			creds = append(creds, upstreamCredential(call))
		}
		t.Fatalf("configured provider request status = %d, want 429 (err=%v upstream=%d creds=%v)\nusage=%s\n--- host stderr ---\n%s", refused.status, refused.err, h.wire.count(), creds, truncate(usageRaw, 1200), h.stderr.String())
	}

	// The unconfigured Claude provider is never refused.
	for i := 0; i < 3; i++ {
		result := h.sendClaude("unconfigured-" + itoa(i))
		if result.status != http.StatusOK {
			t.Fatalf("unconfigured auth request %d status = %d body %s", i, result.status, truncate(result.body, 300))
		}
	}
	release()
	wg.Wait()
}

// TestRefusalDoesNotCoolDownCredential proves a refused credential stays usable
// by the very next request rather than entering cooldown.
func TestRefusalDoesNotCoolDownCredential(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  claude:
    admission: 1
`,
	})
	release := h.claude.hold(0)
	first := make(chan job, 1)
	go func() { first <- h.sendClaude("c1") }()
	h.claude.waitArrival(t, 10*time.Second)
	second := make(chan job, 1)
	go func() { second <- h.sendClaude("c2") }()
	h.claude.waitArrival(t, 10*time.Second)

	refused := h.sendClaude("c3")
	if refused.status != http.StatusTooManyRequests {
		t.Fatalf("expected refusal, got status %d body %s", refused.status, truncate(refused.body, 300))
	}
	release()
	<-first
	<-second

	// Both credentials must still be immediately usable (no cooldown).
	h.claude.reset()
	for i := 0; i < 2; i++ {
		result := h.sendClaude("after-refusal-" + itoa(i))
		if result.status != http.StatusOK {
			t.Fatalf("post-refusal request %d status = %d body %s (credential cooled down?)", i, result.status, truncate(result.body, 300))
		}
	}
	if got := h.claude.count(); got != 2 {
		t.Errorf("upstream calls after refusal = %d, want 2", got)
	}
}

// TestStreamingHoldsSlotUntilStreamEnd proves a streaming request holds its slot
// until the stream finishes: while the stream is open another request is pushed
// onto the other credential and the streaming credential stays occupied.
func TestStreamingHoldsSlotUntilStreamEnd(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
`,
		strategy: "fill-first",
	})
	h.wire.reset()
	release := h.wire.holdStream()

	streamDone := make(chan job, 1)
	go func() { streamDone <- h.sendChatStream("stream-session") }()
	// The stream request's own arrival carries the streaming credential.
	streamCred := strings.TrimSpace(h.wire.waitArrival(t, 10*time.Second))
	select {
	case <-h.wire.streamStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("stream never started")
	}

	// While the stream is open, a second request must land on the other
	// credential and complete (the mock only holds the first request).
	secondDone := make(chan job, 1)
	go func() { secondDone <- h.sendChat("second-session") }()
	auth2 := h.wire.waitArrival(t, 10*time.Second)
	if auth2 == streamCred {
		t.Fatalf("second request reused the streaming credential %q while the stream was still open", streamCred)
	}
	select {
	case second := <-secondDone:
		if second.status != http.StatusOK {
			t.Fatalf("second request status = %d body %s", second.status, truncate(second.body, 300))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second request did not complete")
	}

	// The stream credential's slot is still occupied: usage shows admission 1
	// on that auth. Only the streaming credential has a lease; the second
	// request completed and released its slot.
	status, payload, raw := h.usage(t)
	if status != http.StatusOK {
		t.Fatalf("usage status = %d body %s", status, truncate(raw, 300))
	}
	totalInUse := 0
	for _, auth := range payload.Auths {
		totalInUse += auth.InUse.Admission + auth.InUse.Sticky
	}
	if totalInUse != 1 {
		t.Errorf("in-use slots while stream is open = %d, want 1: %s", totalInUse, truncate(raw, 400))
	}

	// Finish the stream.
	release()
	streamResult := <-streamDone
	if streamResult.status != http.StatusOK {
		t.Fatalf("stream status = %d body %s", streamResult.status, truncate(streamResult.body, 300))
	}
	if !strings.Contains(string(streamResult.body), "chat.completion.chunk") {
		t.Errorf("stream body missing chunks: %s", truncate(streamResult.body, 300))
	}

	// After the stream ended the slot is released; both credentials can serve.
	after := h.sendChat("after-stream")
	if after.status != http.StatusOK {
		t.Fatalf("after-stream request status = %d body %s", after.status, truncate(after.body, 300))
	}
}

// TestManagementUsageEndpoint proves the usage JSON reports grouped auths,
// effective limits, levels, in-use counts, stale configured IDs and never
// carries credentials or file paths, and that the endpoint requires the
// management key.
func TestManagementUsageEndpoint(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 8
    sticky: 2
  claude:
    admission: 5
auths:
  stale.example.json: 4
`,
	})
	// Without the management key the host rejects the request.
	status, _, err := h.rawRequest(http.MethodGet, "/v0/management/plugins/"+pluginID+"/usage", nil, nil)
	if err != nil {
		t.Fatalf("unauthenticated usage request: %v", err)
	}
	if status == http.StatusOK {
		t.Fatalf("usage endpoint answered 200 without the management key")
	}

	// Hold one Claude request to observe an in-use counter.
	release := h.claude.hold(0)
	held := make(chan job, 1)
	go func() { held <- h.sendClaude("usage-hold") }()
	h.claude.waitArrival(t, 10*time.Second)

	status, payload, raw := h.usage(t)
	if status != http.StatusOK {
		t.Fatalf("usage status = %d body %s", status, truncate(raw, 400))
	}
	// Secrets and file paths must never appear.
	for _, forbidden := range []string{keyAlpha, keyBeta, "fake-claude-alpha", "fake-claude-beta", h.authDir, "api_key", "secret"} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("usage payload leaked %q: %s", forbidden, truncate(raw, 400))
		}
	}
	if len(payload.Groups) != 2 {
		t.Errorf("usage groups = %d, want 2: %s", len(payload.Groups), truncate(raw, 400))
	}
	for _, group := range payload.Groups {
		switch group.Provider {
		case provider:
			if len(group.Auths) != 2 {
				t.Errorf("%s group auths = %d, want 2", provider, len(group.Auths))
			}
			for _, auth := range group.Auths {
				if auth.Effective.Admission != 8 || auth.Effective.Sticky != 2 {
					t.Errorf("auth %s effective = %+v, want admission 8 sticky 2", auth.ID, auth.Effective)
				}
				if auth.Level != "provider" {
					t.Errorf("auth %s level = %q, want provider", auth.ID, auth.Level)
				}
			}
		case "claude":
			if len(group.Auths) != 2 {
				t.Errorf("claude group auths = %d, want 2", len(group.Auths))
			}
			for _, auth := range group.Auths {
				if auth.Level != "provider" || auth.Effective.Admission != 5 || auth.Effective.Sticky != 0 {
					t.Errorf("claude auth %s view = %+v level %q, want provider 5/0", auth.ID, auth.Effective, auth.Level)
				}
			}
		default:
			t.Errorf("unexpected provider group %q", group.Provider)
		}
	}
	// The held Claude request is counted as one in-use slot on a Claude auth.
	inUseSeen := false
	for _, auth := range payload.Auths {
		if auth.Provider == "claude" && auth.InUse.Admission+auth.InUse.Sticky > 0 {
			inUseSeen = true
		}
	}
	if !inUseSeen {
		t.Errorf("usage payload shows no in-use Claude slot while one request is held: %s", truncate(raw, 400))
	}
	// Stale configured auth ID is listed.
	staleSeen := false
	for _, id := range payload.Stale {
		if id == "stale.example.json" {
			staleSeen = true
		}
	}
	if !staleSeen {
		t.Errorf("stale_auth_ids missing stale.example.json: %v", payload.Stale)
	}
	release()
	<-held
}

// TestManagementConfigPatchAppliesAuthOverride proves CPA's shallow config PATCH
// updates the live plugin config (an auth-level override on a real auth ID).
func TestManagementConfigPatchAppliesAuthOverride(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 4
`,
	})
	status, payload, raw := h.usage(t)
	if status != http.StatusOK {
		t.Fatalf("usage status = %d body %s", status, truncate(raw, 300))
	}
	targetID := ""
	for _, auth := range payload.Auths {
		if auth.Provider == provider {
			targetID = auth.ID
			break
		}
	}
	if targetID == "" {
		t.Fatalf("no %s auth in usage: %s", provider, truncate(raw, 300))
	}

	// PATCH sends the complete default/providers/auths objects (shallow merge).
	patch := map[string]any{
		"default": map[string]any{"admission": 0, "sticky": 0},
		"providers": map[string]any{
			provider: map[string]any{"admission": 4, "sticky": 0},
		},
		"auths": map[string]any{
			targetID: map[string]any{"admission": 1, "sticky": 0},
		},
	}
	body, _ := json.Marshal(patch)
	status, respBody, err := h.rawRequest(http.MethodPatch, "/v0/management/plugins/"+pluginID+"/config", body, managementHeaders())
	if err != nil {
		t.Fatalf("patch config: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("patch config status = %d body %s", status, truncate(respBody, 400))
	}

	// The usage view reflects the auth-level override with level=auth.
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, payload, raw = h.usage(t)
		if status == http.StatusOK {
			found := false
			for _, auth := range payload.Auths {
				if auth.ID == targetID && auth.Level == "auth" && auth.Effective.Admission == 1 && auth.Effective.Sticky == 0 {
					found = true
				}
			}
			if found {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("auth override not applied after patch: %s", truncate(raw, 400))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The overridden auth now admits only one request at a time. Route requests
	// until both credentials are held (one limited to 1 via the patch, one to
	// 4 via the provider), then check the overridden auth's usage holds exactly
	// one admission slot.
	release := h.wire.hold(0)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = h.sendChat("patch-" + itoa(i))
		}(i)
	}
	h.wire.waitArrival(t, 10*time.Second)
	h.wire.waitArrival(t, 10*time.Second)
	status, payload, raw = h.usage(t)
	if status != http.StatusOK {
		release()
		wg.Wait()
		t.Fatalf("usage status = %d body %s", status, truncate(raw, 300))
	}
	for _, auth := range payload.Auths {
		if auth.ID == targetID {
			if auth.InUse.Admission != 1 {
				release()
				wg.Wait()
				t.Fatalf("overridden auth in_use = %+v, want admission 1", auth.InUse)
			}
			if auth.Level != "auth" || auth.Effective.Admission != 1 {
				release()
				wg.Wait()
				t.Fatalf("overridden auth view = level %q effective %+v", auth.Level, auth.Effective)
			}
		}
	}
	release()
	wg.Wait()
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
