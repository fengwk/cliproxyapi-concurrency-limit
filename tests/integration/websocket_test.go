//go:build integration

package integration

import (
	"strings"
	"testing"
	"time"
)

// TestResponsesWebsocketTurnsAreBalanced drives the real /v1/responses WebSocket
// endpoint through two sequential turns on one downstream socket and proves each
// turn creates and completes its own host request lifecycle: after every turn
// the plugin's in-use slots return to zero (after-auth and request.complete are
// balanced), and later turns are not refused by a leaked lease.
func TestResponsesWebsocketTurnsAreBalanced(t *testing.T) {
	h := newHarness(t, harnessOptions{
		pluginConfig: `
default: 0
providers:
  openai-compatible-mockcompat:
    admission: 1
`,
	})
	ws, err := dialWS(h.baseURL, "/v1/responses?model=mock-model", map[string]string{
		"Authorization": "Bearer " + clientKey,
	})
	if err != nil {
		t.Fatalf("websocket upgrade: %v", err)
	}
	defer ws.Close()

	for turn := 0; turn < 2; turn++ {
		turnMsg := `{"type":"response.create","model":"mock-model","input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}]}`
		if err := ws.WriteText([]byte(turnMsg)); err != nil {
			t.Fatalf("turn %d write: %v", turn, err)
		}
		completed := false
		for !completed {
			msg, err := ws.ReadText(10 * time.Second)
			if err != nil {
				t.Fatalf("turn %d read: %v", turn, err)
			}
			if strings.Contains(string(msg), `"type":"error"`) {
				t.Fatalf("turn %d received an error frame: %s", turn, truncate(msg, 400))
			}
			completed = strings.Contains(string(msg), `"type":"response.completed"`)
		}
		if got := h.wire.count(); got != turn+1 {
			t.Fatalf("after turn %d upstream calls = %d, want %d", turn, got, turn+1)
		}
		// The turn's completion releases its slot. Poll briefly because
		// request.complete is dispatched asynchronously by the host.
		deadline := time.Now().Add(5 * time.Second)
		for {
			status, payload, raw := h.usage(t)
			if status != 200 {
				t.Fatalf("usage status = %d body %s", status, truncate(raw, 300))
			}
			inUse := 0
			for _, auth := range payload.Auths {
				inUse += auth.InUse.Admission + auth.InUse.Sticky
			}
			if inUse == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("turn %d lease not released after completion: %s", turn, truncate(raw, 400))
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if got := h.wire.count(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (one per websocket turn)", got)
	}
}
