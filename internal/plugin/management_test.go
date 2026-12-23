package plugin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func (tm *testManager) managementGet(path string) (int, []byte, http.Header) {
	tm.t.Helper()
	payload, _ := json.Marshal(map[string]any{"Method": "GET", "Path": path})
	raw, err := tm.m.HandleCall(pluginabi.MethodManagementHandle, payload)
	if err != nil {
		tm.t.Fatalf("management call: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		tm.t.Fatalf("management envelope: %s", raw)
	}
	var resp pluginapi.ManagementResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		tm.t.Fatalf("decode management response: %v", err)
	}
	return resp.StatusCode, resp.Body, resp.Headers
}

func TestManagementUsagePayloadGroupsAndCounts(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`
default: 0
providers:
  codex:
    admission: 8
    sticky: 2
auths:
  codex-foo@example.com.json:
    admission: 3
    sticky: 1
  stale-auth-id: 1
`)
	tm.host.setEntries(
		pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex", Label: "Alpha", Email: "alpha@example.com", Path: "/secret/path/alpha.json"},
		pluginapi.HostAuthFileEntry{ID: "codex-foo@example.com.json", Provider: "codex", Email: "foo@example.com", Path: "/secret/path/foo.json"},
		pluginapi.HostAuthFileEntry{ID: "claude-1", Provider: "claude", Label: "Claude One", Path: "/secret/path/claude.json"},
	)

	// Hold one slot so the in-use counter is observable.
	if r := tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")}); r.Terminate {
		t.Fatal("request refused")
	}

	status, body, headers := tm.managementGet("/v0/management/plugins/" + PluginID + "/usage")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	text := string(body)
	for _, secret := range []string{"/secret/path", "alpha@example.com", "api_key", "sk-"} {
		if strings.Contains(text, secret) {
			t.Errorf("usage payload leaked %q: %s", secret, text)
		}
	}

	var payload struct {
		Auths []struct {
			ID        string `json:"id"`
			Label     string `json:"label"`
			Provider  string `json:"provider"`
			Effective Limits `json:"effective"`
			Level     string `json:"level"`
			InUse     Limits `json:"in_use"`
		} `json:"auths"`
		Groups []struct {
			Provider string `json:"provider"`
			Auths    []struct {
				ID string `json:"id"`
			} `json:"auths"`
		} `json:"groups"`
		Stale  []string       `json:"stale_auth_ids"`
		Config configSnapshot `json:"config"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode usage payload: %v\n%s", err, body)
	}
	if len(payload.Auths) != 3 {
		t.Fatalf("auths = %d, want 3", len(payload.Auths))
	}
	byID := map[string]int{}
	for i, row := range payload.Auths {
		byID[row.ID] = i
	}
	alpha := payload.Auths[byID["codex-a"]]
	if alpha.Label != "Alpha" || alpha.Provider != "codex" {
		t.Errorf("alpha row = %+v", alpha)
	}
	if alpha.Effective != (Limits{Admission: 8, Sticky: 2}) || alpha.Level != "provider" {
		t.Errorf("alpha effective = %+v level=%q", alpha.Effective, alpha.Level)
	}
	if alpha.InUse != (Limits{Admission: 1}) {
		t.Errorf("alpha in_use = %+v", alpha.InUse)
	}
	foo := payload.Auths[byID["codex-foo@example.com.json"]]
	if foo.Effective != (Limits{Admission: 3, Sticky: 1}) || foo.Level != "auth" || foo.Label != "foo@example.com" {
		t.Errorf("foo row = %+v", foo)
	}
	claude := payload.Auths[byID["claude-1"]]
	if !claude.Effective.IsUnlimited() || claude.Level != "unlimited" {
		t.Errorf("claude row = %+v", claude)
	}
	if len(payload.Stale) != 1 || payload.Stale[0] != "stale-auth-id" {
		t.Errorf("stale = %v", payload.Stale)
	}
	if len(payload.Groups) != 2 {
		t.Fatalf("groups = %+v", payload.Groups)
	}
	if payload.Groups[0].Provider != "claude" || len(payload.Groups[0].Auths) != 1 {
		t.Errorf("first group = %+v", payload.Groups[0])
	}
	if payload.Groups[1].Provider != "codex" || len(payload.Groups[1].Auths) != 2 {
		t.Errorf("second group = %+v", payload.Groups[1])
	}
	if payload.Config.Default.IsUnlimited() != true || payload.Config.Providers["codex"] != (Limits{Admission: 8, Sticky: 2}) {
		t.Errorf("config snapshot = %+v", payload.Config)
	}
	if payload.Config.RetryAfter != 1 || payload.Config.WarmWindow != "5m0s" || payload.Config.MaxLeaseAge != "2h0m0s" {
		t.Errorf("config timings = %+v", payload.Config)
	}
}

func TestManagementUsageRefreshesMetadata(t *testing.T) {
	tm := newTestManager(t)
	tm.configure(`providers:
  codex:
    admission: 1
`)
	tm.host.setEntries()
	// Seed the cache with a miss.
	tm.afterAuth(afterAuthCall{RequestID: "r1", Metadata: sessionMetadata("codex-a", "")})
	// Newly added credential appears on the next usage call despite the 5s window.
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "codex-a", Provider: "codex", Label: "New"})
	status, body, _ := tm.managementGet("/v0/management/plugins/" + PluginID + "/usage")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if !strings.Contains(string(body), `"id":"codex-a"`) {
		t.Errorf("usage did not refresh credential metadata: %s", body)
	}
	if tm.host.authListCalls() < 2 {
		t.Errorf("usage endpoint did not call host.auth.list")
	}
}

func TestManagementResourceRoutesServeAssets(t *testing.T) {
	tm := newTestManager(t)
	for path, wantType := range map[string]string{
		"/v0/resource/plugins/" + PluginID + "/ui":     "text/html",
		"/v0/resource/plugins/" + PluginID + "/ui.js":  "text/javascript",
		"/v0/resource/plugins/" + PluginID + "/ui.css": "text/css",
	} {
		status, body, headers := tm.managementGet(path)
		if status != http.StatusOK || len(body) == 0 {
			t.Errorf("%s status=%d len=%d", path, status, len(body))
		}
		if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, wantType) {
			t.Errorf("%s Content-Type = %q, want %s", path, ct, wantType)
		}
		if !strings.Contains(headers.Get("Content-Security-Policy"), "default-src 'self'") {
			t.Errorf("%s missing CSP", path)
		}
	}
	status, _, _ := tm.managementGet("/v0/resource/plugins/" + PluginID + "/missing")
	if status != http.StatusNotFound {
		t.Errorf("missing asset status = %d, want 404", status)
	}
}

func TestManagementRegistrationDeclaresRoutesAndMenu(t *testing.T) {
	reg := managementRegistration()
	if len(reg.Routes) != 1 || reg.Routes[0].Method != http.MethodGet || reg.Routes[0].Path != "/plugins/"+PluginID+"/usage" {
		t.Errorf("routes = %+v", reg.Routes)
	}
	var uiMenu string
	for _, item := range reg.Resources {
		if item.Path == "/ui" {
			uiMenu = item.Menu
		}
	}
	if uiMenu == "" {
		t.Errorf("resource /ui must carry a menu entry: %+v", reg.Resources)
	}
	if uiMenu == PluginID {
		t.Errorf("menu entry should be a human title, got %q", uiMenu)
	}
}

func TestManagementUnknownRouteIs404(t *testing.T) {
	tm := newTestManager(t)
	status, _, _ := tm.managementGet("/v0/management/plugins/" + PluginID + "/nope")
	if status != http.StatusNotFound {
		t.Errorf("status = %d, want 404", status)
	}
}

func TestManagementUsageListFailureIsNotStale(t *testing.T) {
	tm := newTestManager(t)
	tm.configure("{providers: {codex: 2}, auths: {foo.json: 1, 'claude:apikey:abc': 1}}")
	usage := func() (p usagePayload) {
		t.Helper()
		_, body, _ := tm.managementGet("/v0/management/plugins/" + PluginID + "/usage")
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tm.host.setError(errors.New("down"))
	if p := usage(); p.ListOK || len(p.Stale) != 0 {
		t.Fatalf("failed listing: ok=%v stale=%v", p.ListOK, p.Stale)
	}
	// Host that lists no config API keys: only the file auth is provably gone.
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "bar.json", Provider: "gemini"})
	p := usage()
	if !p.ListOK || len(p.Stale) != 1 || p.Stale[0] != "foo.json" {
		t.Fatalf("ok=%v stale=%v", p.ListOK, p.Stale)
	}
	if len(p.Groups) != 2 || p.Groups[0].Provider != "codex" {
		t.Fatalf("configured provider without auths missing: %+v", p.Groups)
	}
	// Host that does list them: a missing config API key is stale.
	tm.host.setEntries(pluginapi.HostAuthFileEntry{ID: "claude:apikey:other", Provider: "claude"})
	if p := usage(); len(p.Stale) != 2 {
		t.Fatalf("stale = %v", p.Stale)
	}
}

func TestDisplayLabelIdentifiesConfigAPIKeys(t *testing.T) {
	for _, tc := range []struct {
		entry pluginapi.HostAuthFileEntry
		want  string
	}{
		{pluginapi.HostAuthFileEntry{ID: "codex:apikey:7dc6573b0774", Label: "codex-apikey", BaseURL: "https://user:pw@amr-link.open-design.ai/v1?k=x"}, "amr-link.open-design.ai"},
		{pluginapi.HostAuthFileEntry{ID: "gemini:apikey:7dc6573b0774", Label: "gemini-apikey"}, "gemini-apikey"},
		{pluginapi.HostAuthFileEntry{ID: "openai-compatibility:foo:7dc6573b0774", Label: "Foo", BaseURL: "https://example.com/v1"}, "Foo"},
		{pluginapi.HostAuthFileEntry{ID: "a.json", Label: "my-apikey", BaseURL: "https://example.com"}, "my-apikey"},
	} {
		if got := displayLabel(tc.entry); got != tc.want {
			t.Errorf("displayLabel(%q) = %q, want %q", tc.entry.ID, got, tc.want)
		}
	}
}
