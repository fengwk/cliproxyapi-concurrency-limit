package plugin

import (
	"testing"
	"time"
)

func TestConfigParsingAndDefaults(t *testing.T) {
	cfg, err := parseConfig(nil)
	if err != nil {
		t.Fatalf("parseConfig(nil) error: %v", err)
	}
	if !cfg.Default.IsUnlimited() || len(cfg.Providers) != 0 || len(cfg.Auths) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.WarmWindow != 5*time.Minute || cfg.RetryAfter != 1 || cfg.MaxLeaseAge != 2*time.Hour {
		t.Fatalf("unexpected default timings: %+v", cfg)
	}
}

func TestConfigParsesShapesAndHostOwnedKeys(t *testing.T) {
	raw := []byte(`
enabled: true
priority: 3
store:
  id: cliproxyapi-concurrency-limit
default: 0
providers:
  codex:
    admission: 8
    sticky: 2
  commandcode: 2
auths:
  codex-foo@example.com.json:
    admission: 3
    sticky: 1
  unlimited.json: 0
warm_window: 30s
retry_after: 3
max_lease_age: 10m
`)
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig error: %v", err)
	}
	if cfg.Default.IsUnlimited() != true {
		t.Fatalf("default = %+v, want unlimited", cfg.Default)
	}
	if got := cfg.Providers["codex"]; got != (Limits{Admission: 8, Sticky: 2}) {
		t.Errorf("providers.codex = %+v", got)
	}
	if got := cfg.Providers["commandcode"]; got != (Limits{Admission: 2}) {
		t.Errorf("providers.commandcode = %+v", got)
	}
	if got := cfg.Auths["codex-foo@example.com.json"]; got != (Limits{Admission: 3, Sticky: 1}) {
		t.Errorf("auths override = %+v", got)
	}
	if got := cfg.Auths["unlimited.json"]; !got.IsUnlimited() {
		t.Errorf("unlimited auth = %+v", got)
	}
	if cfg.WarmWindow != 30*time.Second || cfg.RetryAfter != 3 || cfg.MaxLeaseAge != 10*time.Minute {
		t.Errorf("timings = %+v", cfg)
	}
}

func TestConfigResolutionPrecedence(t *testing.T) {
	cfg := Config{
		Default:   Limits{Admission: 4, Sticky: 1},
		Providers: map[string]Limits{"codex": {Admission: 8, Sticky: 2}, "zero": {}},
		Auths:     map[string]Limits{"a1": {Admission: 3, Sticky: 1}, "a2": {}},
	}
	cases := []struct {
		authID, provider string
		want             Limits
		level            string
	}{
		{"a1", "codex", Limits{Admission: 3, Sticky: 1}, "auth"},
		{"a2", "codex", Limits{}, "unlimited"},
		{"other", "codex", Limits{Admission: 8, Sticky: 2}, "provider"},
		{"other", "zero", Limits{}, "unlimited"},
		{"other", "unknown", Limits{Admission: 4, Sticky: 1}, "default"},
	}
	for _, tc := range cases {
		got, level := cfg.Resolve(tc.authID, tc.provider)
		if got != tc.want || level != tc.level {
			t.Errorf("Resolve(%q,%q) = (%+v,%q), want (%+v,%q)", tc.authID, tc.provider, got, level, tc.want, tc.level)
		}
	}
	// A missing provider at the auth level still uses auths[id], not default.
	cfg2 := Config{Default: Limits{Admission: 4}, Auths: map[string]Limits{"a": {Admission: 1}}}
	if got, level := cfg2.Resolve("a", ""); got.Admission != 1 || level != "auth" {
		t.Errorf("Resolve auth without provider = (%+v,%q)", got, level)
	}
}

func TestConfigValidationRejectsBadValues(t *testing.T) {
	bad := map[string]string{
		"negative int":        "default: -1",
		"negative admission":  "providers:\n  codex:\n    admission: -2",
		"negative sticky":     "providers:\n  codex:\n    sticky: -1",
		"sticky without adm":  "providers:\n  codex:\n    admission: 0\n    sticky: 2",
		"zero adm sticky":     "auths:\n  a.json:\n    sticky: 1",
		"invalid warm window": "warm_window: nope",
		"zero warm window":    "warm_window: 0s",
		"negative warm":       "warm_window: -5m",
		"invalid lease age":   "max_lease_age: soon",
		"negative retry":      "retry_after: -1",
		"fraction retry":      "retry_after: 1.5",
		"string default":      "default: \"3\"",
		"bool default":        "default: true",
		"list providers":      "providers: [1, 2]",
		"unknown key":         "unknown_field: 1",
		"unknown limit key":   "providers:\n  codex:\n    burst: 2",
		"duplicate default":   "default: 1\ndefault: 2",
		"bad enabled type":    "enabled: \"yes\"",
		"bad priority type":   "priority: high",
		"bad store type":      "store: text",
		"extra document":      "default: 1\n---\ndefault: 2",
	}
	for name, raw := range bad {
		if _, err := parseConfig([]byte(raw)); err == nil {
			t.Errorf("%s: parseConfig accepted invalid config %q", name, raw)
		}
	}
	// Oversell is explicitly allowed.
	if _, err := parseConfig([]byte("providers:\n  codex:\n    admission: 2\n    sticky: 5")); err != nil {
		t.Errorf("oversell rejected: %v", err)
	}
}

func TestRegistrationNegotiatesSchema(t *testing.T) {
	reg, err := registrationResponse(0)
	if err != nil {
		t.Fatalf("registrationResponse(0) error: %v", err)
	}
	if reg.SchemaVersion != 16 {
		t.Errorf("schema = %d, want 16", reg.SchemaVersion)
	}
	if !reg.Capabilities["request_interceptor"] || !reg.Capabilities["request_lifecycle_plugin"] || !reg.Capabilities["management_api"] {
		t.Errorf("missing required capabilities: %+v", reg.Capabilities)
	}
	if !reg.Capabilities["request_interceptor_omit_body_before"] || !reg.Capabilities["request_interceptor_omit_body_after"] {
		t.Errorf("missing omit-body capabilities: %+v", reg.Capabilities)
	}
	if len(reg.Capabilities) != 5 {
		t.Errorf("unexpected capabilities: %+v", reg.Capabilities)
	}

	reg10, err := registrationResponse(10)
	if err != nil {
		t.Fatalf("registrationResponse(10) error: %v", err)
	}
	if reg10.SchemaVersion != 10 {
		t.Errorf("schema for v8.0.80 host = %d, want 10", reg10.SchemaVersion)
	}
	if !reg10.Capabilities["request_interceptor_omit_body_after"] {
		t.Errorf("schema 10 host must still receive omit-body flags")
	}

	if _, err := registrationResponse(9); err == nil {
		t.Error("registrationResponse(9) accepted an unsupported host schema")
	}
}
