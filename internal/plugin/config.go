package plugin

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Limits bounds one credential's in-flight requests.
type Limits struct {
	Admission int `json:"admission"`
	Sticky    int `json:"sticky"`
}

// IsUnlimited reports whether the plugin must leave this credential untouched.
func (l Limits) IsUnlimited() bool {
	return l.Admission <= 0 && l.Sticky <= 0
}

// Config is one immutable plugin configuration snapshot.
type Config struct {
	Default     Limits
	Providers   map[string]Limits
	Auths       map[string]Limits
	WarmWindow  time.Duration
	RetryAfter  int
	MaxLeaseAge time.Duration
}

const (
	defaultWarmWindow  = 5 * time.Minute
	defaultRetryAfter  = 1
	defaultMaxLeaseAge = 2 * time.Hour
)

func defaultConfig() Config {
	return Config{
		Providers:   map[string]Limits{},
		Auths:       map[string]Limits{},
		WarmWindow:  defaultWarmWindow,
		RetryAfter:  defaultRetryAfter,
		MaxLeaseAge: defaultMaxLeaseAge,
	}
}

// Resolve returns the effective limits for an auth and the configuration level
// that supplied them. auths[id] wins over providers[provider], which wins over
// default; an explicit zero overrides every lower level.
func (c Config) Resolve(authID, provider string) (Limits, string) {
	if lim, ok := c.Auths[authID]; ok {
		if lim.IsUnlimited() {
			return lim, "unlimited"
		}
		return lim, "auth"
	}
	if provider = strings.TrimSpace(provider); provider != "" {
		if lim, ok := c.Providers[provider]; ok {
			if lim.IsUnlimited() {
				return lim, "unlimited"
			}
			return lim, "provider"
		}
	}
	if c.Default.IsUnlimited() {
		return c.Default, "unlimited"
	}
	return c.Default, "default"
}

// parseConfig decodes and validates the lifecycle config YAML. Host-owned keys
// (enabled, priority, store) are tolerated and ignored; unknown keys and
// unknown value shapes are rejected so a misspelling fails closed.
func parseConfig(configYAML []byte) (Config, error) {
	cfg := defaultConfig()
	trimmed := bytes.TrimSpace(configYAML)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return cfg, nil
	}

	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(configYAML))
	if err := dec.Decode(&doc); err != nil {
		return Config{}, errors.New("invalid config yaml")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("invalid config yaml")
	}
	if doc.Kind == 0 || len(doc.Content) != 1 {
		return Config{}, errors.New("config must be a mapping")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return Config{}, errors.New("config must be a mapping")
	}

	seen := make(map[string]bool)
	for i := 0; i+1 < len(root.Content); i += 2 {
		keyNode, valueNode := root.Content[i], root.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			return Config{}, errors.New("config keys must be strings")
		}
		key := keyNode.Value
		if seen[key] {
			return Config{}, fmt.Errorf("duplicate config key %q", key)
		}
		seen[key] = true
		switch key {
		case "enabled":
			if !isScalarTag(valueNode, "!!bool") {
				return Config{}, errors.New("enabled must be a boolean")
			}
		case "priority":
			if !isScalarTag(valueNode, "!!int") {
				return Config{}, errors.New("priority must be an integer")
			}
		case "store":
			if valueNode.Kind != yaml.MappingNode {
				return Config{}, errors.New("store must be a mapping")
			}
		case "default":
			lim, err := parseLimitsNode(valueNode, "default")
			if err != nil {
				return Config{}, err
			}
			cfg.Default = lim
		case "providers":
			providers, err := parseLimitsMapNode(valueNode, "providers")
			if err != nil {
				return Config{}, err
			}
			cfg.Providers = providers
		case "auths":
			auths, err := parseLimitsMapNode(valueNode, "auths")
			if err != nil {
				return Config{}, err
			}
			cfg.Auths = auths
		case "warm_window":
			d, err := parsePositiveDuration(valueNode, "warm_window")
			if err != nil {
				return Config{}, err
			}
			cfg.WarmWindow = d
		case "max_lease_age":
			d, err := parsePositiveDuration(valueNode, "max_lease_age")
			if err != nil {
				return Config{}, err
			}
			cfg.MaxLeaseAge = d
		case "retry_after":
			if !isScalarTag(valueNode, "!!int") {
				return Config{}, errors.New("retry_after must be an integer number of seconds")
			}
			n, err := strconv.Atoi(strings.TrimSpace(valueNode.Value))
			if err != nil {
				return Config{}, errors.New("retry_after must be an integer number of seconds")
			}
			if n < 0 {
				return Config{}, errors.New("retry_after must not be negative")
			}
			cfg.RetryAfter = n
		default:
			return Config{}, fmt.Errorf("unknown config key %q", key)
		}
	}
	return cfg, nil
}

func isScalarTag(node *yaml.Node, tag string) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Tag == tag
}

func parseLimitsMapNode(node *yaml.Node, field string) (map[string]Limits, error) {
	out := map[string]Limits{}
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s must be a mapping", field)
	}
	seen := make(map[string]bool)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" || strings.TrimSpace(keyNode.Value) == "" {
			return nil, fmt.Errorf("%s keys must be non-empty strings", field)
		}
		key := keyNode.Value
		if seen[key] {
			return nil, fmt.Errorf("%s contains duplicate key %q", field, key)
		}
		seen[key] = true
		lim, err := parseLimitsNode(valueNode, field+"."+key)
		if err != nil {
			return nil, err
		}
		out[key] = lim
	}
	return out, nil
}

func parseLimitsNode(node *yaml.Node, field string) (Limits, error) {
	if node == nil {
		return Limits{}, fmt.Errorf("%s has an unsupported value shape", field)
	}
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!int" {
			return Limits{}, fmt.Errorf("%s must be an integer or an {admission, sticky} mapping", field)
		}
		n, err := strconv.Atoi(strings.TrimSpace(node.Value))
		if err != nil {
			return Limits{}, fmt.Errorf("%s must be an integer", field)
		}
		if n < 0 {
			return Limits{}, fmt.Errorf("%s must not be negative", field)
		}
		return Limits{Admission: n}, nil
	}
	if node.Kind != yaml.MappingNode {
		return Limits{}, fmt.Errorf("%s must be an integer or an {admission, sticky} mapping", field)
	}
	var lim Limits
	seen := make(map[string]bool)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			return Limits{}, fmt.Errorf("%s keys must be strings", field)
		}
		key := keyNode.Value
		if seen[key] {
			return Limits{}, fmt.Errorf("%s contains duplicate key %q", field, key)
		}
		seen[key] = true
		if key != "admission" && key != "sticky" {
			return Limits{}, fmt.Errorf("%s has unknown key %q", field, key)
		}
		if !isScalarTag(valueNode, "!!int") {
			return Limits{}, fmt.Errorf("%s.%s must be an integer", field, key)
		}
		n, err := strconv.Atoi(strings.TrimSpace(valueNode.Value))
		if err != nil {
			return Limits{}, fmt.Errorf("%s.%s must be an integer", field, key)
		}
		if n < 0 {
			return Limits{}, fmt.Errorf("%s.%s must not be negative", field, key)
		}
		if key == "admission" {
			lim.Admission = n
		} else {
			lim.Sticky = n
		}
	}
	if lim.Admission == 0 && lim.Sticky > 0 {
		return Limits{}, fmt.Errorf("%s: admission must be greater than 0 when sticky is greater than 0", field)
	}
	return lim, nil
}

func parsePositiveDuration(node *yaml.Node, field string) (time.Duration, error) {
	if !isScalarTag(node, "!!str") {
		return 0, fmt.Errorf("%s must be a duration string such as 5m", field)
	}
	d, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", field)
	}
	return d, nil
}

// snapshot is the canonical JSON view of the current config for management.
type configSnapshot struct {
	Default     Limits            `json:"default"`
	Providers   map[string]Limits `json:"providers"`
	Auths       map[string]Limits `json:"auths"`
	WarmWindow  string            `json:"warm_window"`
	RetryAfter  int               `json:"retry_after"`
	MaxLeaseAge string            `json:"max_lease_age"`
}

func (c Config) snapshot() configSnapshot {
	providers := make(map[string]Limits, len(c.Providers))
	for k, v := range c.Providers {
		providers[k] = v
	}
	auths := make(map[string]Limits, len(c.Auths))
	for k, v := range c.Auths {
		auths[k] = v
	}
	return configSnapshot{
		Default:     c.Default,
		Providers:   providers,
		Auths:       auths,
		WarmWindow:  c.WarmWindow.String(),
		RetryAfter:  c.RetryAfter,
		MaxLeaseAge: c.MaxLeaseAge.String(),
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
