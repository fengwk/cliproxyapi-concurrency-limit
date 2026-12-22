//go:build integration

// Package integration drives a real CLIProxyAPI v8 host binary loading the
// cliproxyapi-concurrency-limit native plugin against local mock upstreams.
// The suite is black-box: it only imports the standard library and the CPA
// HTTP surface.
//
// Nothing here reaches a real upstream. Every credential is fake and every
// upstream is a loopback listener that never leaves the machine.
package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	pluginID      = "cliproxyapi-concurrency-limit"
	pluginVersion = "0.1.0"

	clientKey = "fake-client-key"
	mgmtKey   = "fake-management-password"

	compatName = "mockcompat"
	provider   = "openai-compatible-" + compatName

	keyAlpha = "fake-key-alpha"
	keyBeta  = "fake-key-beta"
)

func pluginLibName() string {
	switch runtime.GOOS {
	case "darwin":
		return pluginID + ".dylib"
	case "windows":
		return pluginID + ".dll"
	default:
		return pluginID + ".so"
	}
}

// pluginBuildRoot holds the once-built native plugin library.
var pluginBuildRoot string

// requireCPABinary enforces the runtime contract: with the integration tag set,
// a missing or non-executable CPA_BINARY is a hard failure, never a skip.
func requireCPABinary() (string, error) {
	raw := strings.TrimSpace(os.Getenv("CPA_BINARY"))
	if raw == "" {
		return "", errors.New("CPA_BINARY is required for integration tests (absolute path to a CLIProxyAPI v8 host binary); refusing to skip")
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("CPA_BINARY must be an absolute path, got %q", raw)
	}
	info, err := os.Stat(raw)
	if err != nil {
		return "", fmt.Errorf("CPA_BINARY %q is not accessible: %w", raw, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("CPA_BINARY %q is a directory, not an executable file", raw)
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("CPA_BINARY %q is not executable", raw)
	}
	return raw, nil
}

// repoRoot locates the plugin module root.
func repoRoot() (string, error) {
	if override := strings.TrimSpace(os.Getenv("PLUGIN_SOURCE")); override != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", fmt.Errorf("resolve PLUGIN_SOURCE: %w", err)
		}
		if _, errStat := os.Stat(filepath.Join(abs, "go.mod")); errStat != nil {
			return "", fmt.Errorf("PLUGIN_SOURCE %q has no go.mod: %w", abs, errStat)
		}
		return abs, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, errStat := os.Stat(filepath.Join(dir, "go.mod")); errStat == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not find repository root (go.mod) above the test working directory")
		}
		dir = parent
	}
}

// TestMain validates the runtime contract and builds the native plugin once.
func TestMain(m *testing.M) {
	if _, err := requireCPABinary(); err != nil {
		fmt.Fprintln(os.Stderr, "integration: "+err.Error())
		os.Exit(2)
	}
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration: "+err.Error())
		os.Exit(2)
	}
	build, err := os.MkdirTemp("", "cpa-cl-plugin-build-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration: "+err.Error())
		os.Exit(2)
	}
	if err := buildPlugin(root, build); err != nil {
		fmt.Fprintln(os.Stderr, "integration: "+err.Error())
		os.RemoveAll(build)
		os.Exit(2)
	}
	pluginBuildRoot = build
	code := m.Run()
	os.RemoveAll(build)
	os.Exit(code)
}

// buildPlugin compiles the c-shared native plugin into the store layout the host
// expects: <dir>/<goos>/<goarch>/cliproxyapi-concurrency-limit.<ext>.
func buildPlugin(root, outRoot string) error {
	dest := filepath.Join(outRoot, runtime.GOOS, runtime.GOARCH, pluginLibName())
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("prepare plugin output: %w", err)
	}
	cmd := exec.Command("go", "build", "-mod=readonly", "-buildmode=c-shared", "-trimpath", "-o", dest, ".")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("build native plugin in %s: %w\n%s", root, err, out)
	}
	if info, errStat := os.Stat(dest); errStat != nil || info.Size() == 0 {
		return fmt.Errorf("native plugin build produced no library at %s", dest)
	}
	return nil
}

// lockedBuffer is a thread-safe sink for captured host output.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// harness is a running CPA host with local mock upstreams.
type harness struct {
	t       *testing.T
	cpaBin  string
	dir     string
	authDir string
	port    int
	baseURL string
	wire    *wireServer
	claude  *wireServer
	cmd     *exec.Cmd
	stdout  *lockedBuffer
	stderr  *lockedBuffer

	mu      sync.Mutex
	stopped bool
	waitErr error
	done    chan struct{}
}

// harnessOptions configures the host YAML rendered for one test.
type harnessOptions struct {
	// pluginConfig is the YAML block under plugins.configs.cliproxyapi-concurrency-limit.
	pluginConfig string
	// upstreamBaseURL overrides the mock upstream used by config credentials.
	// Empty means the raw-TCP wire server.
	upstreamBaseURL string
	// claudeUpstreamBaseURL overrides the Claude mock base URL.
	claudeUpstreamBaseURL string
	// sessionAffinity toggles routing.session-affinity (default true).
	sessionAffinity *bool
	// strategy overrides routing.strategy (default round-robin).
	strategy string
}

// newHarness starts the mock upstreams and one CPA host with the given plugin
// config YAML, then registers teardown.
func newHarness(t *testing.T, opts harnessOptions) *harness {
	t.Helper()
	if opts.pluginConfig == "" {
		opts.pluginConfig = "default: 0\n"
	}
	wire, err := newWireServer()
	if err != nil {
		t.Fatalf("start mock wire upstream: %v", err)
	}
	claude, err := newClaudeServer()
	if err != nil {
		wire.Close()
		t.Fatalf("start mock claude upstream: %v", err)
	}
	h, err := startHost(t, wire, claude, opts, t.TempDir())
	if err != nil {
		wire.Close()
		claude.Close()
		t.Fatalf("start host: %v", err)
	}
	t.Cleanup(claude.Close)
	t.Cleanup(wire.Close)
	t.Cleanup(h.Stop)
	// Populate the plugin's credential cache up front (the management usage
	// endpoint refreshes host.auth.list) so tests exercise steady-state
	// provider resolution rather than the first-fetch race. Also wait for the
	// file watcher to attach the management config-reload hook: CPA starts
	// listening slightly before that, and a config PATCH in that window is
	// saved but not applied.
	h.seedAuthCache(t)
	return h
}

// seedAuthCache forces the plugin's host.auth.list cache to be populated before
// a test starts issuing concurrent requests, and waits until the host's config
// watcher has attached its management reload hook.
func (h *harness) seedAuthCache(t *testing.T) {
	t.Helper()
	status, _, raw := h.usage(t)
	if status != http.StatusOK {
		t.Fatalf("seed usage status = %d body %s", status, truncate(raw, 300))
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(h.stdout.String(), "file watcher started") {
		time.Sleep(25 * time.Millisecond)
	}
}

func startHost(t *testing.T, wire *wireServer, claude *claudeServer, opts harnessOptions, dir string) (*harness, error) {
	t.Helper()
	cpaBin, err := requireCPABinary()
	if err != nil {
		return nil, err
	}
	if pluginBuildRoot == "" {
		return nil, errors.New("plugin was not built (missing TestMain)")
	}
	pluginsDir := filepath.Join(dir, "plugins")
	if err := installPlugin(pluginsDir); err != nil {
		return nil, err
	}
	authDir := filepath.Join(dir, "auths")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	upstream := opts.upstreamBaseURL
	if upstream == "" {
		upstream = wire.baseURL()
	}
	claudeUpstream := opts.claudeUpstreamBaseURL
	if claudeUpstream == "" {
		claudeUpstream = claude.baseURL()
	}
	affinity := true
	if opts.sessionAffinity != nil {
		affinity = *opts.sessionAffinity
	}
	strategy := opts.strategy
	if strategy == "" {
		strategy = "round-robin"
	}
	configPath := filepath.Join(dir, "config.yaml")
	yaml := hostConfig(port, authDir, pluginsDir, upstream, claudeUpstream, opts.pluginConfig, affinity, strategy)
	if err := os.WriteFile(configPath, []byte(yaml), 0o600); err != nil {
		return nil, err
	}

	h := &harness{
		t:       t,
		cpaBin:  cpaBin,
		dir:     dir,
		authDir: authDir,
		port:    port,
		baseURL: baseURL,
		wire:    wire,
		claude:  claude,
		stdout:  &lockedBuffer{},
		stderr:  &lockedBuffer{},
		done:    make(chan struct{}),
	}

	cmd := exec.Command(cpaBin, "--config", configPath, "--local-model")
	cmd.Dir = dir
	cmd.Env = hostEnv(dir)
	cmd.Stdout = h.stdout
	cmd.Stderr = h.stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("exec %s: %w", cpaBin, err)
	}
	h.cmd = cmd
	go func() {
		waitErr := cmd.Wait()
		h.mu.Lock()
		h.waitErr = waitErr
		h.mu.Unlock()
		close(h.done)
	}()

	if err := h.awaitReady(15 * time.Second); err != nil {
		h.Stop()
		return nil, fmt.Errorf("%w\n--- host stdout ---\n%s\n--- host stderr ---\n%s", err, h.stdout.String(), h.stderr.String())
	}
	return h, nil
}

// installPlugin copies the prebuilt library into the host plugin store under the
// versioned filename the host store uses.
func installPlugin(pluginsDir string) error {
	name := pluginLibName()
	src := filepath.Join(pluginBuildRoot, runtime.GOOS, runtime.GOARCH, name)
	extension := filepath.Ext(name)
	installedName := strings.TrimSuffix(name, extension) + "-v" + pluginVersion + extension
	dst := filepath.Join(pluginsDir, runtime.GOOS, runtime.GOARCH, installedName)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create plugin dir: %w", err)
	}
	in, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read built plugin: %w", err)
	}
	if err := os.WriteFile(dst, in, 0o755); err != nil {
		return fmt.Errorf("install plugin: %w", err)
	}
	return nil
}

// hostConfig renders an isolated v8 config with fake credentials only. Two
// OpenAI-compatible credentials share one upstream; two Claude credentials
// share another. The plugin config is indented into the plugin instance block.
func hostConfig(port int, authDir, pluginsDir, upstream, claudeUpstream, pluginConfig string, affinity bool, strategy string) string {
	var plugin strings.Builder
	for _, line := range strings.Split(strings.TrimRight(pluginConfig, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		plugin.WriteString("      ")
		plugin.WriteString(line)
		plugin.WriteString("\n")
	}
	return fmt.Sprintf(`config-version: 8
server:
  host: "127.0.0.1"
  port: %d
management:
  allow-remote: false
  secret-key: %q
  disable-control-panel: true
  disable-auto-update-panel: true
access:
  api-keys:
    - %q
oauth:
  auth-dir: %q
routing:
  strategy: %s
  session-affinity: %t
  session-affinity-ttl: "1h"
  retry:
    request-retry: 3
    max-retry-credentials: 0
    max-retry-interval: 30
api-keys:
  openai-compatibility:
    - name: %q
      base-url: %q
      models:
        - name: "mock-model"
          alias: "mock-model"
      keys:
        - api-key: %q
        - api-key: %q
  claude:
    - name: claude-a
      base-url: %q
      models:
        - name: "claude-mock"
          alias: "claude-mock"
      keys:
        - api-key: "fake-claude-alpha"
    - name: claude-b
      base-url: %q
      models:
        - name: "claude-mock"
          alias: "claude-mock"
      keys:
        - api-key: "fake-claude-beta"
plugins:
  enabled: true
  dir: %q
  configs:
    %s:
      enabled: true
%s      store:
        id: %s
        name: Concurrency limit
        version: %q
        release-tag: %q
        repository: https://github.com/fengwk/cliproxyapi-concurrency-limit
        source-id: synthetic-store
        source-url: http://127.0.0.1/registry.json
        install:
          type: github-release
`, port, mgmtKey, clientKey, authDir, strategy, affinity, compatName, upstream, keyAlpha, keyBeta, claudeUpstream, claudeUpstream, pluginsDir, pluginID, plugin.String(), pluginID, pluginVersion, "v"+pluginVersion)
}

// hostEnv builds a minimal environment that cannot inherit production CPA
// secrets (no MANAGEMENT_PASSWORD, CPA_HOME, proxy variables or .env).
func hostEnv(home string) []string {
	env := []string{"HOME=" + home}
	for _, key := range []string{"PATH", "GOROOT", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	env = append(env, "NO_PROXY=*", "no_proxy=*")
	return env
}

// freePort reserves a loopback TCP port and releases it for the host to bind.
func freePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// awaitReady polls /healthz and then the authenticated /v1/models catalog.
func (h *harness) awaitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-h.done:
			return fmt.Errorf("host exited early: %v", h.waitError())
		default:
		}
		status, _, err := h.rawRequest(http.MethodGet, "/healthz", nil, nil)
		if err == nil && status == http.StatusOK {
			break
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("healthz status %d", status)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if time.Now().After(deadline) {
		return fmt.Errorf("host did not become ready: %v", lastErr)
	}
	status, body, err := h.rawRequest(http.MethodGet, "/v1/models", nil, map[string]string{"Authorization": "Bearer " + clientKey})
	if err != nil {
		return fmt.Errorf("readiness models request: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("readiness /v1/models status %d body %s", status, truncate(body, 400))
	}
	return nil
}

func (h *harness) waitError() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.waitErr
}

// Stop signals the host and waits a bounded time before killing only its own
// process.
func (h *harness) Stop() {
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return
	}
	h.stopped = true
	h.mu.Unlock()

	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Signal(os.Interrupt)
		select {
		case <-h.done:
		case <-time.After(10 * time.Second):
			_ = h.cmd.Process.Kill()
			select {
			case <-h.done:
			case <-time.After(5 * time.Second):
			}
		}
	}
}

// rawRequest performs one host HTTP call. Headers and body may be nil.
func (h *harness) rawRequest(method, path string, body []byte, headers map[string]string) (int, []byte, error) {
	status, _, data, err := h.rawRequestWithHeaders(method, path, body, headers)
	return status, data, err
}

func (h *harness) rawRequestWithHeaders(method, path string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, h.baseURL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

func (h *harness) httpClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second}
}

// managementHeaders returns the management auth header.
func managementHeaders() map[string]string {
	return map[string]string{"Authorization": "Bearer " + mgmtKey}
}

// usage calls the plugin management usage endpoint and decodes the JSON payload.
type usageAuth struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Provider  string `json:"provider"`
	Effective struct {
		Admission int `json:"admission"`
		Sticky    int `json:"sticky"`
	} `json:"effective"`
	Level string `json:"level"`
	InUse struct {
		Admission int `json:"admission"`
		Sticky    int `json:"sticky"`
	} `json:"in_use"`
}

type usagePayload struct {
	Auths  []usageAuth `json:"auths"`
	Groups []struct {
		Provider string      `json:"provider"`
		Auths    []usageAuth `json:"auths"`
	} `json:"groups"`
	Stale []string `json:"stale_auth_ids"`
}

func (h *harness) usage(t *testing.T) (int, usagePayload, []byte) {
	t.Helper()
	status, body, err := h.rawRequest(http.MethodGet, "/v0/management/plugins/"+pluginID+"/usage", nil, managementHeaders())
	if err != nil {
		t.Fatalf("usage request: %v", err)
	}
	var payload usagePayload
	if status == http.StatusOK {
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("decode usage: %v\n%s", err, truncate(body, 400))
		}
	}
	return status, payload, body
}

func usageFor(payload usagePayload, label string) (usageAuth, bool) {
	for _, auth := range payload.Auths {
		if auth.Label == label {
			return auth, true
		}
	}
	return usageAuth{}, false
}

// chatBody builds a minimal OpenAI Chat request body.
func chatBody(session string) []byte {
	body, _ := json.Marshal(map[string]any{
		"model":  "mock-model",
		"stream": false,
		"messages": []any{
			map[string]any{"role": "user", "content": "hello " + session},
		},
	})
	return body
}

// claudeBody builds a minimal Claude Messages request body.
func claudeBody(session string) []byte {
	body, _ := json.Marshal(map[string]any{
		"model":      "claude-mock",
		"max_tokens": 16,
		"messages": []any{
			map[string]any{"role": "user", "content": "hello " + session},
		},
	})
	return body
}

func truncate(data []byte, limit int) string {
	if len(data) <= limit {
		return string(data)
	}
	return string(data[:limit]) + "...(truncated)"
}
