package plugin

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// RawCaller issues one host callback RPC and returns the raw envelope bytes.
// It is satisfied by the C ABI shim in main.go and by fakes in tests.
type RawCaller func(method string, payload []byte) ([]byte, error)

// HostError is a decoded host callback failure. Host-provided text is never
// retained; only the plugin-owned method name and HTTP status survive.
type HostError struct {
	Method     string
	Code       string
	Message    string
	Retryable  bool
	HTTPStatus int
}

func (e *HostError) Error() string {
	if e == nil {
		return ""
	}
	if e.Method == "" {
		return "host callback failed"
	}
	return fmt.Sprintf("host callback %s failed", e.Method)
}

// Bridge wraps the host callback ABI with typed helpers. A single Bridge is
// safe for concurrent use.
type Bridge struct {
	call RawCaller
}

// NewBridge returns a bridge over the supplied raw caller.
func NewBridge(call RawCaller) *Bridge {
	return &Bridge{call: call}
}

func (b *Bridge) invoke(method string, request any, out any) error {
	if b == nil || b.call == nil {
		return fmt.Errorf("host bridge is unavailable")
	}
	var payload []byte
	if request != nil {
		encoded, errMarshal := json.Marshal(request)
		if errMarshal != nil {
			return fmt.Errorf("encode %s request", method)
		}
		payload = encoded
	}
	raw, errCall := b.call(method, payload)
	if errCall != nil {
		return &HostError{Method: method, Code: "host_call_failed", Message: "host callback failed"}
	}
	var env pluginabi.Envelope
	if errUnmarshal := json.Unmarshal(raw, &env); errUnmarshal != nil {
		return fmt.Errorf("decode %s response", method)
	}
	if !env.OK {
		hostErr := &HostError{Method: method, Code: "host_call_failed", Message: "host callback failed"}
		if env.Error != nil {
			hostErr.Retryable = env.Error.Retryable
			hostErr.HTTPStatus = env.Error.HTTPStatus
			hostErr.Code = env.Error.Code
		}
		return hostErr
	}
	if out != nil && len(env.Result) > 0 {
		if errUnmarshal := json.Unmarshal(env.Result, out); errUnmarshal != nil {
			return fmt.Errorf("decode %s result", method)
		}
	}
	return nil
}

// AuthList returns every credential known to the host. Only display metadata
// is consumed; credential material never reaches plugin state or management.
func (b *Bridge) AuthList() ([]pluginapi.HostAuthFileEntry, error) {
	var resp struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := b.invoke(pluginabi.MethodHostAuthList, struct{}{}, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

// Log forwards a structured log line to the host. Key material must never be
// placed in message or fields.
func (b *Bridge) Log(level, message string, fields map[string]any) error {
	req := map[string]any{"level": level, "message": message}
	if len(fields) > 0 {
		req["fields"] = fields
	}
	return b.invoke(pluginabi.MethodHostLog, req, nil)
}

// Refusal bodies grouped by client protocol family. Each body is a complete
// JSON document with no trailing newline.
const (
	refusalMessage = "credential concurrency limit exceeded"

	openAIRefusalBody = `{"error":{"message":"` + refusalMessage + `","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}`
	claudeRefusalBody = `{"type":"error","error":{"type":"rate_limit_error","message":"` + refusalMessage + `"}}`
	geminiRefusalBody = `{"error":{"code":429,"message":"` + refusalMessage + `","status":"RESOURCE_EXHAUSTED"}}`
)

// refusalBody selects the downstream error body for the interceptor's
// SourceFormat. OpenAI Chat, OpenAI Responses, Codex and any unknown format
// default to the OpenAI Chat shape.
func refusalBody(sourceFormat string) []byte {
	format := lowerTrim(sourceFormat)
	switch {
	case format == "claude" || hasPrefix(format, "claude"):
		return []byte(claudeRefusalBody)
	case isGeminiFamily(format):
		return []byte(geminiRefusalBody)
	default:
		return []byte(openAIRefusalBody)
	}
}

func isGeminiFamily(format string) bool {
	if format == "" {
		return false
	}
	if format == "gemini" || hasPrefix(format, "gemini-") || hasPrefix(format, "gemini_") {
		return true
	}
	if format == "antigravity" || hasPrefix(format, "antigravity-") || hasPrefix(format, "antigravity_") {
		return true
	}
	if format == "vertex" || hasPrefix(format, "vertex-") || format == "google" || hasPrefix(format, "google-") {
		return true
	}
	return false
}

func hasPrefix(value, prefix string) bool {
	return len(value) >= len(prefix) && value[:len(prefix)] == prefix
}

func lowerTrim(value string) string {
	start, end := 0, len(value)
	for start < end && (value[start] == ' ' || value[start] == '\t' || value[start] == '\n' || value[start] == '\r') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t' || value[end-1] == '\n' || value[end-1] == '\r') {
		end--
	}
	out := make([]byte, 0, end-start)
	for i := start; i < end; i++ {
		c := value[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

// refusalResponse builds a credential-scoped 429 termination. The credential is
// refused for this request only: the host tries the next candidate and keeps
// the credential out of cooldown and failure accounting.
func refusalResponse(retryAfter int, sourceFormat string) pluginapi.RequestInterceptResponse {
	if retryAfter < 0 {
		retryAfter = 0
	}
	headers := http.Header{
		"Retry-After":  []string{itoa(retryAfter)},
		"Content-Type": []string{"application/json"},
	}
	return pluginapi.RequestInterceptResponse{
		Terminate:       true,
		TerminateScope:  "credential",
		StatusCode:      http.StatusTooManyRequests,
		ResponseHeaders: headers,
		ResponseBody:    refusalBody(sourceFormat),
	}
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
