//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mockUpstream is a minimal HTTP server implemented over raw TCP so the test
// can observe every upstream request and hold responses open on demand.
type mockUpstream struct {
	ln net.Listener

	mu       sync.Mutex
	requests []capturedRequest
	// block, when non-nil, makes every non-stream request wait for the channel
	// to close after the test has observed the request arrive.
	block chan struct{}
	// blockLimit limits how many in-flight requests block. Zero means unlimited.
	blockLimit int
	blocked    int
	// streamBlock, when non-nil, keeps an SSE stream open until it closes.
	streamBlock chan struct{}
	// arrived receives the upstream credential of each arriving request.
	arrived chan string
	// streamStarted receives one token once the first SSE chunk was sent.
	streamStarted chan struct{}
}

type capturedRequest struct {
	Method  string
	Path    string
	Headers http.Header
	Body    []byte
}

type wireServer = mockUpstream
type claudeServer = mockUpstream

func newWireServer() (*wireServer, error) { return newMockUpstream(), nil }

func newClaudeServer() (*claudeServer, error) { return newMockUpstream(), nil }

func newMockUpstream() *mockUpstream {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	m := &mockUpstream{ln: ln, arrived: make(chan string, 64), streamStarted: make(chan struct{}, 8)}
	go m.serve()
	return m
}

func (m *mockUpstream) baseURL() string { return "http://" + m.ln.Addr().String() }

func (m *mockUpstream) Close() { _ = m.ln.Close() }

func (m *mockUpstream) serve() {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handle(conn)
	}
}

func (m *mockUpstream) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	body, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	m.mu.Lock()
	m.requests = append(m.requests, capturedRequest{
		Method:  req.Method,
		Path:    req.URL.Path,
		Headers: req.Header.Clone(),
		Body:    body,
	})
	block := m.block
	streamBlock := m.streamBlock
	if isStreamRequest(body) {
		// Streams write headers and a first chunk before any hold, so the test
		// can observe the stream in flight and then release it at the end.
		m.mu.Unlock()
		select {
		case m.arrived <- req.Header.Get("Authorization"):
		default:
		}
		writeStream(conn, streamBlock, m)
		return
	}
	shouldBlock := block != nil && (m.blockLimit == 0 || m.blocked < m.blockLimit)
	if shouldBlock {
		m.blocked++
	}
	m.mu.Unlock()
	select {
	case m.arrived <- req.Header.Get("Authorization"):
	default:
	}
	if shouldBlock {
		<-block
	}
	payload := responseBodyFor(req.URL.Path)
	status := http.StatusOK
	resp := &http.Response{
		StatusCode: status,
		Status:     "200 OK",
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type":   []string{"application/json"},
			"Content-Length": []string{strconv.Itoa(len(payload))},
			"Connection":     []string{"close"},
		},
		Body: io.NopCloser(strings.NewReader(string(payload))),
	}
	_ = resp.Write(conn)
}

func isStreamRequest(body []byte) bool {
	var decoded struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &decoded)
	return decoded.Stream
}

// writeStream emits an OpenAI chat-completions SSE stream: one content delta,
// a policy-driven wait while the hold channel is open, then finish_reason and
// [DONE].
func writeStream(conn net.Conn, block chan struct{}, m *mockUpstream) {
	write := func(chunk string) bool {
		_, err := conn.Write([]byte(chunk))
		return err == nil
	}
	if !write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n") {
		return
	}
	emit := func(data string) bool {
		frame := "data: " + data + "\n\n"
		return write(hexChunk(len(frame)) + frame + "\r\n")
	}
	if !emit(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"mock-model","choices":[{"index":0,"delta":{"role":"assistant","content":"o"},"finish_reason":null}]}`) {
		return
	}
	// Announce that the first chunk reached the client side of the bridge.
	select {
	case m.streamStarted <- struct{}{}:
	default:
	}
	if block != nil {
		<-block
	}
	if !emit(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"mock-model","choices":[{"index":0,"delta":{"content":"k"},"finish_reason":"stop"}]}`) {
		return
	}
	if !emit("[DONE]") {
		return
	}
	_, _ = conn.Write([]byte("0\r\n\r\n"))
}

func hexChunk(n int) string {
	return strconv.FormatInt(int64(n), 16) + "\r\n"
}

func responseBodyFor(path string) []byte {
	switch path {
	case "/chat/completions":
		return []byte(`{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"mock-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	case "/v1/messages":
		return []byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-mock","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	default:
		return []byte(`{"ok":true}`)
	}
}

// hold makes the next n requests wait until the returned release function is
// called. n <= 0 means every request waits.
func (m *mockUpstream) hold(n int) (release func()) {
	ch := make(chan struct{})
	m.mu.Lock()
	m.block = ch
	m.blockLimit = n
	m.blocked = 0
	m.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

// holdNext is hold with a fresh channel each time it is called. It is used by
// tests that want to wait for a request to arrive and only then decide whether
// to keep it in flight.
func (m *mockUpstream) holdNext() (release func()) {
	ch := make(chan struct{})
	m.mu.Lock()
	m.block = ch
	m.blockLimit = 0
	m.blocked = 0
	m.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

func (m *mockUpstream) releaseHold() {
	m.mu.Lock()
	m.block = nil
	m.blockLimit = 0
	m.blocked = 0
	m.streamBlock = nil
	m.mu.Unlock()
}

// holdStream keeps only SSE streams open until release is called. Non-stream
// requests complete immediately.
func (m *mockUpstream) holdStream() (release func()) {
	ch := make(chan struct{})
	m.mu.Lock()
	m.streamBlock = ch
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.streamBlock = nil
			m.mu.Unlock()
			close(ch)
		})
	}
}

func (m *mockUpstream) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func (m *mockUpstream) captured() []capturedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]capturedRequest, len(m.requests))
	copy(out, m.requests)
	return out
}

func (m *mockUpstream) reset() {
	m.mu.Lock()
	m.requests = nil
	m.mu.Unlock()
}

// waitArrival waits until one more upstream request arrived, returning the
// Authorization header it presented.
func (m *mockUpstream) waitArrival(t interface{ Fatalf(string, ...any) }, timeout time.Duration) string {
	select {
	case auth := <-m.arrived:
		return auth
	case <-time.After(timeout):
		t.Fatalf("mock upstream saw no request within %s", timeout)
		return ""
	}
}
