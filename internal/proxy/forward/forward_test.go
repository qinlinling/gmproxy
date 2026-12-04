package forward

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gmproxy/internal/proxy/resilience"
)

type timedRecorder struct {
	header  http.Header
	code    int
	body    bytes.Buffer
	flushes []time.Time
}

func newTimedRecorder() *timedRecorder {
	return &timedRecorder{header: make(http.Header), code: http.StatusOK}
}

func (r *timedRecorder) Header() http.Header { return r.header }

func (r *timedRecorder) WriteHeader(code int) {
	if r.code == http.StatusOK {
		r.code = code
	}
}

func (r *timedRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }

func (r *timedRecorder) Flush() { r.flushes = append(r.flushes, time.Now()) }

func testService(t *testing.T, upstreamURL string, config Config) *Service {
	t.Helper()
	resolver := StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstreamURL}, "mock-normal": {Model: "mock-normal", Upstream: "m12-mock", Endpoint: upstreamURL}, "mock-sse": {Model: "mock-sse", Upstream: "m12-mock", Endpoint: upstreamURL}}
	if config.Timeout == 0 {
		config.Timeout = time.Second
	}
	return New(resolver, config)
}

func jsonBody(model string, stream bool) io.Reader {
	body, _ := json.Marshal(map[string]any{"model": model, "stream": stream, "messages": []any{map[string]string{"role": "user", "content": "hello"}}})
	return bytes.NewReader(body)
}

func TestNormalJSONForwardAndTracePropagation(t *testing.T) {
	var gotPath, gotTrace string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTrace = r.Header.Get("X-Trace-Id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"}}]}`)
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	request.Header.Set("X-Trace-Id", "trc_forward_test")
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	if recorder.code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.code, recorder.body.String())
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotTrace != "trc_forward_test" {
		t.Fatalf("trace = %q", gotTrace)
	}
	if !strings.Contains(recorder.body.String(), `"content":"ok"`) {
		t.Fatalf("body = %q", recorder.body.String())
	}
}

func TestIdempotentRetryAndNonIdempotentSingleAttempt(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if calls.Load() < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{Retry: resilience.RetryPolicy{MaxAttempts: 3}})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	request.Header.Set("Idempotency-Key", "test-only-idempotent")
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)
	if recorder.code != http.StatusOK || calls.Load() != 3 {
		t.Fatalf("idempotent status=%d calls=%d body=%s", recorder.code, calls.Load(), recorder.body.String())
	}

	calls.Store(0)
	request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	recorder = newTimedRecorder()
	service.ServeHTTP(recorder, request)
	if recorder.code != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatalf("non-idempotent status=%d calls=%d", recorder.code, calls.Load())
	}
}

func TestUpstreamTimeoutMapsTo504(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{Timeout: 15 * time.Millisecond})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)
	if recorder.code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d body=%s", recorder.code, recorder.body.String())
	}
	if !strings.Contains(recorder.body.String(), "UPSTREAM_TIMEOUT") {
		t.Fatalf("body = %s", recorder.body.String())
	}
}

func TestThreeFailuresOpenCircuit(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{
		Retry:   resilience.RetryPolicy{MaxAttempts: 3},
		Breaker: resilience.Config{FailureThreshold: 3, OpenTimeout: 30 * time.Second},
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	request.Header.Set("Idempotency-Key", "test-only-circuit")
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)
	if recorder.code != http.StatusServiceUnavailable || calls.Load() != 3 {
		t.Fatalf("first request status=%d calls=%d", recorder.code, calls.Load())
	}

	request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", false))
	request.Header.Set("Idempotency-Key", "test-only-circuit")
	recorder = newTimedRecorder()
	service.ServeHTTP(recorder, request)
	if recorder.code != http.StatusServiceUnavailable || calls.Load() != 3 {
		t.Fatalf("open circuit status=%d calls=%d body=%s", recorder.code, calls.Load(), recorder.body.String())
	}
	if !strings.Contains(recorder.body.String(), "UPSTREAM_CIRCUIT_OPEN") {
		t.Fatalf("body = %s", recorder.body.String())
	}
}

func TestSSEChunksAreFlushedIncrementally(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, "data: chunk\n\n")
			flusher.Flush()
			time.Sleep(25 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	if recorder.code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.code, recorder.body.String())
	}
	if recorder.header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content-type = %q", recorder.header.Get("Content-Type"))
	}
	if !strings.Contains(recorder.body.String(), "data: [DONE]") {
		t.Fatalf("body = %q", recorder.body.String())
	}
	if len(recorder.flushes) < 3 {
		t.Fatalf("flushes = %d, want at least 3", len(recorder.flushes))
	}
	for i := 1; i < len(recorder.flushes); i++ {
		if recorder.flushes[i].Sub(recorder.flushes[i-1]) > 45*time.Millisecond {
			t.Fatalf("chunk flush interval too large: %s", recorder.flushes[i].Sub(recorder.flushes[i-1]))
		}
	}
}

func TestAbruptSSEUpstreamEmitsErrorFrame(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: partial\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	service := testService(t, upstream.URL, Config{})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	request.Header.Set("X-Trace-Id", "trc_stream_error")
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	body := recorder.body.String()
	if !strings.Contains(body, "event: error") || !strings.Contains(body, "trc_stream_error") {
		t.Fatalf("body = %q", body)
	}
	if !strings.Contains(body, "UPSTREAM_STREAM_CLOSED") {
		t.Fatalf("body = %q", body)
	}
}

type recordingHook struct {
	before, after, chunks int
}

func (h *recordingHook) BeforeForward(ctx context.Context, req *http.Request) (context.Context, error) {
	h.before++
	return ctx, nil
}

func (h *recordingHook) AfterForward(context.Context, Outcome) error {
	h.after++
	return nil
}

func (h *recordingHook) OnStreamChunk(_ context.Context, chunk []byte, _ StreamChunkInfo) ([]byte, error) {
	h.chunks++
	return append([]byte("hook:"), chunk...), nil
}

func (h *recordingHook) AfterStream(context.Context, StreamOutcome) error { return nil }

func TestHooksRunAroundForwardAndChunks(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	hook := &recordingHook{}
	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}}, Config{Timeout: time.Second}, Hooks{Forward: hook, Stream: hook})
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	if hook.before != 1 || hook.after != 1 || hook.chunks == 0 {
		t.Fatalf("hook counts before=%d after=%d chunks=%d", hook.before, hook.after, hook.chunks)
	}
	if !strings.Contains(recorder.body.String(), "hook:data: one") {
		t.Fatalf("body = %q", recorder.body.String())
	}
}
