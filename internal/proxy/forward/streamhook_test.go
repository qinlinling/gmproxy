package forward

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type countingStreamHook struct {
	id     string
	chunks int
}

func (h *countingStreamHook) OnStreamChunk(_ context.Context, chunk []byte, _ StreamChunkInfo) ([]byte, error) {
	h.chunks++
	return append([]byte(h.id+":"), chunk...), nil
}

func (h *countingStreamHook) AfterStream(context.Context, StreamOutcome) error { return nil }

func sseUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			_, _ = w.Write([]byte("data: chunk\n\n"))
			flusher.Flush()
			time.Sleep(5 * time.Millisecond)
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		flusher.Flush()
	}))
	t.Cleanup(upstream.Close)
	return upstream
}

// One shared Service built with ContextStreamHook serves streaming requests
// while each request's own hook (carried in the context) transforms chunks.
func TestContextStreamHookDelegatesToPerRequestHook(t *testing.T) {
	upstream := sseUpstream(t)
	service := New(
		StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}},
		Config{Timeout: 2 * time.Second},
		Hooks{Stream: ContextStreamHook()},
	)

	hookA := &countingStreamHook{id: "A"}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	request = request.WithContext(WithStreamHook(request.Context(), hookA))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	if recorder.code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.code, recorder.body.String())
	}
	if hookA.chunks == 0 {
		t.Fatal("per-request stream hook was never invoked")
	}
	body := recorder.body.String()
	if !strings.Contains(body, "A:data: chunk") {
		t.Fatalf("per-request hook did not transform chunks: %q", body)
	}
	if !strings.Contains(body, "data: [DONE]") {
		t.Fatalf("stream did not complete: %q", body)
	}

	// A second request on the SAME service with a different per-request hook
	// must not observe the first hook's transformation.
	hookB := &countingStreamHook{id: "B"}
	request2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	request2 = request2.WithContext(WithStreamHook(request2.Context(), hookB))
	recorder2 := newTimedRecorder()
	service.ServeHTTP(recorder2, request2)

	if hookB.chunks == 0 {
		t.Fatal("second per-request stream hook was never invoked")
	}
	if strings.Contains(recorder2.body.String(), "A:") {
		t.Fatalf("second request leaked the first request's hook: %q", recorder2.body.String())
	}
	if !strings.Contains(recorder2.body.String(), "B:data: chunk") {
		t.Fatalf("second request did not use its own hook: %q", recorder2.body.String())
	}
}

// Without a per-request hook the shared service must pass chunks through
// unchanged, so non-streaming or hook-less deployments are unaffected.
func TestContextStreamHookPassesThroughWithoutPerRequestHook(t *testing.T) {
	upstream := sseUpstream(t)
	service := New(
		StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}},
		Config{Timeout: 2 * time.Second},
		Hooks{Stream: ContextStreamHook()},
	)

	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, request)

	if recorder.code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.code, recorder.body.String())
	}
	body := recorder.body.String()
	if !strings.Contains(body, "data: chunk") || strings.Contains(body, "hook:") {
		t.Fatalf("chunks were not passed through unchanged: %q", body)
	}
}

// The shared service must serve many streaming requests over one upstream
// connection pool: the gateway-level regression test (cmd/gateway) counts
// server-side accepted connections.
func TestSharedServiceServesManyStreamRequests(t *testing.T) {
	upstream := sseUpstream(t)
	service := New(
		StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}},
		Config{Timeout: 2 * time.Second},
		Hooks{Stream: ContextStreamHook()},
	)

	const requests = 6
	for i := 0; i < requests; i++ {
		hook := &countingStreamHook{id: "X"}
		request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true))
		request = request.WithContext(WithStreamHook(request.Context(), hook))
		recorder := newTimedRecorder()
		service.ServeHTTP(recorder, request)
		if recorder.code != http.StatusOK {
			t.Fatalf("request %d status = %d body=%s", i, recorder.code, recorder.body.String())
		}
		if hook.chunks == 0 {
			t.Fatalf("request %d did not invoke its per-request hook", i)
		}
	}
}
