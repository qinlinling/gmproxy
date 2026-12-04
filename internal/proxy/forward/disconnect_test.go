package forward

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultTimeoutIsThirtySeconds(t *testing.T) {
	service := New(StaticResolver{}, Config{})
	if service.config.Timeout != 30*time.Second {
		t.Fatalf("timeout = %s, want 30s", service.config.Timeout)
	}
	if service.config.Retry.MaxAttempts != 3 {
		t.Fatalf("max attempts = %d, want 3", service.config.Retry.MaxAttempts)
	}
}

func TestClientDisconnectCleansUpUpstreamStream(t *testing.T) {
	firstChunk := make(chan struct{})
	upstreamCanceled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: before-disconnect\n\n")
		flusher.Flush()
		close(firstChunk)
		<-r.Context().Done()
		close(upstreamCanceled)
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", jsonBody("fin-llm", true)).WithContext(ctx)
	recorder := newTimedRecorder()
	done := make(chan struct{})
	go func() {
		service := testService(t, upstream.URL, Config{Timeout: time.Second})
		service.ServeHTTP(recorder, request)
		close(done)
	}()

	select {
	case <-firstChunk:
	case <-time.After(time.Second):
		t.Fatal("upstream did not emit first chunk")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("forward service did not stop after client disconnect")
	}
	select {
	case <-upstreamCanceled:
	case <-time.After(time.Second):
		t.Fatal("upstream request context was not cleaned up")
	}
	if strings.Contains(recorder.body.String(), "event: error") {
		t.Fatalf("client disconnect should not emit an error frame: %q", recorder.body.String())
	}
}
