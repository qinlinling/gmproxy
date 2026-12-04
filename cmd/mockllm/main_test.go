package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServerIdleTimeoutMatchesLongSteadyRun(t *testing.T) {
	server := newMockServer(NewHandler(nil))
	if server.IdleTimeout < 5*time.Minute {
		t.Fatalf("IdleTimeout = %s, want at least 5m", server.IdleTimeout)
	}
	if server.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout = %s, want 5s", server.ReadHeaderTimeout)
	}
	if server.ReadTimeout != 30*time.Second {
		t.Fatalf("ReadTimeout = %s, want 30s", server.ReadTimeout)
	}
	if server.WriteTimeout != 60*time.Second {
		t.Fatalf("WriteTimeout = %s, want 60s", server.WriteTimeout)
	}
}

func TestNormalResponsesHaveExactContentBytes(t *testing.T) {
	for _, size := range []int{1024, 16384} {
		t.Run(string(rune(size)), func(t *testing.T) {
			handler := NewHandler(nil)
			body := `{"model":"mock-normal","messages":[{"role":"user","content":"test"}]}`
			request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?mock_size="+itoa(size), strings.NewReader(body))
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			var response struct {
				Choices []struct {
					Message struct {
						Content string `json:"content"`
					} `json:"message"`
				} `json:"choices"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if len(response.Choices) != 1 {
				t.Fatalf("choices = %d, want 1", len(response.Choices))
			}
			if got := len(response.Choices[0].Message.Content); got != size {
				t.Fatalf("content bytes = %d, want %d", got, size)
			}
		})
	}
}

func TestSSEStreamsChunkedDeterministicContent(t *testing.T) {
	handler := NewHandler(nil)
	body := `{"model":"mock-sse","stream":true,"messages":[{"role":"user","content":"test"}]}`
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?mock_size=1kb&mock_chunks=4", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("content-type = %q, want text/event-stream", got)
	}
	if !recorder.Flushed {
		t.Fatal("SSE response was not flushed incrementally")
	}
	payload := recorder.Body.String()
	if strings.Count(payload, "data: ") != 6 {
		t.Fatalf("data records = %d, want 6 including [DONE]", strings.Count(payload, "data: "))
	}
	if !strings.Contains(payload, `"finish_reason":"stop"`) || !strings.HasSuffix(payload, "data: [DONE]\n\n") {
		t.Fatalf("missing final SSE record: %q", payload)
	}
}

func TestControlledDelayIsApplied(t *testing.T) {
	handler := NewHandler(nil, WithDefaultDelay(20*time.Millisecond))
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"mock-normal"}`))
	recorder := httptest.NewRecorder()
	started := time.Now()
	handler.ServeHTTP(recorder, request)
	if elapsed := time.Since(started); elapsed < 15*time.Millisecond {
		t.Fatalf("elapsed = %s, want at least 15ms", elapsed)
	}
}

func TestLogsDoNotContainPromptOrOutput(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	handler := NewHandler(logger)
	body := `{"model":"mock-normal","messages":[{"role":"user","content":"TOP-SECRET-PROMPT"}]}`
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	logged := logs.String()
	if strings.Contains(logged, "TOP-SECRET-PROMPT") {
		t.Fatalf("log leaked prompt: %q", logged)
	}
	if strings.Contains(logged, "content=") {
		t.Fatalf("log includes response content field: %q", logged)
	}
}

func TestHealthIsUnauthenticatedAndMinimal(t *testing.T) {
	handler := NewHandler(nil)
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	body, _ := io.ReadAll(recorder.Body)
	if strings.Contains(string(body), "version") {
		t.Fatalf("health body exposes version: %q", body)
	}
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
