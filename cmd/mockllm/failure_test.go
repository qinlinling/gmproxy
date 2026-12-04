package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeterministicFailureModes(t *testing.T) {
	cases := []struct {
		failure string
		status  int
	}{
		{"bad_request", http.StatusBadRequest},
		{"unauthorized", http.StatusUnauthorized},
		{"forbidden", http.StatusForbidden},
		{"not_found", http.StatusNotFound},
		{"timeout", http.StatusGatewayTimeout},
		{"rate_limit", http.StatusTooManyRequests},
		{"internal", http.StatusInternalServerError},
		{"bad_gateway", http.StatusBadGateway},
		{"unavailable", http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.failure, func(t *testing.T) {
			handler := NewHandler(nil)
			body := `{"model":"mock-normal","mock_failure":"` + tc.failure + `","mock_delay_ms":1}`
			request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != tc.status {
				t.Fatalf("status = %d, want %d", recorder.Code, tc.status)
			}
			if got := recorder.Header().Get("X-Mock-Failure"); got != tc.failure {
				t.Fatalf("failure header = %q, want %q", got, tc.failure)
			}
			if got := recorder.Header().Get("X-Mock"); got != "true" {
				t.Fatalf("mock header = %q, want true", got)
			}
		})
	}
}

func TestMalformedJSONFaultIsDeterministic(t *testing.T) {
	handler := NewHandler(nil)
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?mock_failure=malformed_json", strings.NewReader(`{}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	if json.Valid(recorder.Body.Bytes()) {
		t.Fatalf("malformed fault unexpectedly returned valid JSON: %q", recorder.Body.String())
	}
	if got := recorder.Header().Get("X-Mock-Failure"); got != "malformed_json" {
		t.Fatalf("failure header = %q", got)
	}
}

func TestSSEMidstreamFaultStopsBeforeDone(t *testing.T) {
	handler := NewHandler(nil)
	body := `{"model":"mock-sse","stream":true,"mock_failure":"sse_midstream","mock_chunks":4}`
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?mock_size=1kb", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	payload := recorder.Body.String()
	if strings.Contains(payload, "data: [DONE]") {
		t.Fatalf("midstream fault included terminal record: %q", payload)
	}
	if strings.Contains(payload, `"finish_reason":"stop"`) {
		t.Fatalf("midstream fault included stop record: %q", payload)
	}
	if got := strings.Count(payload, "data: "); got != 1 {
		t.Fatalf("data records = %d, want exactly 1", got)
	}
}

func TestUnknownFailureModeIsRejected(t *testing.T) {
	handler := NewHandler(nil)
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"mock_failure":"explode"}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
}

func TestFailureLogsRemainSafe(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	handler := NewHandler(logger)
	body := `{"model":"mock-normal","messages":[{"role":"user","content":"TOP-SECRET-FAULT-PROMPT"}],"mock_failure":"internal"}`
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	logged := logs.String()
	if strings.Contains(logged, "TOP-SECRET-FAULT-PROMPT") {
		t.Fatalf("failure log leaked prompt: %q", logged)
	}
	if !strings.Contains(logged, "failure=internal") {
		t.Fatalf("failure log omitted safe failure mode: %q", logged)
	}
}
