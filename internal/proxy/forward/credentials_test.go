package forward

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpstreamCredentialBoundary(t *testing.T) {
	const upstreamAuthorization = "Bearer test-only-upstream"
	tests := []struct {
		name, request, upstreamBody string
		authorization               string
		status                      int
		allowMockHeaders            bool
	}{
		{"normal", `{"model":"m"}`, `{"choices":[]}`, upstreamAuthorization, http.StatusOK, false},
		{"stream", `{"model":"m","stream":true}`, "data: [DONE]\n\n", upstreamAuthorization, http.StatusOK, false},
		{"anonymous mock", `{"model":"m"}`, `{"choices":[]}`, "", http.StatusOK, true},
		{"stream error", `{"model":"m","stream":true}`, "test-only-provider-error", upstreamAuthorization, http.StatusUnauthorized, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			type requestFacts struct {
				headers http.Header
				query   string
			}
			upstreamRequests := make(chan requestFacts, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamRequests <- requestFacts{headers: r.Header.Clone(), query: r.URL.RawQuery}
				w.Header().Set("Content-Type", r.Header.Get("Accept"))
				w.Header().Set("X-Auth", "test-only-upstream-metadata")
				w.Header().Set("Set-Cookie", "test-only=upstream")
				w.Header().Set("X-Provider-Private", "test-only-provider-metadata")
				w.Header().Set("Connection", "Content-Range")
				w.Header().Set("Content-Range", "bytes 0-1/2")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.upstreamBody))
			}))
			defer upstream.Close()

			const routeQuery = "api-version=fixture-version"
			proxy := New(StaticResolver{"m": {Endpoint: upstream.URL + "?" + routeQuery, Authorization: test.authorization}}, Config{AllowMockHeaders: test.allowMockHeaders})
			request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?api-version=client-version&client-option=fixture", strings.NewReader(test.request))
			request.Header.Set("Accept", "application/json")
			if strings.Contains(test.request, `"stream":true`) {
				request.Header.Set("Accept", "text/event-stream")
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "test-only-idempotency")
			request.Header.Set("X-Trace-Id", "test-only-trace")
			request.Header.Set("X-Mock-Size", "16")
			request.Header.Set("X-Mock-Secret", "test-only-unlisted")
			blocked := []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Auth", "X-VKey-Id", "X-Session-Id", "X-Seq", "X-Ts", "X-App", "X-User", "X-Api-Key", "X-Gateway-Secret"}
			for _, name := range blocked {
				request.Header.Set(name, "test-only-client-value")
			}
			response := httptest.NewRecorder()
			proxy.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			select {
			case received := <-upstreamRequests:
				if received.query != routeQuery {
					t.Error("upstream query differs from route configuration")
				}
				headers := received.headers
				for _, name := range blocked[1:] {
					if headers.Get(name) != "" {
						t.Errorf("upstream received %s", name)
					}
				}
				if headers.Get("Authorization") != test.authorization {
					t.Error("upstream authorization differs from route configuration")
				}
				if (headers.Get("X-Mock-Size") != "") != test.allowMockHeaders || headers.Get("X-Mock-Secret") != "" {
					t.Error("upstream received incorrect mock controls")
				}
				for _, name := range []string{"Accept", "Content-Type", "Idempotency-Key", "X-Trace-Id"} {
					if headers.Get(name) != request.Header.Get(name) {
						t.Errorf("upstream received incorrect %s", name)
					}
				}
			default:
				t.Fatal("upstream received no request")
			}
			for _, name := range []string{"Content-Range", "X-Auth", "Set-Cookie", "X-Provider-Private"} {
				if response.Header().Get(name) != "" {
					t.Errorf("downstream received %s", name)
				}
			}
			if strings.EqualFold(response.Header().Get("Connection"), "Content-Range") {
				t.Error("downstream received the upstream Connection value")
			}
			if test.status == http.StatusOK && response.Body.String() != test.upstreamBody {
				t.Error("successful response changed")
			}
			if test.status != http.StatusOK && (strings.Contains(response.Body.String(), test.upstreamBody) ||
				!strings.Contains(response.Body.String(), "UPSTREAM_STREAM_ERROR")) {
				t.Error("stream failure did not use the local error response")
			}
		})
	}
}

func TestUpstreamRedirectDoesNotContactRedirectTarget(t *testing.T) {
	var redirected atomic.Bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
	}))
	defer redirectTarget.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	proxy := New(StaticResolver{"m": {Endpoint: upstream.URL, Authorization: "Bearer test-only-upstream"}}, Config{})
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"model":"m"}`)))
	if response.Code != http.StatusBadGateway || redirected.Load() || response.Header().Get("Location") != "" {
		t.Fatal("upstream redirect crossed the route boundary")
	}
}
