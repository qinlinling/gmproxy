package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gmproxy/internal/gmcrypto/aead"
	"gmproxy/internal/gmsession"
	"gmproxy/internal/keys"
	"gmproxy/internal/proxy/forward"
)

// The streaming path must reuse the shared forward Service (one upstream
// connection pool, one breaker group). Building a Service per streaming
// request - the behavior before the stage-2 hot-path fix - cloned an
// http.Transport per request, so each request opened its own upstream
// connection. This test counts server-side accepted connections: with the
// shared service N sequential stream requests reuse one connection.
func TestForwardStreamReusesSharedService(t *testing.T) {
	var accepted int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		for i := 0; i < 2; i++ {
			_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			flusher.Flush()
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&accepted, 1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	service := forward.New(
		forward.StaticResolver{"m": {Model: "m", Upstream: "u", Endpoint: upstream.URL}},
		forward.Config{Timeout: 5 * time.Second},
		forward.Hooks{Stream: forward.ContextStreamHook()},
	)
	g := &gateway{forward: service}

	const sessions = 4
	bodies := make([]string, 0, sessions)
	for i := 0; i < sessions; i++ {
		sessionID := fmt.Sprintf("sess-%d", i)
		enc := bytes.Repeat([]byte{byte(0x11 + i)}, keys.EncKeyBytes)
		mac := bytes.Repeat([]byte{byte(0x40 + i)}, keys.MACKeyBytes)
		sessionKeys, err := keys.NewSessionKeys(enc, mac)
		if err != nil {
			t.Fatalf("session keys: %v", err)
		}
		session := gmsession.Session{
			SessionID: sessionID,
			Keys:      sessionKeys,
			ExpiresAt: time.Now().Add(time.Minute),
			Sequences: gmsession.NewSequenceAllocator(),
		}
		rc := aead.RequestContext{SessionID: sessionID, TraceID: "trace-" + sessionID}

		request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m","stream":true}`))
		request.Header.Set("X-Model-Name", "m")
		request.Header.Set("X-Stream-Request", "1")
		recorder := httptest.NewRecorder()
		g.forwardStream(recorder, request, session, rc)

		if recorder.Code != http.StatusOK {
			t.Fatalf("session %s status = %d body=%s", sessionID, recorder.Code, recorder.Body.String())
		}
		// The stream encryptor turns each SSE chunk into an envelope; the
		// upstream "data: [DONE]" marker closes the stream with final=true.
		if !strings.Contains(recorder.Body.String(), `"final":true`) {
			t.Fatalf("session %s stream did not complete: %q", sessionID, recorder.Body.String())
		}
		bodies = append(bodies, recorder.Body.String())
	}

	// Each session encrypts with its own key, so the per-request encryptor
	// carried through the context must produce distinct responses.
	for i := 1; i < len(bodies); i++ {
		if bodies[i] == bodies[i-1] {
			t.Fatalf("session %d response identical to session %d: per-request encryptor not applied", i, i-1)
		}
	}

	if got := atomic.LoadInt32(&accepted); got > 2 {
		t.Fatalf("upstream accepted %d connections for %d sequential stream requests; the shared service must reuse one connection", got, sessions)
	}
}
