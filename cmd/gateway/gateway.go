package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"gmproxy/internal/audit"

	"gmproxy/internal/ratelimit"
	"math"
	"sync/atomic"
	"unicode/utf8"

	"gmproxy/internal/gmcrypto/aead"
	"gmproxy/internal/gmcrypto/record"
	"gmproxy/internal/gmsession"

	"gmproxy/internal/proxy/forward"
	"gmproxy/internal/replay"
	"gmproxy/internal/vkey"
)

type gateway struct {
	sessions    *gmsession.Server
	forward     *forward.Service
	policies    *policies
	vkeys       *vkey.Service
	serverPub   []byte
	replay      *replay.Guard
	limiter     *ratelimit.Limiter
	audit       *audit.Service
	auditFailed atomic.Bool
	principals  map[string]principal
}

func newGateway(sessions *gmsession.Server, f *forward.Service, p *policies, vkeys *vkey.Service, pub []byte, a *audit.Service, ids map[string]principal) (*gateway, error) {
	c := p.current.Load().config.Policy.Session
	guard, err := replay.New(replay.Config{Window: time.Duration(c.ReplayWindowSec) * time.Second, Capacity: c.NonceCacheMax})
	if err != nil {
		return nil, err
	}
	return &gateway{sessions: sessions, forward: f, policies: p, vkeys: vkeys, serverPub: pub, replay: guard, limiter: ratelimit.New(nil), audit: a, principals: ids}, nil
}

func (g *gateway) handleServerInfo(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"protocol_version": gmsession.DomainPrefix,
		"key_modes":        []string{gmsession.KeyModeDerive, gmsession.KeyModePubEncrypt},
		"server_pub":       base64.StdEncoding.EncodeToString(g.serverPub),
	})
}

func (g *gateway) handleHandshake(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var hello gmsession.ClientHello
	if err := c.ShouldBindJSON(&hello); err != nil {
		writeError(c, http.StatusBadRequest, "AUTH_BAD_MESSAGE", "invalid handshake JSON")
		return
	}
	response, err := g.sessions.Handshake(hello)
	if err != nil {
		status, code, message := handshakeError(err)
		writeError(c, status, code, message)
		return
	}
	c.JSON(http.StatusOK, response)
}

func (g *gateway) handleChat(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, aead.DefaultMaxJSONBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeHTTPError(w, 413, "REQUEST_TOO_LARGE", "encrypted request is too large", traceID(r))
			return
		}
		writeHTTPError(w, http.StatusBadRequest, "INVALID_REQUEST", "read request body", traceID(r))
		return
	}
	rc, err := requestContext(r)
	if err != nil {
		writeHTTPError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error(), traceID(r))
		return
	}
	session, err := g.sessions.Lookup(rc.SessionID)
	if err != nil {
		writeHTTPError(w, http.StatusForbidden, "SESSION_INVALID", "session is not active", rc.TraceID)
		return
	}
	defer session.Close()
	vkeyID, secret, err := virtualKeyFromRequest(r)
	if err != nil {
		writeHTTPError(w, http.StatusUnauthorized, "AUTH_REQUIRED", "virtual key credentials are required", rc.TraceID)
		return
	}
	codec, err := aead.NewCodec(aead.Keys{EncKey: session.Keys.EncKey(), MacKey: session.Keys.MACKey()})
	if err != nil {
		writeHTTPError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "crypto codec unavailable", rc.TraceID)
		return
	}
	defer codec.Zeroize()
	plaintext, err := codec.DecodeRequest(rc, body, r.Header.Get("X-Auth"))
	if err != nil {
		// These errors originate after the outer MAC has been verified.
		if errors.Is(err, aead.ErrInvalidEnvelope) || errors.Is(err, aead.ErrAuthentication) {
			g.sessions.Invalidate(rc.SessionID)
		}
		writeHTTPError(w, 403, "AUTH_BAD_MESSAGE", "encrypted request rejected", rc.TraceID)
		return
	}
	rec, _ := r.Context().Value(auditKey{}).(*audit.Record)
	if rec != nil {
		rec.TraceID = rc.TraceID
		rec.SessionID = rc.SessionID
		rec.ReqBytes = len(plaintext)
		w.Header().Set("X-Trace-Id", rc.TraceID)
	}
	if err := g.replay.AcceptRequest(rc.SessionID, rc.Seq, time.UnixMilli(rc.TimestampMS)); err != nil {
		code := "REPLAY_DETECTED"
		if errors.Is(err, replay.ErrClockSkew) {
			code = "AUTH_CLOCK_SKEW"
		}
		writeHTTPErrorReason(w, http.StatusForbidden, code, replay.ErrorReason(err), "request replay or timestamp rejected", rc.TraceID)
		return
	}

	active := g.policies.current.Load()
	if len(plaintext) > active.config.Policy.Detection.L1Sync.MaxInputBytes {
		writeHTTPError(w, 413, "REQUEST_TOO_LARGE", "input exceeds policy limit", rc.TraceID)
		return
	}
	facts, err := parseChat(plaintext)
	if err != nil {
		writeHTTPError(w, 400, "INVALID_REQUEST", "invalid or unsupported text chat", rc.TraceID)
		return
	}
	id, ok := g.principals[session.ClientID]
	if !ok {
		id = principal{App: session.ClientID, User: session.ClientID}
	}
	decision, err := g.vkeys.Authorize(r.Context(), vkey.AuthorizationRequest{VKeyID: vkeyID, Secret: secret, App: id.App, User: id.User, Model: facts.Model, ClientIP: clientIP(r)})
	if err != nil {
		writeHTTPError(w, 503, "AUTH_UNAVAILABLE", "authorization unavailable", rc.TraceID)
		return
	}
	if !decision.Allowed {
		writeHTTPError(w, 403, "AUTH_FAILED", "virtual key authorization failed: "+decision.Code, rc.TraceID)
		return
	}
	source := facts.inspect().SourceText()
	tokens := utf8.RuneCountInString(source)
	if rec != nil {
		rec.Model = facts.Model
		rec.UserID = id.User
		rec.Tenant = id.App
		rec.VKeyID = decision.Record.VKeyID
		rec.TokensIn = tokens
		rec.Prompt = source
		rec.OmitPreview = true
	}
	limit := g.limiter.Allow(vkeyID, ratelimit.Policy{QPS: float64(decision.Record.RateLimitQPS), Burst: active.config.Policy.RateLimit.Burst, DailyTokens: decision.Record.QuotaTokensDay}, int64(tokens))
	if !limit.Allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(limit.RetryAfter.Seconds()))))
		writeHTTPErrorReason(w, 429, limit.Code, limit.Reason, "virtual key limit reached", rc.TraceID)
		return
	}
	prepared, verdict, err := facts.prepared(r.Context(), active.detector)
	if rec != nil {
		rec.PolicyFlags = verdict.Flags
		rec.Action = string(verdict.Action)
	}
	if err != nil {
		writeHTTPError(w, 500, "INTERNAL_ERROR", "request serialization failed", rc.TraceID)
		return
	}
	if prepared == nil {
		code := "SENSITIVE_DATA"
		for _, flag := range verdict.Flags {
			if strings.HasPrefix(flag, "PROMPT_INJECTION") {
				code = "PROMPT_INJECTION"
				break
			}
		}
		writeHTTPError(w, 403, code, "detection policy blocked request", rc.TraceID)
		return
	}
	route, err := g.policies.resolveAt(active, facts.Model)
	if err != nil {
		writeHTTPError(w, 400, "UNKNOWN_MODEL", "model has no configured upstream", rc.TraceID)
		return
	}
	request := r.WithContext(forward.WithPreparedBody(forward.WithRoute(r.Context(), route), prepared))
	request.Body = io.NopCloser(bytes.NewReader(prepared))
	request.ContentLength = int64(len(prepared))
	request.Header.Set("X-Trace-Id", rc.TraceID)
	request.Header.Set("X-Model-Name", facts.Model)
	if facts.Stream {
		request.Header.Set("X-Stream-Request", "1")
	} else {
		request.Header.Set("X-Stream-Request", "0")
	}
	if facts.Stream {
		g.forwardStream(w, request, session, rc)
		return
	}
	capture := newCaptureWriter()
	g.forward.ServeHTTP(capture, request)
	if capture.tooLarge {
		writeHTTPError(w, 502, "UPSTREAM_RESPONSE_TOO_LARGE", "response exceeds gateway limit", rc.TraceID)
		return
	}
	if rec != nil && rec.ErrCode == "UPSTREAM_ERROR" && capture.status >= 200 && capture.status < 300 {
		writeHTTPError(w, 502, "UPSTREAM_ERROR", "upstream response was incomplete", rc.TraceID)
		return
	}
	if capture.status == 0 {
		capture.status = http.StatusBadGateway
	}
	responseBody, auth, err := codec.EncodeResponse(rc, capture.body.Bytes())
	if err != nil {
		writeHTTPError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "response encryption failed", rc.TraceID)
		return
	}
	for key, values := range capture.header {
		for _, value := range values {
			if key != "X-Trace-Id" {
				w.Header().Add(key, value)
			}
		}
	}
	w.Header().Del("Content-Length")
	w.Header().Del("Transfer-Encoding")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Auth", auth)
	w.WriteHeader(capture.status)
	_, _ = w.Write(responseBody)
}

func (g *gateway) forwardStream(w http.ResponseWriter, r *http.Request, session gmsession.Session, rc aead.RequestContext) {
	encoder, err := record.NewStreamEncoder(session.Keys.EncKey(), rc.SessionID, rc.TraceID, 0)
	if err != nil {
		writeHTTPError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "stream encoder unavailable", rc.TraceID)
		return
	}
	// Reuse the shared forward Service (one upstream connection pool, one
	// breaker group) and pass this request's encryptor through the context.
	// Building a Service per request here used to clone an http.Transport per
	// request: no connection reuse, per-request TCP handshake and breaker
	// state reset on the streaming path.
	r = r.WithContext(forward.WithStreamHook(r.Context(), streamEncryptor{encoder: encoder}))
	g.forward.ServeHTTP(w, r)
}

type streamEncryptor struct{ encoder *record.StreamEncoder }

func (s streamEncryptor) OnStreamChunk(_ context.Context, chunk []byte, info forward.StreamChunkInfo) ([]byte, error) {
	return s.encoder.EncodeChunk(info.Final, chunk)
}

func (s streamEncryptor) AfterStream(ctx context.Context, out forward.StreamOutcome) error {
	if rec, _ := ctx.Value(auditKey{}).(*audit.Record); rec != nil {
		rec.Upstream = out.Upstream
		if out.Err != nil {
			rec.ErrCode = "STREAM_INCOMPLETE"
			rec.Action = "block"
		}
	}
	return nil
}

type captureWriter struct {
	header   http.Header
	body     bytes.Buffer
	tooLarge bool
	status   int
}

func newCaptureWriter() *captureWriter { return &captureWriter{header: make(http.Header)} }

func (c *captureWriter) Header() http.Header    { return c.header }
func (c *captureWriter) WriteHeader(status int) { c.status = status }
func (c *captureWriter) Write(p []byte) (int, error) {
	if len(p) > aead.DefaultMaxPlaintextBytes-c.body.Len() {
		c.tooLarge = true
		return 0, errors.New("upstream response exceeds maximum size")
	}
	return c.body.Write(p)
}

func requestContext(r *http.Request) (aead.RequestContext, error) {
	seq, err := strconv.ParseUint(r.Header.Get("X-Seq"), 10, 64)
	if err != nil {
		return aead.RequestContext{}, fmt.Errorf("invalid X-Seq")
	}
	ts, err := strconv.ParseInt(r.Header.Get("X-Ts"), 10, 64)
	if err != nil {
		return aead.RequestContext{}, fmt.Errorf("invalid X-Ts")
	}
	return aead.RequestContext{SessionID: r.Header.Get("X-Session-Id"), TraceID: traceID(r), Seq: seq, TimestampMS: ts, Method: r.Method, Path: r.URL.Path}, nil
}

func virtualKeyFromRequest(r *http.Request) (string, string, error) {
	id := strings.TrimSpace(r.Header.Get("X-VKey-Id"))
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return "", "", errors.New("missing authorization")
	}
	parts := strings.Fields(auth)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", "", errors.New("invalid bearer scheme")
	}
	value := parts[1]
	if id == "" {
		if parts := strings.SplitN(value, ":", 2); len(parts) == 2 {
			return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
		}
		if parts := strings.SplitN(value, ".", 2); len(parts) == 2 {
			return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
		}
		return "", "", errors.New("X-VKey-Id or vkey_id:secret is required")
	}
	return id, value, nil
}

func traceID(r *http.Request) string {
	if value := r.Header.Get("X-Trace-Id"); value != "" {
		return value
	}
	return "trc_missing"
}

func handshakeError(err error) (int, string, string) {
	var protocol *gmsession.ProtocolError
	if errors.As(err, &protocol) {
		return http.StatusForbidden, string(protocol.Code), protocol.Message
	}
	return http.StatusForbidden, "AUTH_BAD_SIG", "handshake rejected"
}

func writeError(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message, "trace_id": c.GetHeader("X-Trace-Id")}})
}

func writeHTTPError(w http.ResponseWriter, status int, code, message, trace string) {
	writeHTTPErrorReason(w, status, code, "", message, trace)
}

func writeHTTPErrorReason(w http.ResponseWriter, status int, code, reason, message, trace string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if rw, ok := w.(*observedResponse); ok {
		rw.record.ErrCode = code
		rw.record.Action = "block"
	}
	detail := map[string]string{"code": code, "message": message, "trace_id": trace}
	if reason != "" {
		detail["reason_code"] = reason
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": detail})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
