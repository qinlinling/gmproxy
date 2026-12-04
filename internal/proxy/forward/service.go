package forward

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gmproxy/internal/proxy/resilience"
	"gmproxy/internal/proxy/sse"
)

// Service is a production-oriented OpenAI-compatible reverse proxy. It is an
// http.Handler so M01 can mount it behind the existing middleware chain.
type Service struct {
	resolver RouteResolver
	config   Config
	hooks    Hooks
	client   *http.Client
	breakers *resilience.Group
}

func New(resolver RouteResolver, config Config, hooks ...Hooks) *Service {
	config = config.withDefaults()
	client := config.HTTPClient
	if client == nil {
		client = defaultHTTPClient(config.Timeout)
	}
	upstreamClient := *client
	upstreamClient.Jar = nil
	upstreamClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var combined Hooks
	if len(hooks) > 0 {
		combined = hooks[0]
	}
	return &Service{
		resolver: resolver,
		config:   config,
		hooks:    combined,
		client:   &upstreamClient,
		breakers: resilience.NewGroup(config.Breaker),
	}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		writeJSONError(w, http.StatusInternalServerError, "FORWARD_NOT_READY", "forward service is not configured", traceIDFromRequest(r, defaultTraceHeader))
		return
	}
	started := time.Now()
	traceID := traceIDFromRequest(r, s.config.TraceHeader)
	r.Header.Set(s.config.TraceHeader, traceID)
	r = r.WithContext(WithTraceID(r.Context(), traceID))

	ctx := r.Context()
	if s.config.RequestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.config.RequestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
	}

	outcome := Outcome{TraceID: traceID}
	var stream bool
	var model string

	defer func() {
		outcome.Duration = time.Since(started)
		outcome.Stream = stream
		outcome.Model = model
		if s.hooks.Forward != nil {
			_ = s.hooks.Forward.AfterForward(context.WithoutCancel(ctx), outcome)
		}
	}()

	if s.hooks.Forward != nil {
		hookCtx, err := s.hooks.Forward.BeforeForward(ctx, r)
		if err != nil {
			outcome.Err = err
			writeJSONError(w, http.StatusBadRequest, "HOOK_ERROR", "request hook rejected the request", traceID)
			return
		}
		if hookCtx != nil {
			ctx = hookCtx
			r = r.WithContext(ctx)
		}
	}

	body, err := readRequestBody(r, s.config.MaxRequestBytes)
	if err != nil {
		outcome.Err = err
		writeJSONErrorFrom(w, err, traceID)
		return
	}
	facts := requestFactsFromRequest(r, body)
	model = facts.model
	if route, ok := RouteFromContext(ctx); ok && route.Model != "" {
		model = route.Model
	}
	if model == "" {
		model = r.Header.Get("X-Model-Name")
	}
	if model == "" {
		outcome.Err = ErrMissingModel
		writeJSONErrorFrom(w, ErrMissingModel, traceID)
		return
	}

	route, ok := RouteFromContext(ctx)
	if !ok {
		route, err = s.Resolve(model)
		if err != nil {
			outcome.Err = err
			writeJSONErrorFrom(w, err, traceID)
			return
		}
	}
	if strings.TrimSpace(route.Endpoint) == "" {
		outcome.Err = ErrMissingRoute
		writeJSONErrorFrom(w, ErrMissingRoute, traceID)
		return
	}
	if route.Model == "" {
		route.Model = model
	}
	outcome.Model = model
	outcome.Upstream = route.Upstream
	stream = facts.stream

	target, err := resolveTarget(route, r)
	if err != nil {
		outcome.Err = err
		writeJSONErrorFrom(w, err, traceID)
		return
	}

	response, cancelAttempt, attempts, err := s.do(ctx, r, target, body, route, model)
	outcome.Attempts = attempts
	if err != nil {
		outcome.Err = err
		if clientDisconnected(err, ctx) {
			return
		}
		writeJSONErrorFrom(w, err, traceID)
		return
	}
	defer cancelAttempt()
	defer response.Body.Close()

	outcome.StatusCode = response.StatusCode
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		outcome.Err = errors.New("upstream returned a redirect")
		writeJSONError(w, http.StatusBadGateway, "UPSTREAM_PROTOCOL_ERROR", "upstream redirect is not supported", traceID)
		return
	}
	if stream && (response.StatusCode < 200 || response.StatusCode >= 300) {
		outcome.Err = errors.New("upstream rejected the stream request")
		writeJSONError(w, response.StatusCode, "UPSTREAM_STREAM_ERROR", "upstream rejected the stream request", traceID)
		return
	}
	if stream && response.StatusCode >= 200 && response.StatusCode < 300 && !sse.IsContentType(response.Header.Get("Content-Type")) {
		outcome.Err = errors.New("upstream did not return text/event-stream")
		writeJSONErrorFrom(w, newError(http.StatusBadGateway, "UPSTREAM_PROTOCOL_ERROR", "upstream stream response has invalid content type", outcome.Err), traceID)
		return
	}

	if stream && response.StatusCode >= 200 && response.StatusCode < 300 {
		s.copyStream(w, r, response, cancelAttempt, traceID, &outcome)
		return
	}
	written, copyErr := copyResponse(w, response, traceID)
	outcome.Bytes = written
	if copyErr != nil {
		if clientDisconnected(copyErr, ctx) {
			outcome.Err = ErrClientDisconnected
		} else {
			outcome.Err = copyErr
		}
	}
}

func (s *Service) Resolve(model string) (Route, error) {
	if s.resolver == nil {
		return Route{}, ErrUnknownModel
	}
	route, err := s.resolver.Resolve(model)
	if err != nil {
		return Route{}, err
	}
	return route, nil
}

func (s *Service) do(ctx context.Context, original *http.Request, target *url.URL, body []byte, route Route, model string) (*http.Response, context.CancelFunc, int, error) {
	policy := s.config.Retry
	policy.IdempotencyHeader = s.config.IdempotencyHeader
	timeout := s.config.Timeout
	if route.Timeout > 0 {
		timeout = route.Timeout
	}
	breaker := s.breakers.ForRoute(route.Upstream, route.Endpoint, model)
	var lastErr error

	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, func() {}, attempt - 1, err
		}
		release, err := breaker.Acquire()
		if err != nil {
			return nil, func() {}, attempt - 1, ErrCircuitOpen
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := buildUpstreamRequest(attemptCtx, original, target, body, s.config, route.Authorization)
		if err != nil {
			cancel()
			release(false)
			return nil, func() {}, attempt, err
		}
		response, err := s.client.Do(req)
		if err != nil {
			cancel()
			release(false)
			lastErr = err
			if ctx.Err() != nil {
				return nil, func() {}, attempt, ctx.Err()
			}
			if policy.ShouldRetry(original, attempt, 0, err) {
				if err := waitBackoff(ctx, policy.Backoff, attempt); err != nil {
					return nil, func() {}, attempt, err
				}
				continue
			}
			return nil, func() {}, attempt, mapTransportError(err, ctx)
		}
		failed := isFailureStatus(response.StatusCode)
		release(!failed)
		if attempt < policy.MaxAttempts && policy.ShouldRetry(original, attempt, response.StatusCode, nil) {
			_ = response.Body.Close()
			cancel()
			lastErr = nil
			if attempt < policy.MaxAttempts {
				if err := waitBackoff(ctx, policy.Backoff, attempt); err != nil {
					return nil, func() {}, attempt, err
				}
				continue
			}
		}
		return response, cancel, attempt, nil
	}
	if lastErr == nil {
		lastErr = ErrUpstreamTimeout
	}
	return nil, func() {}, policy.MaxAttempts, mapTransportError(lastErr, ctx)
}

func isFailureStatus(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusTooManyRequests ||
		status >= http.StatusInternalServerError
}

func waitBackoff(ctx context.Context, backoff time.Duration, attempt int) error {
	if backoff <= 0 {
		return nil
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type requestFacts struct {
	model  string
	stream bool
}

func requestFactsFromBody(body []byte) requestFacts {
	var parsed struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if len(body) == 0 {
		return requestFacts{}
	}
	_ = json.Unmarshal(body, &parsed)
	return requestFacts{model: strings.TrimSpace(parsed.Model), stream: parsed.Stream}
}

func requestFactsFromRequest(r *http.Request, body []byte) requestFacts {
	if r != nil {
		model := strings.TrimSpace(r.Header.Get("X-Model-Name"))
		streamRaw := strings.TrimSpace(r.Header.Get("X-Stream-Request"))
		if model != "" && streamRaw != "" {
			return requestFacts{model: model, stream: streamRaw == "1" || strings.EqualFold(streamRaw, "true")}
		}
	}
	return requestFactsFromBody(body)
}

func readRequestBody(r *http.Request, limit int64) ([]byte, error) {
	if r == nil || r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil, nil
	}
	// A gateway that already materialized (e.g. decrypted) the body hands it
	// over through the context; use it instead of reading and copying again.
	if prepared, ok := preparedBodyFromContext(r.Context()); ok {
		if int64(len(prepared)) > limit {
			return nil, ErrRequestTooLarge
		}
		r.Body = io.NopCloser(bytes.NewReader(prepared))
		r.ContentLength = int64(len(prepared))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(prepared)), nil
		}
		return prepared, nil
	}
	defer r.Body.Close()
	capacity := r.ContentLength
	if capacity < 0 || capacity > limit {
		capacity = limit
	}
	buffer := bytes.NewBuffer(make([]byte, 0, capacity))
	if _, err := io.Copy(buffer, io.LimitReader(r.Body, limit+1)); err != nil {
		return nil, err
	}
	data := buffer.Bytes()
	if int64(len(data)) > limit {
		return nil, ErrRequestTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return data, nil
}

func resolveTarget(route Route, r *http.Request) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(route.Endpoint))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil {
		return nil, ErrMissingRoute
	}
	path := strings.TrimSpace(route.Path)
	if path == "" && r != nil && r.URL != nil {
		path = r.URL.Path
	}
	if path == "" {
		path = "/v1/chat/completions"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	base.Path = strings.TrimRight(base.Path, "/") + path
	return base, nil
}

func buildUpstreamRequest(ctx context.Context, original *http.Request, target *url.URL, body []byte, config Config, authorization string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, original.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	copyAllowedHeaders(req.Header, original.Header, func(name string) bool {
		switch name {
		case "Accept", "Content-Type", "Idempotency-Key":
			return true
		case "X-Mock-Size", "X-Mock-Delay-Ms", "X-Mock-Chunk-Delay-Ms", "X-Mock-Chunks", "X-Mock-Failure", "X-Mock-Stream":
			return config.AllowMockHeaders
		default:
			return false
		}
	})
	req.Header.Set("X-Trace-Id", TraceIDFromContext(ctx))
	req.Header.Set("User-Agent", config.UserAgent)
	if req.Header.Get("Idempotency-Key") == "" {
		req.Header.Del("Idempotency-Key")
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	req.ContentLength = int64(len(body))
	return req, nil
}
