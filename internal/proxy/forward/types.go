package forward

import (
	"context"
	"net/http"
	"time"
)

// Route is the stable model-to-upstream contract consumed by the forward
// service. Endpoint is a base URL; Path is optional and defaults to the
// incoming request path.
type Route struct {
	Model    string
	Upstream string
	Endpoint string
	Path     string
	Timeout  time.Duration
	// Authorization is supplied by trusted upstream configuration.
	Authorization string
}

// RouteResolver resolves a model to one upstream route. M01 can adapt its
// policy router to this interface without coupling the forward package to
// policy/config types.
type RouteResolver interface {
	Resolve(model string) (Route, error)
}

type RouteResolverFunc func(model string) (Route, error)

func (f RouteResolverFunc) Resolve(model string) (Route, error) {
	if f == nil {
		return Route{}, ErrUnknownModel
	}
	return f(model)
}

// StaticResolver is useful for tests and deterministic deployments.
type StaticResolver map[string]Route

func (s StaticResolver) Resolve(model string) (Route, error) {
	route, ok := s[model]
	if !ok {
		return Route{}, ErrUnknownModel
	}
	return route, nil
}

// ForwardHook is called around the upstream operation. Implementations may
// decrypt/encrypt request or response material and enqueue audit records, but
// this package never imports any cryptographic library.
type ForwardHook interface {
	BeforeForward(ctx context.Context, req *http.Request) (context.Context, error)
	AfterForward(ctx context.Context, outcome Outcome) error
}

// preparedBodyKey carries an already-materialized request body through the
// request context so the service does not read and copy the payload a second
// time. The gateway decrypts the body exactly once and hands the plaintext
// over here.
type preparedBodyKey struct{}

// WithPreparedBody attaches a plaintext request body to ctx. readRequestBody
// uses it instead of re-reading r.Body. The bytes must not be mutated by the
// service; buildUpstreamRequest only reads them.
func WithPreparedBody(ctx context.Context, body []byte) context.Context {
	return context.WithValue(ctx, preparedBodyKey{}, body)
}

// preparedBodyFromContext returns the handed-over body, if any.
func preparedBodyFromContext(ctx context.Context) ([]byte, bool) {
	if ctx == nil {
		return nil, false
	}
	body, ok := ctx.Value(preparedBodyKey{}).([]byte)
	return body, ok
}

// StreamHook receives each complete upstream SSE event before it is flushed. The
// returned bytes replace that chunk; returning the input unchanged is valid.
type StreamHook interface {
	OnStreamChunk(ctx context.Context, chunk []byte, info StreamChunkInfo) ([]byte, error)
	AfterStream(ctx context.Context, outcome StreamOutcome) error
}

// Hooks allows M01 to attach request/response and streaming hooks independently.
type Hooks struct {
	Forward ForwardHook
	Stream  StreamHook
}

// Outcome is the non-sensitive summary passed to AfterForward and audit hooks.
type Outcome struct {
	TraceID    string
	Model      string
	Upstream   string
	StatusCode int
	Attempts   int
	Duration   time.Duration
	Stream     bool
	Bytes      int64
	Err        error
}

type StreamChunkInfo struct {
	TraceID    string
	Index      uint64
	ReceivedAt time.Time
	Final      bool
}

type StreamOutcome struct {
	Outcome
	Chunks uint64
}
