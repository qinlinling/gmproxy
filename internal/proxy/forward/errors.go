package forward

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
)

var (
	ErrUnknownModel       = errors.New("forward: unknown model")
	ErrMissingRoute       = errors.New("forward: route is missing endpoint")
	ErrMissingModel       = errors.New("forward: request model is missing")
	ErrRequestTooLarge    = errors.New("forward: request body exceeds limit")
	ErrUpstreamTimeout    = errors.New("forward: upstream timeout")
	ErrCircuitOpen        = errors.New("forward: upstream circuit is open")
	ErrClientDisconnected = errors.New("forward: client disconnected")
	ErrUpstreamClosed     = errors.New("forward: upstream stream closed before [DONE]")
)

// Error maps local forwarding failures to the project-wide HTTP error
// envelope. Cause is retained for callers that need classification but must
// never be rendered to clients.
type Error struct {
	Status  int
	Code    string
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Cause)
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Cause }

func newError(status int, code, message string, cause error) *Error {
	return &Error{Status: status, Code: code, Message: message, Cause: cause}
}

func mapError(err error) *Error {
	if err == nil {
		return nil
	}
	var fe *Error
	if errors.As(err, &fe) {
		return fe
	}
	switch {
	case errors.Is(err, ErrUnknownModel), errors.Is(err, ErrMissingModel):
		return newError(http.StatusNotFound, "MODEL_NOT_FOUND", "requested model is not configured", err)
	case errors.Is(err, ErrMissingRoute):
		return newError(http.StatusBadGateway, "UPSTREAM_ROUTE_INVALID", "upstream route is invalid", err)
	case errors.Is(err, ErrRequestTooLarge):
		return newError(http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "request body is too large", err)
	case errors.Is(err, ErrCircuitOpen):
		return newError(http.StatusServiceUnavailable, "UPSTREAM_CIRCUIT_OPEN", "upstream is temporarily unavailable", err)
	case errors.Is(err, ErrUpstreamTimeout):
		return newError(http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "upstream request timed out", err)
	case errors.Is(err, ErrClientDisconnected):
		return newError(499, "CLIENT_DISCONNECTED", "client closed the request", err)
	case errors.Is(err, ErrUpstreamClosed):
		return newError(http.StatusBadGateway, "UPSTREAM_STREAM_CLOSED", "upstream stream closed before completion", err)
	default:
		return newError(http.StatusBadGateway, "UPSTREAM_ERROR", "upstream request failed", err)
	}
}

type contextKey string

const (
	routeContextKey contextKey = "forward.route"
	traceContextKey contextKey = "forward.trace_id"
)

func WithRoute(ctx context.Context, route Route) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, routeContextKey, route)
}

func RouteFromContext(ctx context.Context) (Route, bool) {
	if ctx == nil {
		return Route{}, false
	}
	route, ok := ctx.Value(routeContextKey).(Route)
	return route, ok
}

func WithTraceID(ctx context.Context, traceID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceContextKey, traceID)
}

func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	traceID, _ := ctx.Value(traceContextKey).(string)
	return traceID
}

const defaultTraceHeader = "X-Trace-Id"

func traceIDFromRequest(r *http.Request, header string) string {
	if header == "" {
		header = defaultTraceHeader
	}
	if r == nil {
		return newTraceID()
	}
	if traceID := r.Header.Get(header); traceID != "" {
		return traceID
	}
	if traceID := TraceIDFromContext(r.Context()); traceID != "" {
		return traceID
	}
	return newTraceID()
}

func newTraceID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err == nil {
		return "trc_" + hex.EncodeToString(value[:])
	}
	return fmt.Sprintf("trc_%d", time.Now().UnixNano())
}

func clientDisconnected(err error, ctx context.Context) bool {
	return errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled))
}

func mapTransportError(err error, parent context.Context) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrUpstreamTimeout
	}
	if parent != nil && errors.Is(parent.Err(), context.DeadlineExceeded) {
		return ErrUpstreamTimeout
	}
	if clientDisconnected(err, parent) {
		return ErrClientDisconnected
	}
	return err
}
