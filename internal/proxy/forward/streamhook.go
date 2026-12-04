package forward

import "context"

// streamHookKey carries a per-request StreamHook through the request context
// so one shared Service - one http.Client, one Transport, one breaker group -
// can serve every request while each streaming request still encrypts with
// its own session encoder.
//
// The gateway stream path used to build a forward.Service per request, which
// cloned an http.Transport per request: zero upstream connection reuse, one
// TCP handshake per request, idle sockets retained for IdleConnTimeout
// (QPS x IdleConnTimeout worth of sockets), and breaker state reset on every
// request (the streaming path effectively had no circuit breaker).
type streamHookKey struct{}

// WithStreamHook attaches a per-request stream hook to ctx. copyStream reads
// it through the service-level ContextStreamHook.
func WithStreamHook(ctx context.Context, hook StreamHook) context.Context {
	return context.WithValue(ctx, streamHookKey{}, hook)
}

func streamHookFromContext(ctx context.Context) StreamHook {
	if ctx == nil {
		return nil
	}
	hook, _ := ctx.Value(streamHookKey{}).(StreamHook)
	return hook
}

// ContextStreamHook returns a StreamHook that delegates to the per-request
// hook attached with WithStreamHook. A Service built with it can be shared by
// streaming and non-streaming requests: the hook is only invoked on the
// streaming path, and without a per-request hook the chunks pass through
// unchanged.
func ContextStreamHook() StreamHook { return contextStreamHook{} }

type contextStreamHook struct{}

func (contextStreamHook) OnStreamChunk(ctx context.Context, chunk []byte, info StreamChunkInfo) ([]byte, error) {
	if hook := streamHookFromContext(ctx); hook != nil {
		return hook.OnStreamChunk(ctx, chunk, info)
	}
	return chunk, nil
}

func (contextStreamHook) AfterStream(ctx context.Context, outcome StreamOutcome) error {
	if hook := streamHookFromContext(ctx); hook != nil {
		return hook.AfterStream(ctx, outcome)
	}
	return nil
}
