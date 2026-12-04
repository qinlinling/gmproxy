package vkey

import (
	"context"
	"sync"
	"time"
)

// InvalidationEvent is emitted after a durable state transition. Workers must
// remove the named cache entry before the event handler returns.
type InvalidationEvent struct {
	VKeyID        string    `json:"vkey_id"`
	From          State     `json:"from"`
	To            State     `json:"to"`
	InvalidatedAt time.Time `json:"invalidated_at"`
}

type InvalidationHandler func(InvalidationEvent)

// InvalidationBus is the stable extension point for a process-local or
// distributed invalidation channel. The service always clears its own cache
// before Publish.
type InvalidationBus interface {
	Publish(context.Context, InvalidationEvent) error
	Subscribe(InvalidationHandler) (func(), error)
}

// LocalBus is an in-process bus used by a single gateway process. Multiple
// services can share it so each worker-local cache is cleared synchronously.
type LocalBus struct {
	mu       sync.RWMutex
	handlers map[int]InvalidationHandler
	nextID   int
}

func NewLocalBus() *LocalBus {
	return &LocalBus{handlers: make(map[int]InvalidationHandler)}
}

func (b *LocalBus) Publish(ctx context.Context, event InvalidationEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.RLock()
	handlers := make([]InvalidationHandler, 0, len(b.handlers))
	for _, handler := range b.handlers {
		handlers = append(handlers, handler)
	}
	b.mu.RUnlock()
	for _, handler := range handlers {
		handler(event)
	}
	return nil
}

func (b *LocalBus) Subscribe(handler InvalidationHandler) (func(), error) {
	if handler == nil {
		return nil, newError(CodeValidationFailed, "invalidation handler is required", nil)
	}
	b.mu.Lock()
	id := b.nextID
	b.nextID++
	b.handlers[id] = handler
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.handlers, id)
			b.mu.Unlock()
		})
	}, nil
}
