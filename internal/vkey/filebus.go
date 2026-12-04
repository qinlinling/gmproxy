package vkey

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// FileInvalidationBus is a cross-process invalidation channel for gateway and
// Admin processes sharing one local runtime directory. Each published event is
// appended as one JSON line before the transition returns. Consumers call Sync
// before cache lookup so a post-revoke request cannot reuse a stale entry.
//
// Sync is on the per-request Authorize hot path (500 QPS in the D-015 gate).
// The common case is lock-free: it stats the file and compares the size with
// the atomically published consumed offset, taking ioMu only when new bytes
// exist. Every request still stats the file, so a revoke published by the
// Admin process is observed by the very next request (immediate revocation
// semantics are unchanged); only the global serialization point is removed.
type FileInvalidationBus struct {
	path string

	ioMu sync.Mutex
	mu   sync.RWMutex

	// offset is the consumed byte offset, published atomically so the
	// lock-free fast path can decide whether anything is new.
	offset atomic.Int64

	handlers map[int]InvalidationHandler
	nextID   int
}

func NewFileInvalidationBus(path string) (*FileInvalidationBus, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("vkey invalidation path is required")
	}
	return &FileInvalidationBus{path: path, handlers: make(map[int]InvalidationHandler)}, nil
}

func (b *FileInvalidationBus) Publish(ctx context.Context, event InvalidationEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	b.ioMu.Lock()
	defer b.ioMu.Unlock()
	file, err := os.OpenFile(b.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(append(line, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	b.dispatch([]InvalidationEvent{event})
	return nil
}

func (b *FileInvalidationBus) Subscribe(handler InvalidationHandler) (func(), error) {
	if handler == nil {
		return nil, errors.New("invalidation handler is required")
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

// Sync reads only complete new event lines and dispatches them to local
// handlers. A partial final line is left unconsumed so a concurrent append
// cannot be skipped after a torn write.
//
// Fast path (no ioMu): stat the file and compare its size with the consumed
// offset. Every append grows the file, so an unchanged size proves there is
// nothing new. Slow path: re-check under ioMu (a concurrent drain may have
// consumed the bytes) and read the new complete lines.
func (b *FileInvalidationBus) Sync(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			b.offset.Store(0)
			return nil
		}
		return err
	}
	size := info.Size()
	offset := b.offset.Load()
	if size > offset {
		return b.syncLocked(ctx)
	}
	if size < offset {
		// Truncated or rotated: re-read from the start under the lock.
		return b.syncLocked(ctx)
	}
	return nil
}

// syncLocked serializes the read and advances the offset. It re-stats under
// the lock so a concurrent drain is not repeated and a truncation that
// happened after the caller's stat is still observed.
func (b *FileInvalidationBus) syncLocked(ctx context.Context) error {
	b.ioMu.Lock()
	defer b.ioMu.Unlock()
	info, err := os.Stat(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			b.offset.Store(0)
			return nil
		}
		return err
	}
	if info.Size() < b.offset.Load() {
		b.offset.Store(0)
	}
	if info.Size() <= b.offset.Load() {
		return nil
	}
	file, err := os.Open(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer file.Close()
	if _, err := file.Seek(b.offset.Load(), io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReader(file)
	var events []InvalidationEvent
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			b.offset.Add(int64(len(line)))
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				var event InvalidationEvent
				if json.Unmarshal([]byte(trimmed), &event) == nil {
					events = append(events, event)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return readErr
		}
	}
	b.dispatch(events)
	return nil
}

func (b *FileInvalidationBus) dispatch(events []InvalidationEvent) {
	if len(events) == 0 {
		return
	}
	b.mu.RLock()
	handlers := make([]InvalidationHandler, 0, len(b.handlers))
	for _, handler := range b.handlers {
		handlers = append(handlers, handler)
	}
	b.mu.RUnlock()
	for _, event := range events {
		for _, handler := range handlers {
			handler(event)
		}
	}
}
