package registry

import "sync"

// Registry is a concurrency-safe named middleware registry. M01 owns the
// ordering decision; modules register capabilities without importing each other.
type Registry[T any] struct {
	mu      sync.RWMutex
	entries map[string]T
	order   []string
}

func New[T any]() *Registry[T] {
	return &Registry[T]{entries: make(map[string]T)}
}

func (r *Registry[T]) Register(name string, value T) error {
	if r == nil || name == "" {
		return errInvalidName
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[name]; exists {
		return errDuplicate
	}
	r.entries[name] = value
	r.order = append(r.order, name)
	return nil
}

func (r *Registry[T]) Get(name string) (T, bool) {
	if r == nil {
		var zero T
		return zero, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	value, ok := r.entries[name]
	return value, ok
}

func (r *Registry[T]) Ordered() []T {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	values := make([]T, 0, len(r.order))
	for _, name := range r.order {
		values = append(values, r.entries[name])
	}
	return values
}

type registryError string

func (e registryError) Error() string { return string(e) }

const (
	errInvalidName registryError = "registry: invalid name"
	errDuplicate   registryError = "registry: duplicate name"
)
