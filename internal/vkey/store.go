package vkey

import (
	"context"
	"errors"
	"time"
)

var ErrStoreNotFound = errors.New("vkey: not found")

// Store is the durable Virtual Key repository. The production implementation
// is SQLite; tests can substitute a deterministic store without changing the
// service contract.
type Store interface {
	Create(ctx context.Context, record Record) error
	Get(ctx context.Context, vkeyID string) (Record, error)
	List(ctx context.Context, filter ListFilter) ([]Record, error)
	Transition(ctx context.Context, vkeyID string, from []State, to State, at time.Time) (Record, error)
	Close() error
}
