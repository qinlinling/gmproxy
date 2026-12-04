package resilience

import (
	"context"
	"errors"
	"sync"
	"time"
)

// State is the observable circuit-breaker state.
type State int

const (
	StateClosed State = iota
	StateOpen
	StateHalfOpen
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateOpen:
		return "open"
	case StateHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

var ErrOpen = errors.New("resilience: circuit is open")

// Config controls the production default of three failures opening a circuit
// for 30 seconds, followed by a single half-open trial.
type Config struct {
	FailureThreshold int
	OpenTimeout      time.Duration
	Now              func() time.Time
}

func (c Config) withDefaults() Config {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 3
	}
	if c.OpenTimeout <= 0 {
		c.OpenTimeout = 30 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Breaker is safe for concurrent use. A half-open circuit admits one trial at a
// time; concurrent callers are rejected until that trial completes.
type Breaker struct {
	mu               sync.Mutex
	config           Config
	state            State
	failures         int
	openedAt         time.Time
	halfOpenInFlight bool
}

func NewBreaker(config Config) *Breaker {
	return &Breaker{config: config.withDefaults(), state: StateClosed}
}

// Acquire reserves permission to call upstream. The returned release function
// must be called exactly once with the outcome of that attempt.
func (b *Breaker) Acquire() (func(success bool), error) {
	if b == nil {
		return func(bool) {}, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.config.Now()
	switch b.state {
	case StateOpen:
		if now.Sub(b.openedAt) < b.config.OpenTimeout {
			return nil, ErrOpen
		}
		b.state = StateHalfOpen
		b.halfOpenInFlight = true
		return b.releaseLocked(), nil
	case StateHalfOpen:
		if b.halfOpenInFlight {
			return nil, ErrOpen
		}
		b.halfOpenInFlight = true
		return b.releaseLocked(), nil
	default:
		return b.releaseLocked(), nil
	}
}

func (b *Breaker) releaseLocked() func(bool) {
	var once sync.Once
	return func(success bool) {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.halfOpenInFlight = false
			if success {
				b.failures = 0
				b.state = StateClosed
				return
			}
			b.failures++
			if b.state == StateHalfOpen || b.failures >= b.config.FailureThreshold {
				b.state = StateOpen
				b.openedAt = b.config.Now()
				b.failures = b.config.FailureThreshold
			}
		})
	}
}

// Do executes fn under the breaker guard.
func (b *Breaker) Do(ctx context.Context, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := b.Acquire()
	if err != nil {
		return err
	}
	err = fn(ctx)
	release(err == nil)
	return err
}

func (b *Breaker) State() State {
	if b == nil {
		return StateClosed
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == StateOpen && b.config.Now().Sub(b.openedAt) >= b.config.OpenTimeout {
		return StateHalfOpen
	}
	return b.state
}

// Group keeps one breaker per upstream/model so one bad route does not open
// every route. Existing keys use a read lock on the hot path.
type groupKey struct {
	kind     uint8
	key      string
	upstream string
	endpoint string
	model    string
}

type Group struct {
	mu       sync.RWMutex
	config   Config
	breakers map[groupKey]*Breaker
}

func NewGroup(config Config) *Group {
	return &Group{config: config.withDefaults(), breakers: make(map[groupKey]*Breaker)}
}

func (g *Group) For(key string) *Breaker {
	return g.forKey(groupKey{kind: 1, key: key})
}

// ForRoute keeps route identity comparable without building a concatenated
// string on every request. It is isolated from For keys.
func (g *Group) ForRoute(upstream, endpoint, model string) *Breaker {
	return g.forKey(groupKey{
		kind:     2,
		upstream: upstream,
		endpoint: endpoint,
		model:    model,
	})
}

func (g *Group) forKey(key groupKey) *Breaker {
	if g == nil {
		return NewBreaker(Config{})
	}
	g.mu.RLock()
	breaker, ok := g.breakers[key]
	g.mu.RUnlock()
	if ok {
		return breaker
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	breaker, ok = g.breakers[key]
	if !ok {
		breaker = NewBreaker(g.config)
		g.breakers[key] = breaker
	}
	return breaker
}
