package replay

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	DefaultWindow         = 300 * time.Second
	DefaultCapacity       = 1_000_000
	defaultTTLFactor      = 2
	defaultTTLGranularity = time.Second
	MaxSessionIDBytes     = 256
	expiryCleanupBatch    = 256
)

const (
	ReasonDuplicate         = "REPLAY_DUPLICATE"
	ReasonClockSkew         = "REPLAY_CLOCK_SKEW"
	ReasonCapacityExhausted = "REPLAY_CAPACITY_EXHAUSTED"
	ReasonInvalidEntry      = "REPLAY_INVALID_ENTRY"
)

var (
	ErrInvalidConfig = errors.New("replay: invalid config")
	ErrClockSkew     = errors.New("replay: timestamp outside replay window")
	ErrDuplicate     = errors.New("replay: duplicate sequence")
	ErrCapacity      = errors.New("replay: dedup capacity exhausted")
	ErrInvalidEntry  = errors.New("replay: invalid entry")
)

// ErrorReason maps replay classification errors to stable API reason codes.
// It intentionally returns an empty string for nil, config errors, and errors
// outside the replay classification contract.
func ErrorReason(err error) string {
	switch {
	case errors.Is(err, ErrDuplicate):
		return ReasonDuplicate
	case errors.Is(err, ErrClockSkew):
		return ReasonClockSkew
	case errors.Is(err, ErrCapacity):
		return ReasonCapacityExhausted
	case errors.Is(err, ErrInvalidEntry):
		return ReasonInvalidEntry
	default:
		return ""
	}
}

type Kind uint8

const (
	Request Kind = iota + 1
	Stream
)

type Config struct {
	Window   time.Duration
	TTL      time.Duration
	Capacity int
	Now      func() time.Time
}

type entryKey struct {
	kind    Kind
	session uint32
	seq     uint64
}

type entry struct {
	expiresAt  time.Time
	generation uint64
}

type expiryItem struct {
	key        entryKey
	expiresAt  time.Time
	generation uint64
}

type Guard struct {
	mu                   sync.Mutex
	window               time.Duration
	ttl                  time.Duration
	capacity             int
	now                  func() time.Time
	entries              map[entryKey]entry
	expiry               []expiryItem
	expiryHead           int
	nextExpiryGeneration uint64
	// Session IDs are interned to small dense indices: a long steady run
	// holds hundreds of thousands of live dedup entries, and storing the
	// session string per entry dominated the guard's retained heap.
	// sessionRefs counts live entries per interned index; when it drops to
	// zero the index is recycled through sessionFree, so the table stays
	// bounded by peak concurrent sessions under churn.
	sessionIDs   []string
	sessionRefs  []uint32
	sessionFree  []uint32
	sessionIndex map[string]uint32
}

func New(config Config) (*Guard, error) {
	if config.Window == 0 {
		config.Window = DefaultWindow
	}
	if config.Window <= 0 {
		return nil, ErrInvalidConfig
	}
	if config.TTL == 0 {
		config.TTL = defaultTTLFactor*config.Window + defaultTTLGranularity
	}
	if config.TTL <= 2*config.Window {
		return nil, fmt.Errorf("%w: TTL must exceed two replay windows", ErrInvalidConfig)
	}
	if config.Capacity == 0 {
		config.Capacity = DefaultCapacity
	}
	if config.Capacity < 1 {
		return nil, ErrInvalidConfig
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Guard{
		window:       config.Window,
		ttl:          config.TTL,
		capacity:     config.Capacity,
		now:          config.Now,
		entries:      make(map[entryKey]entry),
		expiry:       make([]expiryItem, 0),
		sessionIDs:   make([]string, 0, 8),
		sessionRefs:  make([]uint32, 0, 8),
		sessionIndex: make(map[string]uint32, 8),
	}, nil
}

// internLocked maps a session ID to a dense index. Interning is exact: the
// same string always maps to the same index while it has live entries, and
// distinct strings never share an index, so dedup semantics are identical to
// keying by the string itself. Released indices are recycled, bounding the
// table by peak concurrent sessions. Caller must hold g.mu.
func (g *Guard) internLocked(sessionID string) uint32 {
	if index, ok := g.sessionIndex[sessionID]; ok {
		return index
	}
	var index uint32
	if last := len(g.sessionFree); last > 0 {
		index = g.sessionFree[last-1]
		g.sessionFree = g.sessionFree[:last-1]
		g.sessionIDs[index] = sessionID
	} else {
		index = uint32(len(g.sessionIDs))
		g.sessionIDs = append(g.sessionIDs, sessionID)
		g.sessionRefs = append(g.sessionRefs, 0)
	}
	g.sessionIndex[sessionID] = index
	return index
}

func (g *Guard) AcceptRequest(sessionID string, seq uint64, timestamp time.Time) error {
	return g.Accept(Request, sessionID, seq, timestamp)
}

func (g *Guard) AcceptStream(sessionID string, streamSeq uint64, timestamp time.Time) error {
	return g.Accept(Stream, sessionID, streamSeq, timestamp)
}

func (g *Guard) Accept(kind Kind, sessionID string, seq uint64, timestamp time.Time) error {
	if kind != Request && kind != Stream {
		return ErrInvalidEntry
	}
	if sessionID == "" || len(sessionID) > MaxSessionIDBytes {
		return ErrInvalidEntry
	}
	if timestamp.IsZero() {
		return ErrInvalidEntry
	}
	now := g.now()
	delta := now.Sub(timestamp)
	if delta > g.window || delta < -g.window {
		return ErrClockSkew
	}
	expiry := now.Add(g.ttl)

	g.mu.Lock()
	defer g.mu.Unlock()
	// Interning must happen inside the lock and after any cleanup below:
	// cleanup can release a session index whose last entry just expired, and
	// an in-flight key must never reference an index that was freed in the
	// same critical section.
	g.cleanupExpiredLocked(now, expiryCleanupBatch)
	key := entryKey{kind: kind, session: g.internLocked(sessionID), seq: seq}
	if existing, ok := g.entries[key]; ok {
		if existing.expiresAt.After(now) {
			return ErrDuplicate
		}
		g.nextExpiryGeneration++
		existing.expiresAt = expiry
		existing.generation = g.nextExpiryGeneration
		g.entries[key] = existing
		g.appendExpiryLocked(expiryItem{
			key:        key,
			expiresAt:  expiry,
			generation: existing.generation,
		})
		return nil
	}
	if len(g.entries) >= g.capacity {
		g.cleanupExpiredLocked(now, -1)
		if len(g.entries) >= g.capacity {
			return ErrCapacity
		}
	}
	g.nextExpiryGeneration++
	state := entry{expiresAt: expiry, generation: g.nextExpiryGeneration}
	g.entries[key] = state
	g.sessionRefs[key.session]++
	g.appendExpiryLocked(expiryItem{
		key:        key,
		expiresAt:  expiry,
		generation: state.generation,
	})
	return nil
}

// releaseSessionLocked recycles an interned session index once its last live
// entry is gone, so long-running session churn cannot grow the intern table
// without bound. A returning session is interned again under a recycled
// index, which is safe because no entries with the old index survive. Caller
// must hold g.mu.
func (g *Guard) releaseSessionLocked(index uint32) {
	if int(index) >= len(g.sessionRefs) {
		return
	}
	if g.sessionRefs[index] == 0 {
		return
	}
	g.sessionRefs[index]--
	if g.sessionRefs[index] > 0 {
		return
	}
	if id := g.sessionIDs[index]; id != "" {
		delete(g.sessionIndex, id)
		g.sessionIDs[index] = ""
		g.sessionFree = append(g.sessionFree, index)
	}
}

func (g *Guard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cleanupExpiredLocked(g.now(), -1)
	return len(g.entries)
}

func (g *Guard) Cleanup() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	before := len(g.entries)
	g.cleanupExpiredLocked(now, -1)
	return before - len(g.entries)
}

func (g *Guard) appendExpiryLocked(item expiryItem) {
	g.expiry = append(g.expiry, item)
}

func (g *Guard) popExpiryLocked() {
	if g.expiryHead >= len(g.expiry) {
		g.expiry = nil
		g.expiryHead = 0
		return
	}
	g.expiry[g.expiryHead] = expiryItem{}
	g.expiryHead++
	if g.expiryHead == len(g.expiry) {
		g.expiry = nil
		g.expiryHead = 0
		return
	}
	if g.expiryHead >= 1024 && g.expiryHead*2 >= len(g.expiry) {
		g.expiry = append(g.expiry[:0], g.expiry[g.expiryHead:]...)
		g.expiryHead = 0
	}
}

// cleanupExpiredLocked lazily skips stale queue items and removes at most
// maxWork queue entries from the FIFO head. A negative maxWork performs an
// exact full pass for Len/Cleanup and exceptional capacity pressure.
func (g *Guard) cleanupExpiredLocked(now time.Time, maxWork int) int {
	if maxWork < 0 {
		return g.cleanupAllExpiredLocked(now)
	}
	removed := 0
	for work := 0; work < maxWork && g.expiryHead < len(g.expiry); work++ {
		item := g.expiry[g.expiryHead]
		state, ok := g.entries[item.key]
		stale := !ok ||
			state.generation != item.generation ||
			!state.expiresAt.Equal(item.expiresAt)
		if stale {
			g.popExpiryLocked()
			continue
		}
		if item.expiresAt.After(now) {
			break
		}
		g.popExpiryLocked()
		delete(g.entries, item.key)
		g.releaseSessionLocked(item.key.session)
		removed++
	}
	return removed
}

func (g *Guard) cleanupAllExpiredLocked(now time.Time) int {
	removed := 0
	kept := g.expiry[:0]
	for _, item := range g.expiry[g.expiryHead:] {
		state, ok := g.entries[item.key]
		if !ok ||
			state.generation != item.generation ||
			!state.expiresAt.Equal(item.expiresAt) {
			continue
		}
		if item.expiresAt.After(now) {
			kept = append(kept, item)
			continue
		}
		delete(g.entries, item.key)
		g.releaseSessionLocked(item.key.session)
		removed++
	}
	for index := len(kept); index < len(g.expiry); index++ {
		g.expiry[index] = expiryItem{}
	}
	g.expiry = kept
	g.expiryHead = 0
	return removed
}
