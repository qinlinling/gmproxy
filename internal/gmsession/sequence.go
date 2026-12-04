package gmsession

import (
	"math"
	"sync"
)

// MaxSequenceBatchSize bounds one atomic batch allocation. The production
// adapter uses much smaller batches, while the limit prevents accidental or
// hostile callers from requesting unbounded slices.
const MaxSequenceBatchSize = 1 << 16

// SequenceAllocator owns monotonic per-session request sequence allocation.
// Sequence numbers start at one and are unique for the lifetime of a session.
type SequenceAllocator struct {
	mu     sync.Mutex
	states map[string]*sequenceState
}

type sequenceState struct {
	next uint64
}

func NewSequenceAllocator() *SequenceAllocator {
	return &SequenceAllocator{states: make(map[string]*sequenceState)}
}

func (a *SequenceAllocator) Reset(sessionID string) error {
	if err := validateSessionID(sessionID); err != nil {
		return newError(CodeAuthBadMessage, "invalid session_id", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.states[sessionID] = &sequenceState{}
	return nil
}

func (a *SequenceAllocator) ResetAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.states)
}

func (a *SequenceAllocator) Delete(sessionID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.states, sessionID)
}

// NextBatch atomically allocates count consecutive sequence numbers for one
// session. It does not take timestamps because each request context supplies
// its own timestamp independently.
func (a *SequenceAllocator) NextBatch(sessionID string, count int) ([]uint64, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid session_id", err)
	}
	if count <= 0 || count > MaxSequenceBatchSize {
		return nil, newError(CodeAuthBadMessage, "sequence batch count must be 1..65536", nil)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.states[sessionID]
	if state == nil {
		state = &sequenceState{}
		a.states[sessionID] = state
	}
	if uint64(count) > math.MaxUint64-state.next {
		return nil, newError(CodeInternal, "session sequence batch exhausted", nil)
	}
	first := state.next + 1
	state.next += uint64(count)
	out := make([]uint64, count)
	for i := range out {
		out[i] = first + uint64(i)
	}
	return out, nil
}

func (a *SequenceAllocator) Next(sessionID string, timestampMS int64) (uint64, error) {
	if err := validateSessionID(sessionID); err != nil {
		return 0, newError(CodeAuthBadMessage, "invalid session_id", err)
	}
	if timestampMS <= 0 {
		return 0, newError(CodeAuthBadMessage, "timestamp must be positive milliseconds", nil)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.states[sessionID]
	if state == nil {
		state = &sequenceState{}
		a.states[sessionID] = state
	}
	// Request timestamps may be generated concurrently and therefore arrive
	// out of order. Sequence uniqueness is independent of timestamp ordering;
	// absolute clock skew remains enforced by validateTimestamp.
	if state.next == math.MaxUint64 {
		return 0, newError(CodeInternal, "session sequence exhausted", nil)
	}
	state.next++
	return state.next, nil
}
