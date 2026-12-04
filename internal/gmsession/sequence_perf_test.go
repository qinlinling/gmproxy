package gmsession

import (
	"fmt"
	"sync"
	"testing"
)

// newBenchSessionID builds a session ID that passes validateSessionID
// ("ses_" + 32 chars = 36 total).
func newBenchSessionID(i int) string {
	return fmt.Sprintf("ses_%032x", i)
}

func BenchmarkSequenceAllocatorNextParallel(b *testing.B) {
	allocator := NewSequenceAllocator()
	sessionID := newBenchSessionID(1)
	if err := allocator.Reset(sessionID); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := allocator.Next(sessionID, 1000); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSequenceAllocatorNextMultiSessionParallel(b *testing.B) {
	allocator := NewSequenceAllocator()
	const sessions = 32
	ids := make([]string, sessions)
	for i := range ids {
		ids[i] = newBenchSessionID(i)
		if err := allocator.Reset(ids[i]); err != nil {
			b.Fatal(err)
		}
	}
	var counter atomicUint64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			id := ids[(counter.Add(1)-1)%sessions]
			if _, err := allocator.Next(id, 1000); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSequenceAllocatorNextBatchParallel(b *testing.B) {
	allocator := NewSequenceAllocator()
	sessionID := newBenchSessionID(1)
	if err := allocator.Reset(sessionID); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := allocator.NextBatch(sessionID, 256); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// atomicUint64 is a tiny helper so the benchmark file does not depend on
// sync/atomic naming drift across Go versions.
type atomicUint64 struct {
	mu sync.Mutex
	v  uint64
}

func (a *atomicUint64) Add(delta uint64) uint64 {
	a.mu.Lock()
	a.v += delta
	v := a.v
	a.mu.Unlock()
	return v
}
