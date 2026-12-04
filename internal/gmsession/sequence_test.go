package gmsession

import (
	"math"
	"sync"
	"testing"
	"time"

	"gmproxy/internal/replay"
)

func TestSequenceAllocatorUniquePerSessionAndTimestampLifecycle(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := allocator.Reset(sessionID); err != nil {
		t.Fatal(err)
	}
	for i, timestampMS := range []int64{1000, 1000, 1001} {
		seq, err := allocator.Next(sessionID, timestampMS)
		if err != nil {
			t.Fatal(err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("sequence=%d, want %d", seq, i+1)
		}
	}
	if seq, err := allocator.Next(sessionID, 999); err != nil || seq != 4 {
		t.Fatalf("out-of-order timestamp must not break sequence allocation: seq=%d err=%v", seq, err)
	}

	const otherSession = "ses_fedcba9876543210fedcba9876543210"
	if err := allocator.Reset(otherSession); err != nil {
		t.Fatal(err)
	}
	seq, err := allocator.Next(otherSession, 1000)
	if err != nil || seq != 1 {
		t.Fatalf("other session first sequence=%d err=%v, want 1", seq, err)
	}
}

func TestSequenceAllocatorNextBatchContiguousAndSessionScoped(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionA = "ses_0123456789abcdef0123456789abcdef"
	const sessionB = "ses_fedcba9876543210fedcba9876543210"
	if err := allocator.Reset(sessionA); err != nil {
		t.Fatal(err)
	}
	if err := allocator.Reset(sessionB); err != nil {
		t.Fatal(err)
	}
	first, err := allocator.NextBatch(sessionA, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := first, []uint64{1, 2, 3}; !equalSequences(got, want) {
		t.Fatalf("first batch=%v, want %v", got, want)
	}
	second, err := allocator.NextBatch(sessionA, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := second, []uint64{4, 5}; !equalSequences(got, want) {
		t.Fatalf("second batch=%v, want %v", got, want)
	}
	other, err := allocator.NextBatch(sessionB, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := other, []uint64{1, 2}; !equalSequences(got, want) {
		t.Fatalf("other session batch=%v, want %v", got, want)
	}
	for _, count := range []int{0, -1, MaxSequenceBatchSize + 1} {
		if _, err := allocator.NextBatch(sessionA, count); ErrorCodeOf(err) != CodeAuthBadMessage {
			t.Fatalf("count=%d error=%v, want AUTH_BAD_MESSAGE", count, err)
		}
	}
}

func TestSequenceAllocatorNextBatchIsAtomicAcrossConcurrency(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := allocator.Reset(sessionID); err != nil {
		t.Fatal(err)
	}
	const workers, batchSize = 32, 7
	var wg sync.WaitGroup
	batches := make(chan []uint64, workers)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			batch, err := allocator.NextBatch(sessionID, batchSize)
			if err != nil {
				t.Error(err)
				return
			}
			batches <- batch
		}()
	}
	wg.Wait()
	close(batches)
	seen := make(map[uint64]struct{}, workers*batchSize)
	count := 0
	for batch := range batches {
		if len(batch) != batchSize {
			t.Fatalf("batch length=%d, want %d", len(batch), batchSize)
		}
		for i, seq := range batch {
			if i > 0 && seq != batch[i-1]+1 {
				t.Fatalf("non-consecutive batch=%v", batch)
			}
			if _, exists := seen[seq]; exists {
				t.Fatalf("duplicate sequence %d", seq)
			}
			seen[seq] = struct{}{}
			count++
		}
	}
	if count != workers*batchSize {
		t.Fatalf("allocated=%d, want %d", count, workers*batchSize)
	}
}

func TestSequenceAllocatorNextBatchRejectsOverflowWithoutPartialAllocation(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := allocator.Reset(sessionID); err != nil {
		t.Fatal(err)
	}
	allocator.states[sessionID].next = math.MaxUint64 - 1
	if _, err := allocator.NextBatch(sessionID, 2); ErrorCodeOf(err) != CodeInternal {
		t.Fatalf("overflow error=%v, want INTERNAL", err)
	}
	if got := allocator.states[sessionID].next; got != math.MaxUint64-1 {
		t.Fatalf("overflow changed state to %d", got)
	}
}

func TestSessionBatchAPIsUseAllocator(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := allocator.Reset(sessionID); err != nil {
		t.Fatal(err)
	}
	serverSession := Session{SessionID: sessionID, Sequences: allocator}
	batch, err := serverSession.NextBatch(2)
	if err != nil || !equalSequences(batch, []uint64{1, 2}) {
		t.Fatalf("server batch=%v err=%v", batch, err)
	}
	clientSession := ClientSession{SessionID: sessionID, Sequences: allocator}
	batch, err = clientSession.NextBatch(2)
	if err != nil || !equalSequences(batch, []uint64{3, 4}) {
		t.Fatalf("client batch=%v err=%v", batch, err)
	}
	clientSession.Close()
	if _, err := clientSession.NextBatch(1); err == nil {
		t.Fatal("closed client session accepted batch allocation")
	}
}

func equalSequences(got, want []uint64) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestSequenceAllocatorConcurrentUniqueness(t *testing.T) {
	allocator := NewSequenceAllocator()
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := allocator.Reset(sessionID); err != nil {
		t.Fatal(err)
	}
	const workers, perWorker = 32, 200
	var wg sync.WaitGroup
	seqs := make(chan uint64, workers*perWorker)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				seq, err := allocator.Next(sessionID, int64(1000+i))
				if err != nil {
					t.Error(err)
					return
				}
				seqs <- seq
			}
		}()
	}
	wg.Wait()
	close(seqs)
	seen := make(map[uint64]struct{}, workers*perWorker)
	for seq := range seqs {
		if _, exists := seen[seq]; exists {
			t.Fatalf("duplicate session sequence %d", seq)
		}
		seen[seq] = struct{}{}
	}
	if len(seen) != workers*perWorker {
		t.Fatalf("unique sequences=%d, want %d", len(seen), workers*perWorker)
	}
}

func TestReplayErrorClassesAndSessionScopedSequenceUniqueness(t *testing.T) {
	now := time.UnixMilli(1760000000000)
	clock, err := replay.New(replay.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := clock.AcceptRequest("ses_clock", 1, now.Add(replay.DefaultWindow+time.Millisecond)); !errorsIs(err, replay.ErrClockSkew) {
		t.Fatalf("clock skew error=%v", err)
	}
	duplicate, err := replay.New(replay.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := duplicate.AcceptRequest("ses_duplicate", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := duplicate.AcceptRequest("ses_duplicate", 1, now); !errorsIs(err, replay.ErrDuplicate) {
		t.Fatalf("duplicate error=%v", err)
	}
	capacity, err := replay.New(replay.Config{Capacity: 1, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := capacity.AcceptRequest("ses_capacity_1", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := capacity.AcceptRequest("ses_capacity_2", 1, now); !errorsIs(err, replay.ErrCapacity) {
		t.Fatalf("capacity error=%v", err)
	}
	invalid, err := replay.New(replay.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := invalid.AcceptRequest("", 1, now); !errorsIs(err, replay.ErrInvalidEntry) {
		t.Fatalf("invalid entry error=%v", err)
	}
	scoped, err := replay.New(replay.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := scoped.AcceptRequest("ses_a", 7, now); err != nil {
		t.Fatal(err)
	}
	if err := scoped.AcceptRequest("ses_b", 7, now); err != nil {
		t.Fatalf("same sequence in distinct sessions must be unique: %v", err)
	}
	if err := scoped.AcceptRequest("ses_a", 7, now); !errorsIs(err, replay.ErrDuplicate) {
		t.Fatalf("same session sequence must be duplicate: %v", err)
	}
	reasons := map[string]struct{}{
		replay.ErrorReason(replay.ErrDuplicate):    {},
		replay.ErrorReason(replay.ErrClockSkew):    {},
		replay.ErrorReason(replay.ErrCapacity):     {},
		replay.ErrorReason(replay.ErrInvalidEntry): {},
	}
	if len(reasons) != 4 {
		t.Fatalf("replay error classes are not distinct: %#v", reasons)
	}
}

func errorsIs(err, target error) bool {
	return err != nil && (err == target || errorIs(err, target))
}

func errorIs(err, target error) bool {
	type unwrapper interface{ Unwrap() error }
	for err != nil {
		if err == target {
			return true
		}
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestValidateTimestampBoundary(t *testing.T) {
	now := time.UnixMilli(1760000000000)
	if err := validateTimestamp(now, uint64(now.Add(MaxClockSkew).UnixMilli())); err != nil {
		t.Fatalf("future boundary rejected: %v", err)
	}
	if err := validateTimestamp(now, uint64(now.Add(-MaxClockSkew).UnixMilli())); err != nil {
		t.Fatalf("past boundary rejected: %v", err)
	}
	if err := validateTimestamp(now, uint64(now.Add(MaxClockSkew+time.Millisecond).UnixMilli())); ErrorCodeOf(err) != CodeAuthClockSkew {
		t.Fatalf("future skew error=%v", err)
	}
	if err := validateTimestamp(now, uint64(now.Add(-MaxClockSkew-time.Millisecond).UnixMilli())); ErrorCodeOf(err) != CodeAuthClockSkew {
		t.Fatalf("past skew error=%v", err)
	}
}
