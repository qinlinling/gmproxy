package replay

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDuplicateRequestAndStreamAreRejected(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_001", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_001", 1, now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate request accepted: %v", err)
	}
	if err := g.AcceptStream("ses_001", 1, now); err != nil {
		t.Fatalf("stream kind must be independent: %v", err)
	}
	if err := g.AcceptStream("ses_001", 1, now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate stream accepted: %v", err)
	}
	if err := g.AcceptRequest("ses_002", 1, now); err != nil {
		t.Fatalf("other session must be independent: %v", err)
	}
}

func TestClockSkewBoundariesAndExpiry(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_window_low", 1, now.Add(-DefaultWindow)); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_window_high", 1, now.Add(DefaultWindow)); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_old", 1, now.Add(-DefaultWindow-time.Millisecond)); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("old timestamp accepted: %v", err)
	}
	if err := g.AcceptRequest("ses_future", 1, now.Add(DefaultWindow+time.Millisecond)); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("future timestamp accepted: %v", err)
	}

	if err := g.AcceptRequest("ses_expiry", 1, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DefaultTTLForTest() + time.Second)
	if err := g.AcceptRequest("ses_expiry", 1, now); err != nil {
		t.Fatalf("expired key was not reusable: %v", err)
	}
}

func TestCapacityRejectsUntilExpiredEntriesAreCleaned(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Capacity: 2, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_001", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_001", 2, now); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_001", 3, now); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity overflow accepted: %v", err)
	}
	now = now.Add(DefaultTTLForTest() + time.Second)
	if err := g.AcceptRequest("ses_001", 3, now); err != nil {
		t.Fatalf("expired capacity not reclaimed: %v", err)
	}
}

func TestConcurrentDuplicateHasExactlyOneWinner(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 64
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- g.AcceptRequest("ses_race", 99, now)
		}()
	}
	wg.Wait()
	close(errs)
	var wins int
	for err := range errs {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrDuplicate) {
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("duplicate race winners=%d want=1", wins)
	}
}

func DefaultTTLForTest() time.Duration {
	return defaultTTLFactor*DefaultWindow + defaultTTLGranularity
}

func BenchmarkReplayAcceptUnique(b *testing.B) {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Capacity: 4_000_000, Now: func() time.Time { return now }})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := g.AcceptRequest("ses_bench", uint64(i+1), now); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkReplayWithEntries(b *testing.B, entries int) *Guard {
	now := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Capacity: entries + b.N + 1024, Now: func() time.Time { return now }})
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < entries; i++ {
		if err := g.AcceptRequest("ses_prefill", uint64(i+1), now); err != nil {
			b.Fatal(err)
		}
	}
	return g
}

func BenchmarkReplayAcceptUniqueWith20k(b *testing.B) {
	g := benchmarkReplayWithEntries(b, 20_000)
	now := time.Unix(1_760_000_000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := g.AcceptRequest("ses_bench", uint64(i+1), now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReplayDuplicateRejectWith20k(b *testing.B) {
	g := benchmarkReplayWithEntries(b, 20_000)
	now := time.Unix(1_760_000_000, 0)
	if err := g.AcceptRequest("ses_dup", 1, now); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := g.AcceptRequest("ses_dup", 1, now); !errors.Is(err, ErrDuplicate) {
			b.Fatal(err)
		}
	}
}

func BenchmarkReplayConcurrentUniqueWith20k(b *testing.B) {
	g := benchmarkReplayWithEntries(b, 20_000)
	now := time.Unix(1_760_000_000, 0)
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := g.AcceptRequest("ses_parallel", seq.Add(1), now); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
