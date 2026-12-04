package replay

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestOutOfOrderTimestampsAndDuplicateKeyReentry(t *testing.T) {
	base := time.Unix(1_760_000_000, 0)
	now := base
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_out_of_order", 1, now.Add(100*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_out_of_order", 1, now.Add(-100*time.Second)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("timestamp change must not bypass duplicate key: %v", err)
	}
	if err := g.AcceptRequest("ses_out_of_order", 2, now.Add(-100*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptStream("ses_out_of_order", 2, now.Add(100*time.Second)); err != nil {
		t.Fatal(err)
	}

	now = base.Add(DefaultTTLForTest() + time.Second)
	if err := g.AcceptRequest("ses_out_of_order", 1, now.Add(-100*time.Second)); err != nil {
		t.Fatalf("expired key was not reusable: %v", err)
	}
	if removed := g.cleanupExpiredLocked(now, 1); removed != 0 {
		t.Fatalf("stale expiry item incorrectly removed live reentry: %d", removed)
	}
	if got := len(g.entries); got != 1 {
		t.Fatalf("entries after expired-key reentry = %d, want 1", got)
	}
	if err := g.AcceptRequest("ses_out_of_order", 1, now.Add(-99*time.Second)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate after reentry accepted: %v", err)
	}
	now = base.Add(2*DefaultTTLForTest() + 2*time.Second)
	if removed := g.Cleanup(); removed != 1 {
		t.Fatalf("reentry expiry cleanup removed %d entries, want 1", removed)
	}
}

func TestFIFOCleanupLazilyHandlesOutOfOrderExpiry(t *testing.T) {
	base := time.Unix(1_760_000_000, 0)
	now := base.Add(300 * time.Second)
	g, err := New(Config{Capacity: 16, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AcceptRequest("ses_late", 1, now); err != nil {
		t.Fatal(err)
	}
	now = base
	if err := g.AcceptRequest("ses_early", 1, now); err != nil {
		t.Fatal(err)
	}
	now = base.Add(100 * time.Second)
	if err := g.AcceptRequest("ses_middle", 1, now); err != nil {
		t.Fatal(err)
	}

	now = base.Add(DefaultTTLForTest() + time.Second)
	if removed := g.cleanupExpiredLocked(now, 1); removed != 0 {
		t.Fatalf("FIFO cleanup skipped unexpired head but removed %d entries", removed)
	}
	if got := len(g.entries); got != 3 {
		t.Fatalf("entries after FIFO lazy cleanup = %d, want 3", got)
	}

	now = base.Add(DefaultTTLForTest() + 200*time.Second)
	if removed := g.cleanupExpiredLocked(now, -1); removed != 2 {
		t.Fatalf("full cleanup removed %d entries, want 2", removed)
	}
	if got := len(g.entries); got != 1 {
		t.Fatalf("entries after expiry cleanup = %d, want 1", got)
	}
}

func TestCleanup600kEntriesIsIncremental(t *testing.T) {
	const entries = 600_000
	base := time.Unix(1_760_000_000, 0)
	now := base
	g, err := New(Config{Capacity: entries, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for seq := 1; seq <= entries; seq++ {
		if err := g.AcceptRequest("ses_600k", uint64(seq), now); err != nil {
			t.Fatalf("insert %d: %v", seq, err)
		}
	}
	now = base.Add(DefaultTTLForTest() + time.Second)
	if removed := g.cleanupExpiredLocked(now, expiryCleanupBatch); removed != expiryCleanupBatch {
		t.Fatalf("first cleanup removed %d entries, want %d", removed, expiryCleanupBatch)
	}
	if got := len(g.entries); got != entries-expiryCleanupBatch {
		t.Fatalf("entries after incremental cleanup = %d, want %d", got, entries-expiryCleanupBatch)
	}
	if removed := g.Cleanup(); removed != entries-expiryCleanupBatch {
		t.Fatalf("Cleanup removed %d entries, want %d", removed, entries-expiryCleanupBatch)
	}
	if got := g.Len(); got != 0 {
		t.Fatalf("entries after 600k cleanup = %d, want 0", got)
	}
}

func BenchmarkAcceptWith600kEntries(b *testing.B) {
	const entries = 600_000
	base := time.Unix(1_760_000_000, 0)
	g, err := New(Config{Capacity: entries + b.N + 1024, Now: func() time.Time { return base }})
	if err != nil {
		b.Fatal(err)
	}
	for seq := 1; seq <= entries; seq++ {
		if err := g.AcceptRequest("ses_prefill_600k", uint64(seq), base); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := g.AcceptRequest("ses_bench_600k", uint64(i+1), base); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkCleanupExpiredBatch256With600kEntries(b *testing.B) {
	const entries = 600_000
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		base := time.Unix(1_760_000_000, 0)
		now := base
		g, err := New(Config{Capacity: entries, Now: func() time.Time { return now }})
		if err != nil {
			b.Fatal(err)
		}
		for seq := 1; seq <= entries; seq++ {
			if err := g.AcceptRequest("ses_batch_600k", uint64(seq), now); err != nil {
				b.Fatal(err)
			}
		}
		now = base.Add(DefaultTTLForTest() + time.Second)
		b.StartTimer()
		g.cleanupExpiredLocked(now, expiryCleanupBatch)
	}
}
func BenchmarkCleanup600kEntries(b *testing.B) {
	const entries = 600_000
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		base := time.Unix(1_760_000_000, 0)
		now := base
		g, err := New(Config{Capacity: entries, Now: func() time.Time { return now }})
		if err != nil {
			b.Fatal(err)
		}
		for seq := 1; seq <= entries; seq++ {
			if err := g.AcceptRequest(fmt.Sprintf("ses_%06d", seq%16), uint64(seq), now); err != nil {
				b.Fatal(err)
			}
		}
		now = base.Add(DefaultTTLForTest() + time.Second)
		b.StartTimer()
		g.Cleanup()
	}
}
