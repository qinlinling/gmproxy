package replay

import (
	"testing"
	"time"
)

// TestSessionInternReleaseAndReentry locks the invariant that a session index
// released by expiry cleanup is never referenced by an entry inserted in the
// same critical section. Before interning, a reentry after full expiry could
// insert under a tombstoned index and silently lose duplicate detection.
func TestSessionInternReleaseAndReentry(t *testing.T) {
	base := time.Unix(1_760_000_000, 0)
	now := base
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if err := g.AcceptRequest("ses_intern", seq, now); err != nil {
			t.Fatalf("seed accept seq=%d: %v", seq, err)
		}
	}
	if len(g.entries) != 3 {
		t.Fatalf("seed entries = %d, want 3", len(g.entries))
	}

	// Expire every entry, then re-enter one key. The reentry's own cleanup
	// frees the interned index before the new entry is inserted.
	now = base.Add(DefaultTTLForTest() + time.Second)
	if err := g.AcceptRequest("ses_intern", 1, now); err != nil {
		t.Fatalf("reentry after expiry must be accepted: %v", err)
	}
	if err := g.AcceptRequest("ses_intern", 1, now); err == nil {
		t.Fatal("duplicate after reentry must be rejected")
	}
	// A second session must not collide with the released index.
	if err := g.AcceptRequest("ses_other", 1, now); err != nil {
		t.Fatalf("other session accept: %v", err)
	}
	if err := g.AcceptRequest("ses_other", 1, now); err == nil {
		t.Fatal("duplicate for other session must be rejected")
	}
	if err := g.AcceptRequest("ses_intern", 2, now); err != nil {
		t.Fatalf("distinct seq for re-entered session must be accepted: %v", err)
	}
	if len(g.entries) != 3 {
		t.Fatalf("live entries = %d, want 3", len(g.entries))
	}
	if refs := g.sessionRefs[g.sessionIndex["ses_intern"]]; refs != 2 {
		t.Fatalf("ses_intern refs = %d, want 2", refs)
	}
	if refs := g.sessionRefs[g.sessionIndex["ses_other"]]; refs != 1 {
		t.Fatalf("ses_other refs = %d, want 1", refs)
	}
}

// TestSessionInternChurnStaysBounded verifies the intern table does not grow
// without bound when sessions churn: released indices are recycled for new
// sessions once their entries are gone.
func TestSessionInternChurnStaysBounded(t *testing.T) {
	base := time.Unix(1_760_000_000, 0)
	now := base
	g, err := New(Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 200; round++ {
		id := "ses_churn_" + time.Duration(round).String()
		if err := g.AcceptRequest(id, 1, now); err != nil {
			t.Fatalf("round %d accept: %v", round, err)
		}
		now = now.Add(DefaultTTLForTest() + time.Second)
	}
	if removed := g.Cleanup(); removed != 1 {
		t.Fatalf("final cleanup removed %d entries, want 1", removed)
	}
	if got := len(g.sessionIDs); got > 64 {
		t.Fatalf("intern table grew to %d slots under churn, want bounded", got)
	}
	if len(g.entries) != 0 {
		t.Fatalf("entries = %d, want 0 after full expiry", len(g.entries))
	}
}
