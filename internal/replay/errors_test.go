package replay

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestErrorReasonStableClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "duplicate", err: ErrDuplicate, want: "REPLAY_DUPLICATE"},
		{name: "wrapped duplicate", err: fmt.Errorf("gateway: %w", ErrDuplicate), want: "REPLAY_DUPLICATE"},
		{name: "clock skew", err: ErrClockSkew, want: "REPLAY_CLOCK_SKEW"},
		{name: "wrapped clock skew", err: fmt.Errorf("gateway: %w", ErrClockSkew), want: "REPLAY_CLOCK_SKEW"},
		{name: "capacity", err: ErrCapacity, want: "REPLAY_CAPACITY_EXHAUSTED"},
		{name: "wrapped capacity", err: fmt.Errorf("gateway: %w", ErrCapacity), want: "REPLAY_CAPACITY_EXHAUSTED"},
		{name: "invalid entry", err: ErrInvalidEntry, want: "REPLAY_INVALID_ENTRY"},
		{name: "wrapped invalid entry", err: fmt.Errorf("gateway: %w", ErrInvalidEntry), want: "REPLAY_INVALID_ENTRY"},
		{name: "invalid config", err: ErrInvalidConfig, want: ""},
		{name: "unrelated", err: errors.New("other"), want: ""},
		{name: "nil", err: nil, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ErrorReason(tt.err); got != tt.want {
				t.Fatalf("ErrorReason(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestSentinelsRemainErrorsIsCompatible(t *testing.T) {
	wrapped := map[string]error{
		ReasonDuplicate:         fmt.Errorf("outer: %w", ErrDuplicate),
		ReasonClockSkew:         fmt.Errorf("outer: %w", ErrClockSkew),
		ReasonCapacityExhausted: fmt.Errorf("outer: %w", ErrCapacity),
		ReasonInvalidEntry:      fmt.Errorf("outer: %w", ErrInvalidEntry),
	}
	for reason, err := range wrapped {
		var sentinel error
		switch reason {
		case ReasonDuplicate:
			sentinel = ErrDuplicate
		case ReasonClockSkew:
			sentinel = ErrClockSkew
		case ReasonCapacityExhausted:
			sentinel = ErrCapacity
		case ReasonInvalidEntry:
			sentinel = ErrInvalidEntry
		}
		if !errors.Is(err, sentinel) {
			t.Fatalf("%s wrapper lost errors.Is compatibility: %v", reason, err)
		}
	}
}

func TestDefaultTTLAndCapacityCover600sWorkload(t *testing.T) {
	const workloadQPS = 500
	const workloadSeconds = 600
	requestsPerPayload := workloadQPS * workloadSeconds
	worstInterleavedRequests := 2 * requestsPerPayload
	if DefaultCapacity < worstInterleavedRequests {
		t.Fatalf("DefaultCapacity=%d, need at least %d for two interleaved payloads", DefaultCapacity, worstInterleavedRequests)
	}

	ttl := DefaultTTLForTest()
	if ttl <= 2*DefaultWindow {
		t.Fatalf("default TTL=%s must exceed two %s replay windows", ttl, DefaultWindow)
	}
	timestamp := time.Unix(1_760_000_000, 0)
	earliestAcceptance := timestamp.Add(-DefaultWindow)
	latestValidReplay := timestamp.Add(DefaultWindow)
	duplicateProtectedUntil := earliestAcceptance.Add(ttl)
	if !duplicateProtectedUntil.After(latestValidReplay) {
		t.Fatalf("TTL=%s expires at %s before latest valid replay %s", ttl, duplicateProtectedUntil, latestValidReplay)
	}
}
