package aead

import (
	"encoding/binary"
	"errors"
	"testing"
)

// TestIVWindowStaysBounded verifies a long-lived cipher tracks only a bounded
// recent-IV window: unique IVs beyond the window must not fail or grow the
// map without bound, while immediate repeats are still rejected.
func TestIVWindowStaysBounded(t *testing.T) {
	var counter uint64
	next := func() ([IVBytes]byte, error) {
		counter++
		var iv [IVBytes]byte
		binary.BigEndian.PutUint64(iv[:8], counter)
		return iv, nil
	}
	c, err := newCipherWithIVFunc([]byte("0123456789abcdef"), 1024, next)
	if err != nil {
		t.Fatal(err)
	}
	total := ivWindowSize + 512
	for i := 0; i < total; i++ {
		if _, err := c.Seal([]byte("payload"), []byte("aad")); err != nil {
			t.Fatalf("seal %d failed: %v", i, err)
		}
	}
	c.ivMu.Lock()
	size := len(c.seenIVs)
	c.ivMu.Unlock()
	if size > ivWindowSize {
		t.Fatalf("IV window grew to %d, want <= %d", size, ivWindowSize)
	}
	// An immediate repeat of the most recent IV must still be detected.
	repeat := func() ([IVBytes]byte, error) {
		var iv [IVBytes]byte
		binary.BigEndian.PutUint64(iv[:8], counter)
		return iv, nil
	}
	c2, err := newCipherWithIVFunc([]byte("0123456789abcdef"), 1024, repeat)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Seal([]byte("first"), []byte("aad")); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Seal([]byte("second"), []byte("aad")); !errors.Is(err, ErrIVReuse) {
		t.Fatalf("immediate IV repeat accepted: %v", err)
	}
}
