package gmsession

import (
	"testing"

	"gmproxy/internal/keys"
)

func TestSessionKeySplitContract(t *testing.T) {
	if SessionKeyBytes != 48 {
		t.Fatalf("SessionKeyBytes=%d, want 48", SessionKeyBytes)
	}
	if keys.EncKeyBytes != 16 || keys.MACKeyBytes != 32 {
		t.Fatalf("key split=%d/%d, want 16/32", keys.EncKeyBytes, keys.MACKeyBytes)
	}
	if keys.EncKeyBytes+keys.MACKeyBytes != SessionKeyBytes {
		t.Fatal("session key split does not cover HKDF-SM3 output")
	}
}
