package keys

import "testing"

func TestSessionKeyLengthContract(t *testing.T) {
	if EncKeyBytes != 16 {
		t.Fatalf("EncKeyBytes=%d, want 16", EncKeyBytes)
	}
	if MACKeyBytes != 32 {
		t.Fatalf("MACKeyBytes=%d, want 32", MACKeyBytes)
	}
}
