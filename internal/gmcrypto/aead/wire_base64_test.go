package aead

import "testing"

func TestStrictBase64CanonicalEdges(t *testing.T) {
	valid := []string{"", "AA==", "AAA=", "AAAA", "AAAAAAAAAAAAAAAA", "_w=="}
	for i, src := range valid {
		_, err := decodeStrictBase64Bytes([]byte(src))
		wantErr := src == "_w=="
		if (err != nil) != wantErr {
			t.Fatalf("case %d %q err=%v wantErr=%v", i, src, err, wantErr)
		}
	}
}
