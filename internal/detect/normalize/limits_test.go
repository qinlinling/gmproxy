package normalize

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func TestDefaultNormalizationExpansionLimits(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("safe text ", 100)))
	input := strings.Repeat(encoded+" ", 100)
	got := Normalize(context.Background(), input, DefaultOptions())
	if len(got.Views) > 16 {
		t.Fatalf("views = %d, want <=16", len(got.Views))
	}
	if len(got.Decoded) > DefaultMaxDecodedCandidates {
		t.Fatalf("decoded = %d, want <=%d", len(got.Decoded), DefaultMaxDecodedCandidates)
	}
}
