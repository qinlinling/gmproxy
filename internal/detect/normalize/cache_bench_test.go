package normalize

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"gmproxy/internal/detect/contract"
)

func BenchmarkPreparerCacheHit(b *testing.B) {
	preparer := NewPreparer(DefaultOptions())
	in := &contract.InspectInput{Text: strings.Repeat("cache hit benchmark ", 50)}
	preparer.Prepare(context.Background(), in)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		preparer.Prepare(context.Background(), in)
	}
}

func BenchmarkPreparerCacheMiss(b *testing.B) {
	preparer := NewPreparer(DefaultOptions())
	base := strings.Repeat("cache miss benchmark ", 50)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		preparer.Prepare(context.Background(), &contract.InspectInput{Text: base + strconv.Itoa(i)})
	}
}

func BenchmarkNormalizeUncached1KB(b *testing.B) {
	text := strings.Repeat("uncached normalization benchmark ", 32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Normalize(context.Background(), text, DefaultOptions())
	}
}
