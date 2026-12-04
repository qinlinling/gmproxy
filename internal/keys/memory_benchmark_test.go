package keys

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

const benchmarkSessionID = "ses_0123456789abcdef0123456789abcdef"

func benchmarkSessionKeys(tb testing.TB) SessionKeys {
	tb.Helper()
	k, err := NewSessionKeys(bytes.Repeat([]byte{0x11}, EncKeyBytes), bytes.Repeat([]byte{0x22}, MACKeyBytes))
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func benchmarkMemoryProvider(tb testing.TB) *MemoryProvider {
	tb.Helper()
	p, err := NewMemoryProviderWithClock(bytes.Repeat([]byte{0x42}, 32), func() time.Time {
		return time.Unix(1760000000, 0)
	})
	if err != nil {
		tb.Fatal(err)
	}
	if err := p.StoreSession(benchmarkSessionID, benchmarkSessionKeys(tb), 1800); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = p.Close() })
	return p
}

func BenchmarkSessionKeysCloneZeroize(b *testing.B) {
	source := benchmarkSessionKeys(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clone, err := source.Clone()
		if err != nil {
			b.Fatal(err)
		}
		clone.Zeroize()
	}
}

func BenchmarkMemoryProviderGetSessionKeysSerial(b *testing.B) {
	p := benchmarkMemoryProvider(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := p.GetSessionKeys(benchmarkSessionID)
		if !k.Valid() {
			b.Fatal("missing session keys")
		}
		k.Zeroize()
	}
}

func BenchmarkMemoryProviderGetSessionKeysParallel(b *testing.B) {
	p := benchmarkMemoryProvider(b)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			k := p.GetSessionKeys(benchmarkSessionID)
			if !k.Valid() {
				b.Fatal("missing session keys")
			}
			k.Zeroize()
		}
	})
}

func BenchmarkMemoryProviderGetSessionKeysManySessions(b *testing.B) {
	p := benchmarkMemoryProvider(b)
	const count = 4096
	ids := make([]string, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("ses_%032x", i)
		ids[i] = id
		if err := p.StoreSession(id, benchmarkSessionKeys(b), 1800); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := p.GetSessionKeys(ids[i%count])
		if !k.Valid() {
			b.Fatal("missing session keys")
		}
		k.Zeroize()
	}
}
