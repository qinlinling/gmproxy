//go:build (linux || windows) && cgo

package sm3

import (
	"bytes"
	"testing"

	"gmproxy/internal/gmcrypto/provider"
)

func BenchmarkTongsuoSM3Sum32Wrapper(b *testing.B) {
	p := provider.Tongsuo{}
	for _, size := range []int{1024, 16384} {
		b.Run(formatSize(size), func(b *testing.B) {
			message := bytes.Repeat([]byte("sm3-benchmark"), size/13+1)[:size]
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sum, err := Sum32With(p, message)
				if err != nil {
					b.Fatal(err)
				}
				if len(sum) != Size {
					b.Fatal("unexpected SM3 size")
				}
			}
		})
	}
}

func BenchmarkTongsuoHMACSM3Wrapper(b *testing.B) {
	p := provider.Tongsuo{}
	key := bytes.Repeat([]byte{0x24}, 32)
	for _, size := range []int{1024, 16384} {
		b.Run(formatSize(size), func(b *testing.B) {
			message := bytes.Repeat([]byte("hmac-benchmark"), size/14+1)[:size]
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sum, err := HMACSM3With(p, key, message)
				if err != nil {
					b.Fatal(err)
				}
				if len(sum) != Size {
					b.Fatal("unexpected HMAC-SM3 size")
				}
			}
		})
	}
}

func formatSize(size int) string {
	if size == 1024 {
		return "1KB"
	}
	return "16KB"
}
