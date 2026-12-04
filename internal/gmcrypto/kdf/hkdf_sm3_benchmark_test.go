//go:build (linux || windows) && cgo

package kdf

import (
	"bytes"
	"testing"

	"gmproxy/internal/gmcrypto/provider"
)

func BenchmarkTongsuoHKDFSM3Wrapper48B(b *testing.B) {
	p := provider.Tongsuo{}
	ikm := bytes.Repeat([]byte{0x33}, 32)
	salt := bytes.Repeat([]byte{0x44}, 64)
	info := []byte("GM-SESSION-V1-benchmark")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		okm, err := HKDFSM3With(p, ikm, salt, info, 48)
		if err != nil {
			b.Fatal(err)
		}
		if len(okm) != 48 {
			b.Fatal("unexpected HKDF-SM3 size")
		}
		for j := range okm {
			okm[j] = 0
		}
	}
}
