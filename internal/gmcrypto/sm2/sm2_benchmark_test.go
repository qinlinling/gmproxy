//go:build (linux || windows) && cgo

package sm2

import (
	"bytes"
	"testing"

	"gmproxy/internal/gmcrypto/provider"
)

func BenchmarkTongsuoSM2SignVerifyWrapper(b *testing.B) {
	p := provider.Tongsuo{}
	private, public, err := GenerateKeyPairWith(p)
	if err != nil {
		b.Fatal(err)
	}
	defer private.Reset()
	defer public.Reset()
	message := bytes.Repeat([]byte("sm2-benchmark"), 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signature, err := SignDERWith(p, private, message)
		if err != nil {
			b.Fatal(err)
		}
		if err := VerifyDERWith(p, public, message, signature); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTongsuoSM2FallbackEncryptDecryptWrapper(b *testing.B) {
	p := provider.Tongsuo{}
	private, public, err := GenerateKeyPairWith(p)
	if err != nil {
		b.Fatal(err)
	}
	defer private.Reset()
	defer public.Reset()
	secret := bytes.Repeat([]byte{0x5A}, 32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ciphertext, err := EncryptWith(p, public, secret)
		if err != nil {
			b.Fatal(err)
		}
		plaintext, err := DecryptWith(p, private, ciphertext)
		if err != nil {
			b.Fatal(err)
		}
		if !bytes.Equal(plaintext, secret) {
			b.Fatal("SM2 fallback round trip mismatch")
		}
		for j := range plaintext {
			plaintext[j] = 0
		}
	}
}

func BenchmarkTongsuoSM2ParsePublicKeyDER(b *testing.B) {
	p := provider.Tongsuo{}
	_, public, err := GenerateKeyPairWith(p)
	if err != nil {
		b.Fatal(err)
	}
	defer public.Reset()
	der, err := PublicKeyDERWith(p, public)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := ParsePublicKeyDERWith(p, der)
		if err != nil {
			b.Fatal(err)
		}
		parsed.Reset()
	}
}
