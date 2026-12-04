package aead

import (
	"encoding/binary"
	"fmt"
	"testing"
)

var benchPayloadSizes = []int{0, 1 << 10, 16 << 10}

func benchmarkName(base string, size int) string {
	return fmt.Sprintf("%s/%d", base, size)
}

func benchmarkPayload(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i * 31)
	}
	return out
}

func benchmarkIVFunc() func() ([IVBytes]byte, error) {
	var seq uint64
	return func() ([IVBytes]byte, error) {
		seq++
		var iv [IVBytes]byte
		binary.BigEndian.PutUint64(iv[:8], seq)
		return iv, nil
	}
}

func BenchmarkSM4GCMSeal(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c, err := newCipherWithIVFunc(make([]byte, KeyBytes), DefaultMaxPlaintextBytes, benchmarkIVFunc())
			if err != nil {
				b.Fatal(err)
			}
			plaintext := benchmarkPayload(size)
			aad := []byte("GM-AAD-V1 benchmark")
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := c.Seal(plaintext, aad); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSM4GCMOpen(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c, err := newCipherWithIVFunc(make([]byte, KeyBytes), DefaultMaxPlaintextBytes, benchmarkIVFunc())
			if err != nil {
				b.Fatal(err)
			}
			plaintext := benchmarkPayload(size)
			aad := []byte("GM-AAD-V1 benchmark")
			openCipher, err := newCipherWithIVFunc(make([]byte, KeyBytes), DefaultMaxPlaintextBytes, benchmarkIVFunc())
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				testEnv, err := c.Seal(plaintext, aad)
				if err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if _, err := openCipher.Open(testEnv, aad); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkEnvelopeJSONBase64Encode(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			env := &Envelope{
				IV:         make([]byte, IVBytes),
				Ciphertext: benchmarkPayload(size),
				Tag:        make([]byte, TagBytes),
			}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := MarshalEnvelope(env); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkEnvelopeJSONBase64Decode(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			env := &Envelope{
				IV:         make([]byte, IVBytes),
				Ciphertext: benchmarkPayload(size),
				Tag:        make([]byte, TagBytes),
			}
			raw, err := MarshalEnvelope(env)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := UnmarshalEnvelope(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkHMACSM3(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			key := make([]byte, MacKeyBytes)
			input := benchmarkPayload(size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := HMACSM3(key, input); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkRequestDecode(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			codec, err := NewCodec(Keys{
				EncKey: make([]byte, KeyBytes),
				MacKey: make([]byte, MacKeyBytes),
			})
			if err != nil {
				b.Fatal(err)
			}
			plaintext := benchmarkPayload(size)
			rc := testContext()
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				rc.Seq = uint64(i + 1)
				body, auth, err := codec.EncodeRequest(rc, plaintext)
				if err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if _, err := codec.DecodeRequest(rc, body, auth); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkResponseEncode(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			codec, err := NewCodec(Keys{
				EncKey: make([]byte, KeyBytes),
				MacKey: make([]byte, MacKeyBytes),
			})
			if err != nil {
				b.Fatal(err)
			}
			plaintext := benchmarkPayload(size)
			rc := testContext()
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rc.Seq = uint64(i + 1)
				if _, _, err := codec.EncodeResponse(rc, plaintext); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkRequestDecodeResponseEncode(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			codec, err := NewCodec(Keys{
				EncKey: make([]byte, KeyBytes),
				MacKey: make([]byte, MacKeyBytes),
			})
			if err != nil {
				b.Fatal(err)
			}
			request := benchmarkPayload(size)
			response := benchmarkPayload(size)
			rc := testContext()
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				rc.Seq = uint64(i + 1)
				body, auth, err := codec.EncodeRequest(rc, request)
				if err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if _, err := codec.DecodeRequest(rc, body, auth); err != nil {
					b.Fatal(err)
				}
				if _, _, err := codec.EncodeResponse(rc, response); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCodecConstruct(b *testing.B) {
	keys := Keys{
		EncKey: make([]byte, KeyBytes),
		MacKey: make([]byte, MacKeyBytes),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := NewCodec(keys); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResponseRoundTrip(b *testing.B) {
	for _, size := range benchPayloadSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			codec, err := NewCodec(Keys{
				EncKey: make([]byte, KeyBytes),
				MacKey: make([]byte, MacKeyBytes),
			})
			if err != nil {
				b.Fatal(err)
			}
			plaintext := benchmarkPayload(size)
			rc := testContext()
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rc.Seq = uint64(i + 1)
				body, auth, err := codec.EncodeResponse(rc, plaintext)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := codec.DecodeResponse(rc, body, auth); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
