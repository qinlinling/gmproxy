package record

import (
	"encoding/json"
	"fmt"
	"testing"
)

var recordBenchSizes = []int{0, 1 << 10, 16 << 10}

func recordBenchPayload(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i * 17)
	}
	return out
}

func BenchmarkRecordJSONBase64Encode(b *testing.B) {
	for _, size := range recordBenchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			rec := &Record{
				StreamSeq:  7,
				IV:         make([]byte, IVBytes),
				Ciphertext: recordBenchPayload(size),
				Tag:        make([]byte, TagBytes),
			}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := json.Marshal(rec); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkRecordJSONBase64Decode(b *testing.B) {
	for _, size := range recordBenchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			rec := &Record{
				StreamSeq:  7,
				Final:      true,
				IV:         make([]byte, IVBytes),
				Ciphertext: recordBenchPayload(size),
				Tag:        make([]byte, TagBytes),
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var got Record
				if err := json.Unmarshal(raw, &got); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStreamChunkEncodeJSON(b *testing.B) {
	for _, size := range recordBenchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			enc, err := NewStreamEncoder(make([]byte, KeyBytes), "ses_bench", "trc_bench", 0)
			if err != nil {
				b.Fatal(err)
			}
			plaintext := recordBenchPayload(size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := enc.EncodeChunk(false, plaintext); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStreamChunkRoundTrip(b *testing.B) {
	for _, size := range recordBenchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			enc, err := NewStreamEncoder(make([]byte, KeyBytes), "ses_bench", "trc_bench", 0)
			if err != nil {
				b.Fatal(err)
			}
			dec, err := NewStreamDecoder(make([]byte, KeyBytes), "ses_bench", "trc_bench", 0)
			if err != nil {
				b.Fatal(err)
			}
			plaintext := recordBenchPayload(size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				encoded, err := enc.EncodeChunk(false, plaintext)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := dec.DecodeChunk(encoded); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
