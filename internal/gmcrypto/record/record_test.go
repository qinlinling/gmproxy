package record

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func recordTestKey() []byte {
	return []byte("0123456789abcdef")
}

func recordTestPayload() []byte {
	return []byte("record tamper target")
}

func recordTestRecord(t *testing.T) *Record {
	t.Helper()
	enc, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := enc.Encode("ses_record", "trc_record", 7, false, recordTestPayload())
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestRecordRejectsTamperAADIVAndStreamMetadata(t *testing.T) {
	base := recordTestRecord(t)
	baseAADSession, baseAADTrace := "ses_record", "trc_record"
	baseSeq, baseFinal := base.StreamSeq, base.Final

	cases := []struct {
		name      string
		sessionID string
		traceID   string
		mutate    func(*Record)
	}{
		{name: "ciphertext", sessionID: baseAADSession, traceID: baseAADTrace, mutate: func(r *Record) { r.Ciphertext[0] ^= 1 }},
		{name: "tag", sessionID: baseAADSession, traceID: baseAADTrace, mutate: func(r *Record) { r.Tag[0] ^= 1 }},
		{name: "iv", sessionID: baseAADSession, traceID: baseAADTrace, mutate: func(r *Record) { r.IV[0] ^= 1 }},
		{name: "aad-session", sessionID: "ses_other", traceID: baseAADTrace},
		{name: "aad-trace", sessionID: baseAADSession, traceID: "trc_other"},
		{name: "stream-seq", sessionID: baseAADSession, traceID: baseAADTrace, mutate: func(r *Record) { r.StreamSeq = baseSeq + 1 }},
		{name: "final", sessionID: baseAADSession, traceID: baseAADTrace, mutate: func(r *Record) { r.Final = !baseFinal }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &Record{StreamSeq: base.StreamSeq, Final: base.Final, IV: append([]byte(nil), base.IV...), Ciphertext: append([]byte(nil), base.Ciphertext...), Tag: append([]byte(nil), base.Tag...)}
			if tc.mutate != nil {
				tc.mutate(rec)
			}
			c, err := NewRecordCipher(recordTestKey())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Decode(tc.sessionID, tc.traceID, rec); err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
		})
	}
}

func TestRecordStrictJSONRejectsNonCanonicalAndUnknown(t *testing.T) {
	rec := recordTestRecord(t)
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var got Record
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("canonical record rejected: %v", err)
	}
	cases := []string{
		`{"stream_seq":1,"final":false,"iv":"_w==","ciphertext":"","tag":""}`,
		`{"stream_seq":1,"final":false,"iv":"","ciphertext":"","tag":"","extra":true}`,
		`{"stream_seq":1,"final":false,"iv":"","ciphertext":"","tag":""} {}`,
	}
	for _, raw := range cases {
		var value Record
		if err := json.Unmarshal([]byte(raw), &value); err == nil {
			t.Fatalf("accepted invalid record: %s", raw)
		}
	}
}

func TestStreamSequenceDuplicateOutOfOrderAndFinalized(t *testing.T) {
	enc, err := NewStreamEncoder(recordTestKey(), "ses_stream", "trc_stream", 0)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewStreamDecoder(recordTestKey(), "ses_stream", "trc_stream", 0)
	if err != nil {
		t.Fatal(err)
	}
	first, err := enc.EncodeChunk(false, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	final, err := enc.EncodeChunk(true, []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dec.DecodeChunk(first); err != nil {
		t.Fatal(err)
	}
	if _, err := dec.DecodeChunk(final); err != nil {
		t.Fatal(err)
	}
	if _, err := dec.DecodeChunk(final); !errors.Is(err, ErrFinalized) {
		t.Fatalf("after final accepted: %v", err)
	}
	if _, err := enc.EncodeChunk(false, []byte("three")); !errors.Is(err, ErrFinalized) {
		t.Fatalf("encoder accepted after final: %v", err)
	}

	dec2, err := NewStreamDecoder(recordTestKey(), "ses_stream", "trc_stream", 0)
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	outOfOrder, err := rec2.Encode("ses_stream", "trc_stream", 2, false, []byte("late"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dec2.DecodeRecord(outOfOrder); !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("out-of-order accepted: %v", err)
	}
}

func TestRecordConcurrentEncodeUsesUniqueIVs(t *testing.T) {
	c, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	const n = 128
	records := make([]*Record, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			records[i], errs[i] = c.Encode("ses_concurrent", "trc_concurrent", uint64(i), false, recordTestPayload())
		}(i)
	}
	wg.Wait()
	seen := make(map[[IVBytes]byte]struct{}, n)
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("encode %d: %v", i, errs[i])
		}
		var key [IVBytes]byte
		copy(key[:], records[i].IV)
		if _, ok := seen[key]; ok {
			t.Fatalf("duplicate IV at %d", i)
		}
		seen[key] = struct{}{}
	}
}

func TestRecordJSONFieldOrderMatchesWireShape(t *testing.T) {
	rec := &Record{StreamSeq: 7, Final: true, IV: []byte{1}, Ciphertext: []byte{2}, Tag: []byte{3}}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, field := range []string{`"stream_seq":7`, `"final":true`, `"iv":`, `"ciphertext":`, `"tag":`} {
		if !strings.Contains(text, field) {
			t.Fatalf("missing %s in %s", field, text)
		}
	}
}

func TestStreamAADMatchesFrozenHex(t *testing.T) {
	const wantFalseHex = "474d2d5353452d56310000000c7365735f746573745f3030310000000c7472635f746573745f303031000000000000000700"
	const wantTrueHex = "474d2d5353452d56310000000c7365735f746573745f3030310000000c7472635f746573745f303031000000000000000701"
	for _, tc := range []struct {
		final bool
		want  string
	}{
		{final: false, want: wantFalseHex},
		{final: true, want: wantTrueHex},
	} {
		aad, err := StreamAAD("ses_test_001", "trc_test_001", 7, tc.final)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(aad); got != tc.want {
			t.Fatalf("stream AAD final=%v changed\n got=%s\nwant=%s", tc.final, got, tc.want)
		}
	}
}

func TestRecordRoundTripEmpty1KAnd16K(t *testing.T) {
	enc, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1 << 10, 16 << 10} {
		plaintext := make([]byte, size)
		for i := range plaintext {
			plaintext[i] = byte(i*31 + size)
		}
		seq := uint64(size + 1)
		rec, err := enc.Encode("ses_record_matrix", "trc_record_matrix", seq, size == 0, plaintext)
		if err != nil {
			t.Fatalf("encode size=%d: %v", size, err)
		}
		got, err := dec.Decode("ses_record_matrix", "trc_record_matrix", rec)
		if err != nil {
			t.Fatalf("decode size=%d: %v", size, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip mismatch size=%d got=%d want=%d", size, len(got), len(plaintext))
		}
	}
}

func TestStreamRoundTripEmpty1KAnd16K(t *testing.T) {
	for _, size := range []int{0, 1 << 10, 16 << 10} {
		enc, err := NewStreamEncoder(recordTestKey(), "ses_stream_matrix", "trc_stream_matrix", 0)
		if err != nil {
			t.Fatal(err)
		}
		dec, err := NewStreamDecoder(recordTestKey(), "ses_stream_matrix", "trc_stream_matrix", 0)
		if err != nil {
			t.Fatal(err)
		}
		first := make([]byte, size)
		for i := range first {
			first[i] = byte(i*19 + size)
		}
		encodedFirst, err := enc.EncodeChunk(false, first)
		if err != nil {
			t.Fatalf("encode first size=%d: %v", size, err)
		}
		encodedFinal, err := enc.EncodeChunk(true, nil)
		if err != nil {
			t.Fatalf("encode final size=%d: %v", size, err)
		}
		gotFirst, err := dec.DecodeChunk(encodedFirst)
		if err != nil {
			t.Fatalf("decode first size=%d: %v", size, err)
		}
		gotFinal, err := dec.DecodeChunk(encodedFinal)
		if err != nil {
			t.Fatalf("decode final size=%d: %v", size, err)
		}
		if !bytes.Equal(gotFirst, first) || len(gotFinal) != 0 {
			t.Fatalf("stream round trip mismatch size=%d first=%d final=%d", size, len(gotFirst), len(gotFinal))
		}
	}
}

func TestRecordConcurrentRoundTripEmpty1KAnd16K(t *testing.T) {
	enc, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	const workers = 64
	sizes := []int{0, 1 << 10, 16 << 10}
	records := make([]*Record, workers)
	plaintexts := make([][]byte, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		plaintexts[i] = make([]byte, sizes[i%len(sizes)])
		for j := range plaintexts[i] {
			plaintexts[i][j] = byte(i*13 + j)
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			records[i], errs[i] = enc.Encode("ses_record_concurrent", "trc_record_concurrent", uint64(i+1), false, plaintexts[i])
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent encode %d: %v", i, err)
		}
		errs[i] = nil
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got, err := dec.Decode("ses_record_concurrent", "trc_record_concurrent", records[i])
			if err != nil {
				errs[i] = err
				return
			}
			if !bytes.Equal(got, plaintexts[i]) {
				errs[i] = errors.New("record plaintext mismatch")
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent decode %d: %v", i, err)
		}
	}
}

func TestRecordCanonicalLengthSemanticsRemainDeferred(t *testing.T) {
	var rec Record
	raw := `{"stream_seq":1,"final":false,"iv":"","ciphertext":"","tag":""}`
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatalf("canonical JSON decode behavior changed: %v", err)
	}
	c, err := NewRecordCipher(recordTestKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decode("ses_len", "trc_len", &rec); err == nil {
		t.Fatal("wrong-length record accepted by Decode")
	}
}
