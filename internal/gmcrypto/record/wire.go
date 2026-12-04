package record

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	StreamAADDomain = "GM-SSE-V1"

	KeyBytes = 16
	IVBytes  = 12
	TagBytes = 16

	DefaultMaxChunkBytes = 8 << 20
	DefaultMaxJSONBytes  = 12 << 20
	maxFieldBytes        = 1 << 20
)

var base64StdStrict = base64.StdEncoding.Strict()

type Record struct {
	StreamSeq  uint64 `json:"stream_seq"`
	Final      bool   `json:"final"`
	IV         []byte `json:"iv"`
	Ciphertext []byte `json:"ciphertext"`
	Tag        []byte `json:"tag"`
}

type recordJSON struct {
	StreamSeq  *uint64      `json:"stream_seq"`
	Final      *bool        `json:"final"`
	IV         *strictBytes `json:"iv"`
	Ciphertext *strictBytes `json:"ciphertext"`
	Tag        *strictBytes `json:"tag"`
}

type strictBytes []byte

func (b *strictBytes) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return errors.New("base64 value must be a JSON string")
	}
	for _, ch := range raw[1 : len(raw)-1] {
		if ch == '\\' || ch == '"' || ch < 0x20 {
			return errors.New("base64 value must use canonical JSON string")
		}
	}
	decoded, err := decodeStrictBase64Bytes(raw[1 : len(raw)-1])
	if err != nil {
		return err
	}
	*b = decoded
	return nil
}

func base64Sextet(ch byte) byte {
	switch {
	case ch >= 'A' && ch <= 'Z':
		return ch - 'A'
	case ch >= 'a' && ch <= 'z':
		return ch - 'a' + 26
	case ch >= '0' && ch <= '9':
		return ch - '0' + 52
	case ch == '+':
		return 62
	case ch == '/':
		return 63
	default:
		return 0xff
	}
}
func decodeStrictBase64Bytes(src []byte) ([]byte, error) {
	decoded := make([]byte, base64StdStrict.DecodedLen(len(src)))
	n, err := base64StdStrict.Decode(decoded, src)
	if err != nil {
		return nil, fmt.Errorf("invalid canonical base64: %w", err)
	}
	return decoded[:n], nil
}

func appendBase64JSONString(dst, value []byte) []byte {
	if value == nil {
		return append(dst, "null"...)
	}
	dst = append(dst, '"')
	start := len(dst)
	end := start + base64StdStrict.EncodedLen(len(value))
	if cap(dst) < end {
		grown := make([]byte, len(dst), end+1)
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:end]
	base64StdStrict.Encode(dst[start:], value)
	dst = dst[:end]
	return append(dst, '"')
}
func (r Record) MarshalJSON() ([]byte, error) {
	size := 128 + base64StdStrict.EncodedLen(len(r.IV)) + base64StdStrict.EncodedLen(len(r.Ciphertext)) + base64StdStrict.EncodedLen(len(r.Tag))
	out := make([]byte, 0, size)
	out = append(out, `{"stream_seq":`...)
	out = strconv.AppendUint(out, r.StreamSeq, 10)
	out = append(out, `,"final":`...)
	out = strconv.AppendBool(out, r.Final)
	out = append(out, `,"iv":`...)
	out = appendBase64JSONString(out, r.IV)
	out = append(out, `,"ciphertext":`...)
	out = appendBase64JSONString(out, r.Ciphertext)
	out = append(out, `,"tag":`...)
	out = appendBase64JSONString(out, r.Tag)
	return append(out, '}'), nil
}

func tryCanonicalRecord(raw []byte, r *Record) bool {
	p := raw
	if !consumeCanonicalLiteral(&p, []byte(`{"stream_seq":`)) {
		return false
	}
	streamSeq, p, ok := parseCanonicalUint(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"final":`)) {
		return false
	}
	final, p, ok := parseCanonicalBool(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"iv":`)) {
		return false
	}
	iv, p, ok := parseCanonicalBase64Value(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"ciphertext":`)) {
		return false
	}
	ciphertext, p, ok := parseCanonicalBase64Value(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"tag":`)) {
		return false
	}
	tag, p, ok := parseCanonicalBase64Value(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte("}")) {
		return false
	}
	r.StreamSeq, r.Final, r.IV, r.Ciphertext, r.Tag = streamSeq, final, iv, ciphertext, tag
	return true
}

func tryCanonicalRecordInto(raw []byte, r *Record, ivBuf, tagBuf []byte) bool {
	if len(ivBuf) != IVBytes || len(tagBuf) != TagBytes {
		return false
	}
	p := raw
	if !consumeCanonicalLiteral(&p, []byte(`{"stream_seq":`)) {
		return false
	}
	streamSeq, p, ok := parseCanonicalUint(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"final":`)) {
		return false
	}
	final, p, ok := parseCanonicalBool(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"iv":`)) {
		return false
	}
	p, ok = parseCanonicalBase64Fixed(p, ivBuf)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"ciphertext":`)) {
		return false
	}
	ciphertext, p, ok := parseCanonicalBase64Value(p)
	if !ok || !consumeCanonicalLiteral(&p, []byte(`,"tag":`)) {
		return false
	}
	p, ok = parseCanonicalBase64Fixed(p, tagBuf)
	if !ok || !consumeCanonicalLiteral(&p, []byte("}")) {
		return false
	}
	r.StreamSeq, r.Final, r.IV, r.Ciphertext, r.Tag = streamSeq, final, ivBuf, ciphertext, tagBuf
	return true
}

func parseCanonicalBase64Fixed(p []byte, dst []byte) ([]byte, bool) {
	need := base64StdStrict.EncodedLen(len(dst))
	if len(p) < need+2 || p[0] != '"' || p[need+1] != '"' {
		return p, false
	}
	src := p[1 : need+1]
	for _, ch := range src {
		if ch == '\\' || ch == '"' || ch < 0x20 {
			return p, false
		}
	}
	n, err := base64StdStrict.Decode(dst, src)
	if err != nil || n != len(dst) {
		return p, false
	}
	return p[need+2:], true
}

func parseCanonicalUint(p []byte) (uint64, []byte, bool) {
	start := p
	var value uint64
	digits := 0
	for len(p) > 0 && p[0] >= '0' && p[0] <= '9' {
		digit := uint64(p[0] - '0')
		if value > (^uint64(0)-digit)/10 {
			return 0, start, false
		}
		value = value*10 + digit
		p = p[1:]
		digits++
	}
	if digits == 0 || (start[0] == '0' && digits > 1) {
		return 0, start, false
	}
	return value, p, true
}

func parseCanonicalBool(p []byte) (bool, []byte, bool) {
	if consumeCanonicalLiteral(&p, []byte("true")) {
		return true, p, true
	}
	if consumeCanonicalLiteral(&p, []byte("false")) {
		return false, p, true
	}
	return false, p, false
}

func parseCanonicalBase64Value(p []byte) ([]byte, []byte, bool) {
	if len(p) < 2 || p[0] != '"' {
		return nil, nil, false
	}
	end := 1
	for end < len(p) && p[end] != '"' {
		if p[end] == '\\' || p[end] < 0x20 {
			return nil, nil, false
		}
		end++
	}
	if end >= len(p) {
		return nil, nil, false
	}
	decoded, err := decodeStrictBase64Bytes(p[1:end])
	if err != nil {
		return nil, nil, false
	}
	return decoded, p[end+1:], true
}

func consumeCanonicalLiteral(p *[]byte, want []byte) bool {
	if len(*p) < len(want) || !bytes.Equal((*p)[:len(want)], want) {
		return false
	}
	*p = (*p)[len(want):]
	return true
}
func (r *Record) UnmarshalJSON(raw []byte) error {
	var iv [IVBytes]byte
	var tag [TagBytes]byte
	return unmarshalRecordInto(raw, r, iv[:], tag[:])
}

func unmarshalRecordInto(raw []byte, r *Record, ivBuf, tagBuf []byte) error {
	if len(raw) > DefaultMaxJSONBytes {
		return ErrPayloadTooLarge
	}
	if tryCanonicalRecordInto(raw, r, ivBuf, tagBuf) {
		return nil
	}
	if tryCanonicalRecord(raw, r) {
		return nil
	}
	var x recordJSON
	if err := decodeStrictJSON(raw, &x); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	if x.StreamSeq == nil || x.Final == nil || x.IV == nil || x.Ciphertext == nil || x.Tag == nil {
		return ErrInvalidRecord
	}
	r.StreamSeq = *x.StreamSeq
	r.Final = *x.Final
	r.IV = *x.IV
	r.Ciphertext = *x.Ciphertext
	r.Tag = *x.Tag
	return nil
}

func StreamAAD(sessionID, traceID string, streamSeq uint64, final bool) ([]byte, error) {
	out := make([]byte, 0, len(StreamAADDomain)+len(sessionID)+len(traceID)+18)
	return streamAADInto(out, sessionID, traceID, streamSeq, final)
}

func streamAADInto(dst []byte, sessionID, traceID string, streamSeq uint64, final bool) ([]byte, error) {
	if err := validateField("session_id", sessionID); err != nil {
		return nil, err
	}
	if err := validateField("trace_id", traceID); err != nil {
		return nil, err
	}
	out := append(dst, StreamAADDomain...)
	out = appendField(out, sessionID)
	out = appendField(out, traceID)
	out = appendU64(out, streamSeq)
	if final {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	return out, nil
}

func validateField(name, value string) error {
	if value == "" {
		return fmt.Errorf("%w: empty %s", ErrInvalidContext, name)
	}
	if len(value) > maxFieldBytes {
		return fmt.Errorf("%w: %s too long", ErrInvalidContext, name)
	}
	return nil
}

func appendField(dst []byte, value string) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(value)))
	dst = append(dst, n[:]...)
	return append(dst, value...)
}

func appendU64(dst []byte, value uint64) []byte {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], value)
	return append(dst, n[:]...)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func cloneBytes(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
