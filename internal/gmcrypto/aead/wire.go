package aead

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	AuthDomain       = "GM-AUTH-V1"
	RequestAADDomain = "GM-AAD-V1"
	StreamAADDomain  = "GM-SSE-V1"

	KeyBytes    = 16
	IVBytes     = 12
	TagBytes    = 16
	MacKeyBytes = 32

	DefaultMaxPlaintextBytes = 16 << 20
	DefaultMaxJSONBytes      = 24 << 20
	maxFieldBytes            = 1 << 20
)

var base64StdStrict = base64.StdEncoding.Strict()

type RequestContext struct {
	SessionID   string
	TraceID     string
	Seq         uint64
	TimestampMS int64
	Method      string
	Path        string
}

func (c RequestContext) validateAAD() error {
	if err := validateField("session_id", c.SessionID); err != nil {
		return err
	}
	if err := validateField("trace_id", c.TraceID); err != nil {
		return err
	}
	if c.TimestampMS < 0 {
		return fmt.Errorf("%w: negative timestamp", ErrInvalidContext)
	}
	return nil
}

func (c RequestContext) validateAuth() error {
	if err := c.validateAAD(); err != nil {
		return err
	}
	if err := validateField("method", c.Method); err != nil {
		return err
	}
	if err := validateField("path", c.Path); err != nil {
		return err
	}
	return nil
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
	return appendFieldBytes(dst, []byte(value))
}

func appendFieldBytes(dst []byte, value []byte) []byte {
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

// RequestAAD implements docs/wire-format.md v0.2 exactly.
func RequestAAD(c RequestContext) ([]byte, error) {
	out := make([]byte, 0, len(RequestAADDomain)+len(c.SessionID)+len(c.TraceID)+24)
	return requestAADInto(out, c)
}

func requestAADInto(dst []byte, c RequestContext) ([]byte, error) {
	if err := c.validateAAD(); err != nil {
		return nil, err
	}
	out := append(dst, RequestAADDomain...)
	out = appendField(out, c.SessionID)
	out = appendField(out, c.TraceID)
	out = appendU64(out, c.Seq)
	out = appendU64(out, uint64(c.TimestampMS))
	return out, nil
}

// StreamAAD implements docs/wire-format.md v0.2 exactly.
func StreamAAD(sessionID, traceID string, streamSeq uint64, final bool) ([]byte, error) {
	if err := validateField("session_id", sessionID); err != nil {
		return nil, err
	}
	if err := validateField("trace_id", traceID); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(StreamAADDomain)+len(sessionID)+len(traceID)+18)
	out = append(out, StreamAADDomain...)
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

// AuthInput implements docs/wire-format.md v0.2 exactly. The body hash is
// SM3(body_bytes), represented as a 32-byte field in this transcript.
func (c RequestContext) AuthInput(bodyHash []byte) ([]byte, error) {
	out := make([]byte, 0, len(AuthDomain)+len(c.Method)+len(c.Path)+len(c.SessionID)+len(c.TraceID)+56)
	return authInputInto(out, c, bodyHash)
}

func authInputInto(dst []byte, c RequestContext, bodyHash []byte) ([]byte, error) {
	if err := c.validateAuth(); err != nil {
		return nil, err
	}
	if len(bodyHash) != 32 {
		return nil, fmt.Errorf("%w: body hash must be 32 bytes", ErrInvalidContext)
	}
	out := append(dst, AuthDomain...)
	out = appendField(out, c.Method)
	out = appendField(out, c.Path)
	out = appendField(out, c.SessionID)
	out = appendField(out, c.TraceID)
	out = appendU64(out, c.Seq)
	out = appendU64(out, uint64(c.TimestampMS))
	out = appendFieldBytes(out, bodyHash)
	return out, nil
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

type envelopeJSON struct {
	IV         strictBytes `json:"iv"`
	Ciphertext strictBytes `json:"ciphertext"`
	Tag        strictBytes `json:"tag"`
}

type Envelope struct {
	IV         []byte `json:"iv"`
	Ciphertext []byte `json:"ciphertext"`
	Tag        []byte `json:"tag"`
}

func (e Envelope) MarshalJSON() ([]byte, error) {
	size := 64 + base64StdStrict.EncodedLen(len(e.IV)) + base64StdStrict.EncodedLen(len(e.Ciphertext)) + base64StdStrict.EncodedLen(len(e.Tag))
	out := make([]byte, 0, size)
	out = append(out, `{"iv":`...)
	out = appendBase64JSONString(out, e.IV)
	out = append(out, `,"ciphertext":`...)
	out = appendBase64JSONString(out, e.Ciphertext)
	out = append(out, `,"tag":`...)
	out = appendBase64JSONString(out, e.Tag)
	return append(out, '}'), nil
}

func tryCanonicalEnvelope(raw []byte, e *Envelope) bool {
	p := raw
	if !consumeCanonicalLiteral(&p, []byte(`{"iv":`)) {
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
	e.IV, e.Ciphertext, e.Tag = iv, ciphertext, tag
	return true
}

func tryCanonicalEnvelopeInto(raw []byte, e *Envelope, ivBuf, tagBuf []byte) bool {
	if len(ivBuf) != IVBytes || len(tagBuf) != TagBytes {
		return false
	}
	p := raw
	if !consumeCanonicalLiteral(&p, []byte(`{"iv":`)) {
		return false
	}
	p, ok := parseCanonicalBase64Fixed(p, ivBuf)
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
	e.IV, e.Ciphertext, e.Tag = ivBuf, ciphertext, tagBuf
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
func (e *Envelope) UnmarshalJSON(raw []byte) error {
	var iv [IVBytes]byte
	var tag [TagBytes]byte
	return unmarshalEnvelopeInto(raw, e, iv[:], tag[:])
}

func unmarshalEnvelopeInto(raw []byte, e *Envelope, ivBuf, tagBuf []byte) error {
	if len(raw) > DefaultMaxJSONBytes {
		return ErrPayloadTooLarge
	}
	if tryCanonicalEnvelopeInto(raw, e, ivBuf, tagBuf) {
		return nil
	}
	if tryCanonicalEnvelope(raw, e) {
		return nil
	}
	var x envelopeJSON
	if err := decodeStrictJSON(raw, &x); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if x.IV == nil || x.Ciphertext == nil || x.Tag == nil {
		return ErrInvalidEnvelope
	}
	e.IV, e.Ciphertext, e.Tag = x.IV, x.Ciphertext, x.Tag
	return nil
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
