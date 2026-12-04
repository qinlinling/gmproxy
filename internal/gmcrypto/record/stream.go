package record

import (
	"fmt"
)

type StreamEncoder struct {
	cipher    RecordCipher
	sessionID string
	traceID   string
	next      uint64
	finalized bool
}

func NewStreamEncoder(key []byte, sessionID, traceID string, startSeq uint64) (*StreamEncoder, error) {
	encoder := &StreamEncoder{sessionID: sessionID, traceID: traceID, next: startSeq}
	if err := initRecordCipher(&encoder.cipher, key, DefaultMaxChunkBytes); err != nil {
		return nil, err
	}
	if err := validateField("session_id", sessionID); err != nil {
		return nil, err
	}
	if err := validateField("trace_id", traceID); err != nil {
		return nil, err
	}
	return encoder, nil
}

// EncodeChunk produces exactly one record and performs no buffering. The
// caller must write and flush the returned bytes immediately.
func (e *StreamEncoder) EncodeChunk(final bool, plaintext []byte) ([]byte, error) {
	if e.finalized {
		return nil, ErrFinalized
	}
	if e.next == ^uint64(0) {
		return nil, ErrOutOfOrder
	}
	rec, err := e.cipher.encodeValue(e.sessionID, e.traceID, e.next, final, plaintext)
	if err != nil {
		return nil, err
	}
	e.next++
	if final {
		e.finalized = true
	}
	return rec.MarshalJSON()
}

func (e *StreamEncoder) EncodeRecord(final bool, plaintext []byte) (*Record, error) {
	if e.finalized {
		return nil, ErrFinalized
	}
	if e.next == ^uint64(0) {
		return nil, ErrOutOfOrder
	}
	rec, err := e.cipher.Encode(e.sessionID, e.traceID, e.next, final, plaintext)
	if err != nil {
		return nil, err
	}
	e.next++
	if final {
		e.finalized = true
	}
	return rec, nil
}

type StreamDecoder struct {
	cipher    RecordCipher
	sessionID string
	traceID   string
	next      uint64
	finalized bool
}

func NewStreamDecoder(key []byte, sessionID, traceID string, startSeq uint64) (*StreamDecoder, error) {
	decoder := &StreamDecoder{sessionID: sessionID, traceID: traceID, next: startSeq}
	if err := initRecordCipher(&decoder.cipher, key, DefaultMaxChunkBytes); err != nil {
		return nil, err
	}
	if err := validateField("session_id", sessionID); err != nil {
		return nil, err
	}
	if err := validateField("trace_id", traceID); err != nil {
		return nil, err
	}
	return decoder, nil
}

// DecodeChunk decodes exactly one record and performs no buffering.
func (d *StreamDecoder) DecodeChunk(encoded []byte) ([]byte, error) {
	var rec Record
	var iv [IVBytes]byte
	var tag [TagBytes]byte
	if err := unmarshalRecordInto(encoded, &rec, iv[:], tag[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	return d.DecodeRecord(&rec)
}

func (d *StreamDecoder) DecodeRecord(rec *Record) ([]byte, error) {
	if d.finalized {
		return nil, ErrFinalized
	}
	if rec == nil {
		return nil, ErrInvalidRecord
	}
	if rec.StreamSeq != d.next {
		if rec.StreamSeq < d.next {
			return nil, ErrDuplicate
		}
		return nil, ErrOutOfOrder
	}
	plaintext, err := d.cipher.Decode(d.sessionID, d.traceID, rec)
	if err != nil {
		return nil, err
	}
	d.next++
	if rec.Final {
		d.finalized = true
	}
	return plaintext, nil
}
