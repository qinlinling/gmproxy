// Package keys provides the in-memory KeyProvider contract used by the
// handshake and record layers. Session key bytes never leave process memory
// and are explicitly zeroized on expiry, replacement, or Close.
package keys

import (
	"errors"
	"fmt"
	"time"
)

const (
	EncKeyBytes  = 16
	MACKeyBytes  = 32
	sessionBytes = EncKeyBytes + MACKeyBytes
)

var (
	ErrNotFound    = errors.New("session keys not found")
	ErrClosed      = errors.New("key provider closed")
	ErrInvalidKeys = errors.New("invalid session key lengths")
	ErrInvalidTTL  = errors.New("invalid session TTL")
	ErrEmptyVKeyID = errors.New("empty virtual key ID")
)

type SessionKeys struct {
	material []byte
}

func NewSessionKeys(enc, mac []byte) (SessionKeys, error) {
	if len(enc) != EncKeyBytes || len(mac) != MACKeyBytes {
		return SessionKeys{}, ErrInvalidKeys
	}
	material := make([]byte, sessionBytes)
	copy(material[:EncKeyBytes], enc)
	copy(material[EncKeyBytes:], mac)
	return SessionKeys{material: material}, nil
}

func (k SessionKeys) Valid() bool { return len(k.material) == sessionBytes }

// EncKey and MACKey return views into the independently cloned key material.
// Callers must not retain or log them after session closure.
func (k SessionKeys) EncKey() []byte {
	if !k.Valid() {
		return nil
	}
	return k.material[:EncKeyBytes]
}

func (k SessionKeys) MACKey() []byte {
	if !k.Valid() {
		return nil
	}
	return k.material[EncKeyBytes:]
}

func (k SessionKeys) Clone() (SessionKeys, error) {
	if !k.Valid() {
		return SessionKeys{}, ErrInvalidKeys
	}
	material := make([]byte, sessionBytes)
	copy(material, k.material)
	return SessionKeys{material: material}, nil
}

// Zeroize overwrites the complete key-material backing array and invalidates
// both key views. Provider lookups always return independent clones.
func (k *SessionKeys) Zeroize() {
	if k == nil {
		return
	}
	zero(k.material)
	k.material = nil
}

func (k SessionKeys) String() string   { return "SessionKeys{REDACTED}" }
func (k SessionKeys) GoString() string { return "keys.SessionKeys{REDACTED}" }

type SessionExpirationProvider interface {
	SessionExpiresAt(sessionID string) (time.Time, bool)
}

type Provider interface {
	GetSessionKeys(sessionID string) SessionKeys
	StoreSession(sessionID string, sessionKeys SessionKeys, ttlSeconds int64) error
	GetMasterKEK() []byte
	RotateVKeySecret(vkeyID string) ([]byte, error)
	Close() error
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func validateID(id string) error {
	if id == "" {
		return errors.New("empty session ID")
	}
	if len(id) > 256 {
		return fmt.Errorf("session ID too long: %d", len(id))
	}
	return nil
}
