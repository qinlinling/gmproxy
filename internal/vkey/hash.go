package vkey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
)

// Sum256Func is supplied by the sole GM wrapper (internal/gmcrypto/sm3).
// Keeping the function boundary here prevents direct GM library calls outside
// internal/gmcrypto while preserving the frozen sm3(secret|per_key_salt)
// contract.
type Sum256Func func([]byte) [32]byte

// SecretHasher computes the salted secret hash stored by the SQLite backend.
type SecretHasher interface {
	HashSecret(secret, salt []byte) [32]byte
}

type sumHasher struct {
	sum Sum256Func
}

// NewSecretHasher wraps a 256-bit hash function. Production wiring must pass
// the SM3 Sum256 implementation from internal/gmcrypto/sm3. Tests may use a
// deterministic non-GM test function without creating production values.
func NewSecretHasher(sum Sum256Func) (SecretHasher, error) {
	if sum == nil {
		return nil, newError(CodeValidationFailed, "secret hasher is required", nil)
	}
	return sumHasher{sum: sum}, nil
}

func (h sumHasher) HashSecret(secret, salt []byte) [32]byte {
	input := make([]byte, 0, len(secret)+len(salt))
	input = append(input, secret...)
	input = append(input, salt...)
	return h.sum(input)
}

const (
	secretSize = 32
	saltSize   = 16
)

func generateSecret() (string, error) {
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", newError(CodeStorage, "generate secret", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func generateSalt() ([]byte, string, error) {
	raw := make([]byte, saltSize)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", newError(CodeStorage, "generate salt", err)
	}
	return raw, base64.StdEncoding.EncodeToString(raw), nil
}

func decodeSalt(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 {
		return nil, newError(CodeValidationFailed, "salt is not valid base64", err)
	}
	return raw, nil
}

func encodeHash(sum [32]byte) string {
	return hex.EncodeToString(sum[:])
}

func decodeHash(encoded string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) != len(out) {
		return out, newError(CodeValidationFailed, "secret hash is not valid hex", err)
	}
	copy(out[:], raw)
	return out, nil
}
