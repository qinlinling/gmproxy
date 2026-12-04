package audit

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// Hasher is the only hash boundary used by the audit module. Production
// callers must construct it from internal/gmcrypto/sm3; tests may inject a
// deterministic non-SM3 fixture explicitly labelled MOCK.
type Hasher interface {
	Sum(data []byte) []byte
}

const (
	// HashSize is the SM3 digest size.
	HashSize = 32
	// GenesisHash is prev_hash of seq=1.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

func hexDigest(hasher Hasher, data []byte) (string, error) {
	if hasher == nil {
		return "", errors.New("audit: hasher is required")
	}
	digest := hasher.Sum(data)
	if len(digest) != HashSize {
		return "", fmt.Errorf("audit: hash returned %d bytes, want %d", len(digest), HashSize)
	}
	return hex.EncodeToString(digest), nil
}
