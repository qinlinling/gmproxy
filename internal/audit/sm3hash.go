package audit

import gm3 "gmproxy/internal/gmcrypto/sm3"

// sm3Hasher adapts the exclusive SM3 wrapper owned by M03. No audit file
// implements or substitutes the SM3 algorithm.
type sm3Hasher struct{}

func (sm3Hasher) Sum(data []byte) []byte {
	digest, _ := gm3.Sum32(data)
	return digest
}
