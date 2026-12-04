// Package kdf implements HKDF-SM3 composition through internal/gmcrypto/sm3.
// The SM3 and HMAC-SM3 primitives remain supplied by Tongsuo/BabaSSL.
package kdf

import (
	"errors"
	"fmt"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm3"
)

const hashLen = sm3.Size

// HKDFSM3 derives length bytes using RFC 5869 HKDF with HMAC-SM3.
func HKDFSM3(ikm, salt, info []byte, length int) ([]byte, error) {
	return HKDFSM3With(provider.Default(), ikm, salt, info, length)
}

// HKDFSM3With derives output with an explicit CryptoProvider so interoperability
// tests can compare Tongsuo and tjfoc-gmsm without changing production calls.
func HKDFSM3With(p provider.CryptoProvider, ikm, salt, info []byte, length int) ([]byte, error) {
	if p == nil {
		return nil, provider.ErrNilKey
	}
	if len(ikm) == 0 {
		return nil, errors.New("HKDF-SM3 requires non-empty IKM")
	}
	if length <= 0 || length > 255*hashLen {
		return nil, fmt.Errorf("invalid HKDF-SM3 output length %d", length)
	}

	saltCopy := append([]byte(nil), salt...)
	if len(saltCopy) == 0 {
		saltCopy = make([]byte, hashLen)
	}
	prk, err := sm3.HMACSM3With(p, saltCopy, ikm)
	zero(saltCopy)
	if err != nil {
		return nil, fmt.Errorf("HKDF-SM3 extract: %w", err)
	}
	defer zero(prk)

	blocks := (length + hashLen - 1) / hashLen
	okm := make([]byte, 0, blocks*hashLen)
	t := []byte(nil)
	for counter := byte(1); counter <= byte(blocks); counter++ {
		h, err := sm3.NewHMACWith(p, prk)
		if err != nil {
			zero(okm)
			return nil, err
		}
		if _, err := h.Write(t); err != nil {
			h.Close()
			zero(okm)
			return nil, err
		}
		if _, err := h.Write(info); err != nil {
			h.Close()
			zero(okm)
			return nil, err
		}
		if _, err := h.Write([]byte{counter}); err != nil {
			h.Close()
			zero(okm)
			return nil, err
		}
		next, err := h.Sum()
		h.Close()
		if err != nil {
			zero(okm)
			return nil, err
		}
		zero(t)
		t = next
		okm = append(okm, t...)
	}
	zero(t)
	return okm[:length], nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
