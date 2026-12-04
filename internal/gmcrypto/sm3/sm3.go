// Package sm3 is the only production-facing SM3 wrapper. It performs no
// handwritten digest or MAC implementation.
package sm3

import (
	"errors"
	"fmt"

	"gmproxy/internal/gmcrypto/provider"
)

const Size = 32

// Sum32 returns SM3(message) using the default Tongsuo provider.
func Sum32(message []byte) ([]byte, error) {
	return Sum32With(provider.Default(), message)
}

func Sum32With(p provider.CryptoProvider, message []byte) ([]byte, error) {
	if p == nil {
		return nil, provider.ErrNilKey
	}
	sum, err := p.SM3().Sum32(message)
	if err != nil {
		return nil, err
	}
	if len(sum) != Size {
		return nil, fmt.Errorf("unexpected SM3 size %d", len(sum))
	}
	return sum, nil
}

type HMAC struct {
	inner provider.HMAC
}

func NewHMAC(key []byte) (*HMAC, error) {
	return NewHMACWith(provider.Default(), key)
}

func NewHMACWith(p provider.CryptoProvider, key []byte) (*HMAC, error) {
	if p == nil {
		return nil, provider.ErrNilKey
	}
	if len(key) == 0 {
		return nil, errors.New("empty HMAC-SM3 key")
	}
	inner, err := p.SM3().NewHMAC(key)
	if err != nil {
		return nil, err
	}
	return &HMAC{inner: inner}, nil
}

func (h *HMAC) Write(p []byte) (int, error) {
	if h == nil || h.inner == nil {
		return 0, errors.New("closed HMAC-SM3")
	}
	return h.inner.Write(p)
}

func (h *HMAC) Sum() ([]byte, error) {
	if h == nil || h.inner == nil {
		return nil, errors.New("closed HMAC-SM3")
	}
	sum, err := h.inner.Sum()
	if err != nil {
		return nil, err
	}
	if len(sum) != Size {
		return nil, fmt.Errorf("unexpected HMAC-SM3 size %d", len(sum))
	}
	return sum, nil
}

func (h *HMAC) Close() {
	if h != nil && h.inner != nil {
		h.inner.Close()
		h.inner = nil
	}
}

// HMACSM3 computes HMAC-SM3 over the supplied parts without concatenating
// caller-owned buffers.
func HMACSM3(key []byte, parts ...[]byte) ([]byte, error) {
	return HMACSM3With(provider.Default(), key, parts...)
}

func HMACSM3With(p provider.CryptoProvider, key []byte, parts ...[]byte) ([]byte, error) {
	h, err := NewHMACWith(p, key)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	for _, part := range parts {
		if _, err := h.Write(part); err != nil {
			return nil, err
		}
	}
	return h.Sum()
}
