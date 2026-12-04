package provider

import "errors"

// PrivateKey and PublicKey are opaque native key handles. They are only
// consumed by internal/gmcrypto wrappers and must never be serialized or
// logged by callers.
type PrivateKey struct {
	raw any
}

type PublicKey struct {
	raw any
}

func NewPrivateKey(raw any) *PrivateKey {
	if raw == nil {
		return nil
	}
	return &PrivateKey{raw: raw}
}

func NewPublicKey(raw any) *PublicKey {
	if raw == nil {
		return nil
	}
	return &PublicKey{raw: raw}
}

func (k *PrivateKey) Raw() any {
	if k == nil {
		return nil
	}
	return k.raw
}

func (k *PublicKey) Raw() any {
	if k == nil {
		return nil
	}
	return k.raw
}

// Reset drops the native handle reference. Native key memory is released by
// the binding/runtime finalizer; session byte keys are explicitly zeroized in
// internal/keys.
func (k *PrivateKey) Reset() {
	if k != nil {
		k.raw = nil
	}
}

func (k *PublicKey) Reset() {
	if k != nil {
		k.raw = nil
	}
}

type HMAC interface {
	Write([]byte) (int, error)
	Sum() ([]byte, error)
	Close()
}

type SM2Provider interface {
	GenerateKeyPair() (*PrivateKey, *PublicKey, error)
	PublicKeyDER(*PublicKey) ([]byte, error)
	ParsePublicKeyDER([]byte) (*PublicKey, error)
	SignDER(*PrivateKey, []byte) ([]byte, error)
	VerifyDER(*PublicKey, []byte, []byte) error
	DeriveSharedSecret(*PrivateKey, *PublicKey) ([]byte, error)
	Encrypt(*PublicKey, []byte) ([]byte, error)
	Decrypt(*PrivateKey, []byte) ([]byte, error)
}

type SM3Provider interface {
	Sum32([]byte) ([]byte, error)
	NewHMAC([]byte) (HMAC, error)
}

type CryptoProvider interface {
	Name() string
	Version() string
	SM2() SM2Provider
	SM3() SM3Provider
}

// Default returns Tongsuo/BabaSSL. tjfoc-gmsm is kept behind the gm_interop or
// gm_emergency build tag and is never selected by the production hot path.
func Default() CryptoProvider {
	return Tongsuo{}
}

var ErrNilKey = errors.New("nil crypto key")
