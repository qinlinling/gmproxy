// Package sm2 exposes production SM2 operations through provider adapters. It
// contains no handwritten SM2 implementation.
package sm2

import (
	"errors"

	"gmproxy/internal/gmcrypto/provider"
)

type PrivateKey = provider.PrivateKey
type PublicKey = provider.PublicKey

func GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	return GenerateKeyPairWith(provider.Default())
}

func GenerateKeyPairWith(p provider.CryptoProvider) (*PrivateKey, *PublicKey, error) {
	if p == nil {
		return nil, nil, provider.ErrNilKey
	}
	return p.SM2().GenerateKeyPair()
}

func PublicKeyDER(key *PublicKey) ([]byte, error) {
	return PublicKeyDERWith(provider.Default(), key)
}

func PublicKeyDERWith(p provider.CryptoProvider, key *PublicKey) ([]byte, error) {
	if p == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().PublicKeyDER(key)
}

func ParsePublicKeyDER(der []byte) (*PublicKey, error) {
	return ParsePublicKeyDERWith(provider.Default(), der)
}

func ParsePublicKeyDERWith(p provider.CryptoProvider, der []byte) (*PublicKey, error) {
	if p == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().ParsePublicKeyDER(der)
}

// SignDER returns an ASN.1 DER SEQUENCE(r,s) SM2 signature with the default
// empty/default UID semantics exposed by the selected provider.
func SignDER(private *PrivateKey, message []byte) ([]byte, error) {
	return SignDERWith(provider.Default(), private, message)
}

func SignDERWith(p provider.CryptoProvider, private *PrivateKey, message []byte) ([]byte, error) {
	if p == nil || private == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().SignDER(private, message)
}

func VerifyDER(public *PublicKey, message, signature []byte) error {
	return VerifyDERWith(provider.Default(), public, message, signature)
}

func VerifyDERWith(p provider.CryptoProvider, public *PublicKey, message, signature []byte) error {
	if p == nil || public == nil {
		return provider.ErrNilKey
	}
	if len(signature) == 0 {
		return errors.New("empty SM2 DER signature")
	}
	return p.SM2().VerifyDER(public, message, signature)
}

// DeriveSharedSecret performs EVP_PKEY DeriveSharedSecret on SM2 keys when the
// selected backend is Tongsuo. This is key_mode=sm2_derive in
// docs/wire-format.md, not standardized SM2 key exchange (GB/T 32918.3 KEG).
func DeriveSharedSecret(private *PrivateKey, peerPublic *PublicKey) ([]byte, error) {
	return DeriveSharedSecretWith(provider.Default(), private, peerPublic)
}

func DeriveSharedSecretWith(p provider.CryptoProvider, private *PrivateKey, peerPublic *PublicKey) ([]byte, error) {
	if p == nil || private == nil || peerPublic == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().DeriveSharedSecret(private, peerPublic)
}

// Encrypt and Decrypt support only the explicitly approved sm2_pubencrypt
// fallback. They are never an implicit downgrade from sm2_derive.
func Encrypt(public *PublicKey, plaintext []byte) ([]byte, error) {
	return EncryptWith(provider.Default(), public, plaintext)
}

func EncryptWith(p provider.CryptoProvider, public *PublicKey, plaintext []byte) ([]byte, error) {
	if p == nil || public == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().Encrypt(public, plaintext)
}

func Decrypt(private *PrivateKey, ciphertext []byte) ([]byte, error) {
	return DecryptWith(provider.Default(), private, ciphertext)
}

func DecryptWith(p provider.CryptoProvider, private *PrivateKey, ciphertext []byte) ([]byte, error) {
	if p == nil || private == nil {
		return nil, provider.ErrNilKey
	}
	return p.SM2().Decrypt(private, ciphertext)
}
