package gmsession

import (
	"bytes"
	"errors"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm2"
)

// Identity is an opaque SM2 signing identity plus its DER SubjectPublicKeyInfo.
// Private key material is never serialized by this package.
type Identity struct {
	PrivateKey   *provider.PrivateKey
	PublicKey    *provider.PublicKey
	PublicKeyDER []byte
}

func NewIdentity(p provider.CryptoProvider) (Identity, error) {
	privateKey, publicKey, err := sm2.GenerateKeyPairWith(p)
	if err != nil {
		return Identity{}, newError(CodeCryptoUnavailable, "generate SM2 identity failed", err)
	}
	publicDER, err := sm2.PublicKeyDERWith(p, publicKey)
	if err != nil {
		privateKey.Reset()
		publicKey.Reset()
		return Identity{}, newError(CodeCryptoUnavailable, "marshal SM2 public key failed", err)
	}
	return Identity{
		PrivateKey:   privateKey,
		PublicKey:    publicKey,
		PublicKeyDER: append([]byte(nil), publicDER...),
	}, nil
}

func (i Identity) validate(p provider.CryptoProvider) error {
	if p == nil || i.PrivateKey == nil || i.PublicKey == nil || len(i.PublicKeyDER) == 0 {
		return errors.New("incomplete SM2 identity")
	}
	actual, err := sm2.PublicKeyDERWith(p, i.PublicKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, i.PublicKeyDER) {
		return errors.New("SM2 public key DER does not match public key handle")
	}
	return nil
}

func (i *Identity) Close() {
	if i == nil {
		return
	}
	if i.PrivateKey != nil {
		i.PrivateKey.Reset()
		i.PrivateKey = nil
	}
	if i.PublicKey != nil {
		i.PublicKey.Reset()
		i.PublicKey = nil
	}
	zero(i.PublicKeyDER)
	i.PublicKeyDER = nil
}
