//go:build gm_interop || gm_emergency

package provider

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	tjfocsm2 "github.com/tjfoc/gmsm/sm2"
	tjfocsm3 "github.com/tjfoc/gmsm/sm3"
	tjfocx509 "github.com/tjfoc/gmsm/x509"
)

const (
	TJFOCProviderName    = "tjfoc-gmsm"
	TJFOCProviderVersion = "v1.4.1"
)

// TJFOC is permitted only for interoperability tests and explicitly selected
// emergency fallback. It is excluded from ordinary production builds.
type TJFOC struct{}

func NewTJFOC() CryptoProvider { return TJFOC{} }

func (TJFOC) Name() string     { return TJFOCProviderName }
func (TJFOC) Version() string  { return TJFOCProviderVersion }
func (TJFOC) SM2() SM2Provider { return TJFOC{} }
func (TJFOC) SM3() SM3Provider { return TJFOC{} }

func (TJFOC) GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	priv, err := tjfocsm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("tjfoc generate SM2 key: %w", err)
	}
	return NewPrivateKey(priv), NewPublicKey(&priv.PublicKey), nil
}

func (TJFOC) PublicKeyDER(key *PublicKey) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	pub, ok := key.Raw().(*tjfocsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 public key")
	}
	return tjfocx509.MarshalPKIXPublicKey(pub)
}

func (TJFOC) ParsePublicKeyDER(der []byte) (*PublicKey, error) {
	raw, err := tjfocx509.ParsePKIXPublicKey(append([]byte(nil), der...))
	if err != nil {
		return nil, fmt.Errorf("tjfoc parse SM2 public key DER: %w", err)
	}
	pub, ok := raw.(*tjfocsm2.PublicKey)
	if !ok {
		ecdsaPub, ecdsaOK := raw.(*ecdsa.PublicKey)
		if !ecdsaOK || ecdsaPub.Curve != tjfocsm2.P256Sm2() {
			return nil, errors.New("public key is not tjfoc SM2")
		}
		pub = &tjfocsm2.PublicKey{Curve: ecdsaPub.Curve, X: ecdsaPub.X, Y: ecdsaPub.Y}
	}
	return NewPublicKey(pub), nil
}

func (TJFOC) SignDER(key *PrivateKey, message []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := key.Raw().(*tjfocsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 private key")
	}
	sig, err := priv.Sign(rand.Reader, append([]byte(nil), message...), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("tjfoc SM2 DER sign: %w", err)
	}
	return sig, nil
}

func (TJFOC) VerifyDER(key *PublicKey, message, signature []byte) error {
	if key == nil || key.Raw() == nil {
		return ErrNilKey
	}
	pub, ok := key.Raw().(*tjfocsm2.PublicKey)
	if !ok {
		return errors.New("invalid tjfoc SM2 public key")
	}
	if !pub.Verify(message, signature) {
		return errors.New("tjfoc SM2 DER verify failed")
	}
	return nil
}

func (TJFOC) DeriveSharedSecret(private *PrivateKey, peer *PublicKey) ([]byte, error) {
	if private == nil || private.Raw() == nil || peer == nil || peer.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := private.Raw().(*tjfocsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 private key")
	}
	pub, ok := peer.Raw().(*tjfocsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 public key")
	}
	x, _ := pub.Curve.ScalarMult(pub.X, pub.Y, priv.D.Bytes())
	if x == nil {
		return nil, errors.New("tjfoc SM2 shared-secret derivation failed")
	}
	out := make([]byte, 32)
	x.FillBytes(out)
	return out, nil
}

func (TJFOC) Encrypt(key *PublicKey, plaintext []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	pub, ok := key.Raw().(*tjfocsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 public key")
	}
	return tjfocsm2.EncryptAsn1(pub, append([]byte(nil), plaintext...), rand.Reader)
}

func (TJFOC) Decrypt(key *PrivateKey, ciphertext []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := key.Raw().(*tjfocsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid tjfoc SM2 private key")
	}
	return priv.DecryptAsn1(append([]byte(nil), ciphertext...))
}

func (TJFOC) Sum32(data []byte) ([]byte, error) {
	h := tjfocsm3.New()
	if _, err := h.Write(append([]byte(nil), data...)); err != nil {
		return nil, fmt.Errorf("tjfoc SM3: %w", err)
	}
	return h.Sum(nil), nil
}

func (TJFOC) NewHMAC(key []byte) (HMAC, error) {
	if len(key) == 0 {
		return nil, errors.New("empty HMAC key")
	}
	h := hmac.New(tjfocsm3.New, append([]byte(nil), key...))
	return &tjfocHMAC{inner: h}, nil
}

type tjfocHMAC struct {
	inner interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
		Reset()
	}
}

func (h *tjfocHMAC) Write(p []byte) (int, error) {
	if h == nil || h.inner == nil {
		return 0, errors.New("closed HMAC-SM3")
	}
	return h.inner.Write(p)
}

func (h *tjfocHMAC) Sum() ([]byte, error) {
	if h == nil || h.inner == nil {
		return nil, errors.New("closed HMAC-SM3")
	}
	return h.inner.Sum(nil), nil
}

func (h *tjfocHMAC) Close() {
	if h != nil {
		h.inner = nil
	}
}

var _ = big.NewInt
