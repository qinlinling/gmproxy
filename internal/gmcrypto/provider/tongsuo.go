//go:build (linux || windows) && cgo

package provider

import (
	"errors"
	"fmt"
	"runtime"

	tsm2 "github.com/tongsuo-project/tongsuo-go-sdk/crypto"
	tsm2alg "github.com/tongsuo-project/tongsuo-go-sdk/crypto/sm2"
	tsm3 "github.com/tongsuo-project/tongsuo-go-sdk/crypto/sm3"
)

const (
	TongsuoProviderName    = "tongsuo"
	TongsuoProviderVersion = "tongsuo-go-sdk/v1.0.0"
)

// Tongsuo is the production CryptoProvider selected by Default.
type Tongsuo struct{}

func (Tongsuo) Name() string     { return TongsuoProviderName }
func (Tongsuo) Version() string  { return TongsuoProviderVersion }
func (Tongsuo) SM2() SM2Provider { return Tongsuo{} }
func (Tongsuo) SM3() SM3Provider { return Tongsuo{} }

func (Tongsuo) GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	privRaw, err := tsm2alg.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("tongsuo generate SM2 key: %w", err)
	}
	priv, ok := privRaw.(tsm2.PrivateKey)
	if !ok {
		return nil, nil, errors.New("tongsuo returned invalid SM2 private key")
	}
	pubDER, err := priv.Public().MarshalPKIXPublicKeyDER()
	if err != nil {
		return nil, nil, fmt.Errorf("tongsuo marshal SM2 public key: %w", err)
	}
	pub, err := tsm2.LoadPublicKeyFromDER(pubDER)
	if err != nil {
		return nil, nil, fmt.Errorf("tongsuo load generated SM2 public key: %w", err)
	}
	return NewPrivateKey(priv), NewPublicKey(pub), nil
}

func (Tongsuo) PublicKeyDER(key *PublicKey) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	pub, ok := key.Raw().(tsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 public key")
	}
	der, err := pub.MarshalPKIXPublicKeyDER()
	if err != nil {
		return nil, fmt.Errorf("tongsuo marshal SM2 public key DER: %w", err)
	}
	return append([]byte(nil), der...), nil
}

func (Tongsuo) ParsePublicKeyDER(der []byte) (*PublicKey, error) {
	if len(der) == 0 {
		return nil, errors.New("empty SM2 public key DER")
	}
	pub, err := tsm2.LoadPublicKeyFromDER(append([]byte(nil), der...))
	if err != nil {
		return nil, fmt.Errorf("tongsuo parse SM2 public key DER: %w", err)
	}
	if pub.KeyType() != tsm2.NidSM2 {
		return nil, errors.New("public key is not SM2")
	}
	return NewPublicKey(pub), nil
}

func (Tongsuo) SignDER(key *PrivateKey, message []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := key.Raw().(tsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 private key")
	}
	sig, err := tsm2alg.SignASN1(priv, append([]byte(nil), message...))
	if err != nil {
		return nil, fmt.Errorf("tongsuo SM2 DER sign: %w", err)
	}
	return sig, nil
}

func (Tongsuo) VerifyDER(key *PublicKey, message, signature []byte) error {
	if key == nil || key.Raw() == nil {
		return ErrNilKey
	}
	pub, ok := key.Raw().(tsm2.PublicKey)
	if !ok {
		return errors.New("invalid Tongsuo SM2 public key")
	}
	if err := tsm2alg.VerifyASN1(pub, message, signature); err != nil {
		return fmt.Errorf("tongsuo SM2 DER verify: %w", err)
	}
	return nil
}

// DeriveSharedSecret uses EVP_PKEY_derive on the SM2 curve. It is the
// DeriveSharedSecret semantic named by docs/wire-format.md; it is deliberately
// not described as standardized SM2 key exchange.
func (Tongsuo) DeriveSharedSecret(private *PrivateKey, peer *PublicKey) ([]byte, error) {
	if private == nil || private.Raw() == nil || peer == nil || peer.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := private.Raw().(tsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 private key")
	}
	pub, ok := peer.Raw().(tsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 public key")
	}
	shared, err := tsm2.DeriveSharedSecret(priv, pub)
	if err != nil {
		return nil, fmt.Errorf("tongsuo SM2 DeriveSharedSecret: %w", err)
	}
	if len(shared) == 0 {
		return nil, errors.New("tongsuo SM2 DeriveSharedSecret returned empty secret")
	}
	return shared, nil
}

func (Tongsuo) Encrypt(key *PublicKey, plaintext []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	pub, ok := key.Raw().(tsm2.PublicKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 public key")
	}
	out, err := tsm2alg.Encrypt(pub, append([]byte(nil), plaintext...))
	if err != nil {
		return nil, fmt.Errorf("tongsuo SM2 public-key encrypt: %w", err)
	}
	return out, nil
}

func (Tongsuo) Decrypt(key *PrivateKey, ciphertext []byte) ([]byte, error) {
	if key == nil || key.Raw() == nil {
		return nil, ErrNilKey
	}
	priv, ok := key.Raw().(tsm2.PrivateKey)
	if !ok {
		return nil, errors.New("invalid Tongsuo SM2 private key")
	}
	out, err := tsm2alg.Decrypt(priv, append([]byte(nil), ciphertext...))
	if err != nil {
		return nil, fmt.Errorf("tongsuo SM2 private decrypt: %w", err)
	}
	return out, nil
}

func (Tongsuo) Sum32(data []byte) ([]byte, error) {
	if len(data) == 0 {
		h, err := tsm3.New()
		if err != nil {
			return nil, fmt.Errorf("tongsuo SM3 init: %w", err)
		}
		defer h.Close()
		return h.Sum(nil), nil
	}
	sum := tsm3.Sum(data)
	return append([]byte(nil), sum[:]...), nil
}

func (Tongsuo) NewHMAC(key []byte) (HMAC, error) {
	if len(key) == 0 {
		return nil, errors.New("Tongsuo binding requires a non-empty HMAC key")
	}
	h, err := tsm2.NewHMAC(append([]byte(nil), key...), tsm2.DigestSM3)
	if err != nil {
		return nil, fmt.Errorf("tongsuo HMAC-SM3 init: %w", err)
	}
	return &tongsuoHMAC{inner: h}, nil
}

type tongsuoHMAC struct {
	inner *tsm2.HMAC
}

func (h *tongsuoHMAC) Write(p []byte) (int, error) {
	if h == nil || h.inner == nil {
		return 0, errors.New("closed HMAC-SM3")
	}
	return h.inner.Write(p)
}

func (h *tongsuoHMAC) Sum() ([]byte, error) {
	if h == nil || h.inner == nil {
		return nil, errors.New("closed HMAC-SM3")
	}
	return h.inner.Final()
}

func (h *tongsuoHMAC) Close() {
	if h == nil || h.inner == nil {
		return
	}
	inner := h.inner
	h.inner = nil
	// tongsuo-go-sdk v1.0.0 installs a finalizer that calls HMAC.Close without
	// clearing its native pointer. Cancel that finalizer before the explicit
	// close so the HMAC_CTX is freed exactly once.
	runtime.SetFinalizer(inner, nil)
	inner.Close()
}
