//go:build !cgo || (!linux && !windows)

package provider

import "errors"

const (
	TongsuoProviderName    = "tongsuo"
	TongsuoProviderVersion = "tongsuo-go-sdk/v1.0.0"
)

// ErrTongsuoUnavailable reports that the selected production backend requires
// Linux or Windows with cgo and a configured native Tongsuo/BabaSSL library.
var ErrTongsuoUnavailable = errors.New("Tongsuo provider requires linux/windows cgo and native Tongsuo/BabaSSL")

type Tongsuo struct{}

func (Tongsuo) Name() string     { return TongsuoProviderName }
func (Tongsuo) Version() string  { return TongsuoProviderVersion }
func (Tongsuo) SM2() SM2Provider { return Tongsuo{} }
func (Tongsuo) SM3() SM3Provider { return Tongsuo{} }

func (Tongsuo) GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	return nil, nil, ErrTongsuoUnavailable
}

func (Tongsuo) PublicKeyDER(*PublicKey) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) ParsePublicKeyDER([]byte) (*PublicKey, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) SignDER(*PrivateKey, []byte) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) VerifyDER(*PublicKey, []byte, []byte) error {
	return ErrTongsuoUnavailable
}

func (Tongsuo) DeriveSharedSecret(*PrivateKey, *PublicKey) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) Encrypt(*PublicKey, []byte) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) Decrypt(*PrivateKey, []byte) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) Sum32([]byte) ([]byte, error) {
	return nil, ErrTongsuoUnavailable
}

func (Tongsuo) NewHMAC([]byte) (HMAC, error) {
	return nil, ErrTongsuoUnavailable
}
