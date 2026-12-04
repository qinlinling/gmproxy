//go:build (linux || windows) && cgo

package provider

import "testing"

func TestTongsuoDeriveSharedSecretReportsUnsupportedKeyType(t *testing.T) {
	p := Tongsuo{}
	aPrivate, _, err := p.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer aPrivate.Reset()
	_, bPublic, err := p.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer bPublic.Reset()

	secret, err := p.DeriveSharedSecret(aPrivate, bPublic)
	if err == nil {
		t.Fatalf("expected pinned Tongsuo SDK to reject SM2 EVP_PKEY_derive, got %d-byte secret", len(secret))
	}
}
