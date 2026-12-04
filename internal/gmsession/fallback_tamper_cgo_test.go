//go:build (linux || windows) && cgo

package gmsession

import "testing"

func TestFallbackTranscriptRejectsKeyMaterialTamper(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	client := f.newClient(t, KeyModePubEncrypt, f.now)
	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	material, err := decodeBase64("key_material", hello.KeyMaterial, SessionSecretBytes, 1024)
	if err != nil {
		t.Fatal(err)
	}
	material[0] ^= 0x40
	hello.KeyMaterial = encodeBase64(material)
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthBadSignature {
		t.Fatalf("expected AUTH_BAD_SIG for key_material tamper, got %v", err)
	}
}
