package gmsession

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestBuildTranscriptWireFormatDerive(t *testing.T) {
	input := ClientTranscriptInput{
		ClientID:     "app_credit",
		ClientPubDER: []byte{0x01, 0x02, 0x03, 0x04},
		NonceC:       make([]byte, NonceBytes),
		TimestampMS:  1760000000000,
		KeyMode:      KeyModeDerive,
	}
	for i := range input.NonceC {
		input.NonceC[i] = byte(i)
	}
	got, err := BuildClientTranscript(input)
	if err != nil {
		t.Fatal(err)
	}
	const wantHex = "474d2d574952452d5631636c69656e740000000a6170705f6372656469740000000401020304000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000199c82cc0000000000a736d325f646572697665"
	want, _ := hex.DecodeString(wantHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("client transcript mismatch\n got=%x\nwant=%x", got, want)
	}

	serverInput := ServerTranscriptInput{
		Client:          input,
		ClientSignature: []byte{0xaa, 0xbb, 0xcc},
		ServerPubDER:    []byte{0x05, 0x06, 0x07, 0x08},
		NonceS:          make([]byte, NonceBytes),
		SessionTTL:      1800,
		KeyMode:         KeyModeDerive,
	}
	for i := range serverInput.NonceS {
		serverInput.NonceS[i] = byte(i + 32)
	}
	got, err = BuildServerTranscript(serverInput)
	if err != nil {
		t.Fatal(err)
	}
	const serverWantHex = "474d2d574952452d5631636c69656e740000000a6170705f6372656469740000000401020304000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000199c82cc0000000000a736d325f64657269766500000003aabbcc7365727665720000000405060708202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f00000000000007080000000a736d325f646572697665"
	want, _ = hex.DecodeString(serverWantHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("server transcript mismatch\n got=%x\nwant=%x", got, want)
	}
}

func TestBuildTranscriptRejectsDeriveKeyMaterial(t *testing.T) {
	_, err := BuildClientTranscript(ClientTranscriptInput{
		ClientID:     "app",
		ClientPubDER: []byte{1},
		NonceC:       make([]byte, NonceBytes),
		TimestampMS:  1,
		KeyMode:      KeyModeDerive,
		KeyMaterial:  []byte{1},
	})
	if err == nil {
		t.Fatal("expected derive transcript to reject key_material")
	}
}

func TestBuildTranscriptFallbackBindsKeyMaterial(t *testing.T) {
	base := ClientTranscriptInput{
		ClientID:     "app",
		ClientPubDER: []byte{1},
		NonceC:       make([]byte, NonceBytes),
		TimestampMS:  1,
		KeyMode:      KeyModePubEncrypt,
		KeyMaterial:  []byte{1, 2, 3},
	}
	first, err := BuildClientTranscript(base)
	if err != nil {
		t.Fatal(err)
	}
	base.KeyMaterial[0] = 9
	second, err := BuildClientTranscript(base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("fallback transcript did not bind key_material")
	}
}
