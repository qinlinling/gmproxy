//go:build (linux || windows) && cgo

package gmsession

import (
	"bytes"
	"testing"
	"time"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/keys"
)

type handshakeFixture struct {
	provider provider.CryptoProvider
	now      func() time.Time
	advance  func(time.Duration)
	server   *Server
	serverID Identity
	clientID Identity
}

func newHandshakeFixture(t *testing.T, mode string) *handshakeFixture {
	t.Helper()
	p := provider.Tongsuo{}
	now := time.UnixMilli(1760000000000)
	nowFunc := func() time.Time { return now }
	serverIdentity, err := NewIdentity(p)
	if err != nil {
		t.Fatal(err)
	}
	clientIdentity, err := NewIdentity(p)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := keys.NewMemoryProviderWithClock(bytes.Repeat([]byte{0x42}, 32), nowFunc)
	if err != nil {
		t.Fatal(err)
	}
	allowedModes := []string{KeyModeDerive, KeyModePubEncrypt}
	server, err := NewServer(ServerConfig{
		Crypto:   p,
		Identity: serverIdentity,
		Clients: StaticClientKeyResolver{
			"app_credit": append([]byte(nil), clientIdentity.PublicKeyDER...),
		},
		Sessions:     sessionKeys,
		Now:          func() time.Time { return now },
		SessionTTL:   DefaultSessionTTL,
		AllowedModes: allowedModes,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Close()
		serverIdentity.Close()
		clientIdentity.Close()
	})
	return &handshakeFixture{
		provider: p,
		now:      nowFunc,
		advance: func(d time.Duration) {
			now = now.Add(d)
		},
		server:   server,
		serverID: serverIdentity,
		clientID: clientIdentity,
	}
}

func (f *handshakeFixture) newClient(t *testing.T, mode string, now func() time.Time) *Client {
	t.Helper()
	client, err := NewClient(ClientConfig{
		ClientID:           "app_credit",
		Crypto:             f.provider,
		Identity:           f.clientID,
		ServerPublicKeyDER: f.serverID.PublicKeyDER,
		Now:                now,
		KeyMode:            mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestDeriveModeReportsTongsuoUnsupported(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	client := f.newClient(t, KeyModeDerive, f.now)

	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	_, err = f.server.Handshake(hello)
	if ErrorCodeOf(err) != CodeCryptoUnavailable {
		t.Fatalf("expected CRYPTO_UNAVAILABLE for unsupported Tongsuo DeriveSharedSecret, got %v", err)
	}
}

func TestPubEncryptFallbackHandshakeAndTTL(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	client := f.newClient(t, KeyModePubEncrypt, f.now)

	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	if hello.KeyMaterial == "" {
		t.Fatal("fallback request has no key_material")
	}
	serverHello, err := f.server.Handshake(hello)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.CompleteHello(pending, *serverHello)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()
	serverSession, err := f.server.Lookup(clientSession.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	if !bytes.Equal(clientSession.Keys.EncKey(), serverSession.Keys.EncKey()) ||
		!bytes.Equal(clientSession.Keys.MACKey(), serverSession.Keys.MACKey()) {
		t.Fatal("fallback client and server derived different session keys")
	}
	if len(clientSession.Keys.EncKey()) != keys.EncKeyBytes || len(clientSession.Keys.MACKey()) != keys.MACKeyBytes {
		t.Fatal("fallback derived enc/mac keys do not match the 16/32-byte contract")
	}
	f.advance(DefaultSessionTTL)
	if _, err := f.server.Lookup(clientSession.SessionID); ErrorCodeOf(err) != CodeSessionExpired {
		t.Fatalf("expected SESSION_EXPIRED, got %v", err)
	}
}

func TestHandshakeRejectsTamperAndBadSignature(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	client := f.newClient(t, KeyModePubEncrypt, f.now)

	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	nonce, _ := decodeBase64("nonce", hello.NonceC, NonceBytes, NonceBytes)
	nonce[0] ^= 0x80
	hello.NonceC = encodeBase64(nonce)
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthBadSignature {
		t.Fatalf("expected AUTH_BAD_SIG for tampered nonce, got %v", err)
	}

	hello, pending2, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending2.Close()
	decoded, err := hello.decode()
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := BuildClientTranscript(ClientTranscriptInput{
		ClientID:     decoded.clientID,
		ClientPubDER: decoded.clientPubDER,
		NonceC:       decoded.nonceC,
		TimestampMS:  decoded.timestampMS,
		KeyMode:      decoded.keyMode,
		KeyMaterial:  decoded.keyMaterial,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentity(provider.Tongsuo{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	badSignature, err := provider.Tongsuo{}.SM2().SignDER(other.PrivateKey, transcript)
	if err != nil {
		t.Fatal(err)
	}
	hello.Signature = encodeBase64(badSignature)
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthBadSignature {
		t.Fatalf("expected AUTH_BAD_SIG for wrong signature, got %v", err)
	}
}

func TestHandshakeRejectsClockSkewAndDuplicate(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	clientNow := f.now().Add(MaxClockSkew + time.Second)
	client := f.newClient(t, KeyModePubEncrypt, func() time.Time { return clientNow })
	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthClockSkew {
		t.Fatalf("expected AUTH_CLOCK_SKEW, got %v", err)
	}

	client = f.newClient(t, KeyModePubEncrypt, f.now)
	hello, pending2, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending2.Close()
	if _, err := f.server.Handshake(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthReplay {
		t.Fatalf("expected AUTH_REPLAY, got %v", err)
	}
}

func TestServerRejectsUnregisteredClient(t *testing.T) {
	f := newHandshakeFixture(t, KeyModePubEncrypt)
	client := f.newClient(t, KeyModePubEncrypt, f.now)
	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	hello.ClientPub = encodeBase64([]byte{0x30, 0x00})
	if _, err := f.server.Handshake(hello); ErrorCodeOf(err) != CodeAuthRequired {
		t.Fatalf("expected AUTH_REQUIRED, got %v", err)
	}
}
