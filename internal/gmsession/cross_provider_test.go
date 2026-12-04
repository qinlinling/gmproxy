//go:build gm_interop && cgo && (linux || windows)

package gmsession

import (
	"bytes"
	"testing"
	"time"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/keys"
)

func TestCrossProviderHandshakeFallback(t *testing.T) {
	runProviderHandshake(t, provider.Tongsuo{}, provider.NewTJFOC(), KeyModePubEncrypt, "cross-fallback")
}

func TestInteropProviderHandshakeDerive(t *testing.T) {
	p := provider.NewTJFOC()
	runProviderHandshake(t, p, p, KeyModeDerive, "interop-derive")
}

func runProviderHandshake(t *testing.T, serverProvider, clientProvider provider.CryptoProvider, mode, clientID string) {
	t.Helper()
	now := time.UnixMilli(1760000000000)

	serverIdentity, err := NewIdentity(serverProvider)
	if err != nil {
		t.Fatal(err)
	}
	defer serverIdentity.Close()
	clientIdentity, err := NewIdentity(clientProvider)
	if err != nil {
		t.Fatal(err)
	}
	defer clientIdentity.Close()

	store, err := keys.NewMemoryProviderWithClock(bytes.Repeat([]byte{0x24}, 32), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ServerConfig{
		Crypto:   serverProvider,
		Identity: serverIdentity,
		Clients: StaticClientKeyResolver{
			clientID: append([]byte(nil), clientIdentity.PublicKeyDER...),
		},
		Sessions:     store,
		Now:          func() time.Time { return now },
		SessionTTL:   DefaultSessionTTL,
		AllowedModes: []string{mode},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client, err := NewClient(ClientConfig{
		ClientID:           clientID,
		Crypto:             clientProvider,
		Identity:           clientIdentity,
		ServerPublicKeyDER: serverIdentity.PublicKeyDER,
		Now:                func() time.Time { return now },
		KeyMode:            mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	hello, pending, err := client.CreateHello()
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	serverHello, err := server.Handshake(hello)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.CompleteHello(pending, *serverHello)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()
	serverSession, err := server.Lookup(clientSession.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	if len(clientSession.Keys.EncKey()) != keys.EncKeyBytes ||
		len(clientSession.Keys.MACKey()) != keys.MACKeyBytes {
		t.Fatalf("%s/%s %s produced %d/%d key bytes, want %d/%d",
			serverProvider.Name(), clientProvider.Name(), mode,
			len(clientSession.Keys.EncKey()), len(clientSession.Keys.MACKey()),
			keys.EncKeyBytes, keys.MACKeyBytes)
	}
	if !bytes.Equal(clientSession.Keys.EncKey(), serverSession.Keys.EncKey()) ||
		!bytes.Equal(clientSession.Keys.MACKey(), serverSession.Keys.MACKey()) {
		t.Fatalf("%s/%s %s produced different keys", serverProvider.Name(), clientProvider.Name(), mode)
	}
}
