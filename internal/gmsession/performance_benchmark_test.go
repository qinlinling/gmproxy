//go:build (linux || windows) && cgo

package gmsession

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"gmproxy/internal/gmcrypto/aead"
	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/keys"
)

type benchmarkHandshakeFixture struct {
	provider provider.CryptoProvider
	now      func() time.Time
	server   *Server
	client   *Client
}

func newBenchmarkHandshakeFixture(tb testing.TB) *benchmarkHandshakeFixture {
	tb.Helper()
	p := provider.Tongsuo{}
	now := time.UnixMilli(1760000000000)
	nowFunc := func() time.Time { return now }

	serverIdentity, err := NewIdentity(p)
	if err != nil {
		tb.Fatal(err)
	}
	clientIdentity, err := NewIdentity(p)
	if err != nil {
		tb.Fatal(err)
	}
	store, err := keys.NewMemoryProviderWithClock(bytes.Repeat([]byte{0x42}, 32), nowFunc)
	if err != nil {
		tb.Fatal(err)
	}
	server, err := NewServer(ServerConfig{
		Crypto:   p,
		Identity: serverIdentity,
		Clients: StaticClientKeyResolver{
			"app_credit": append([]byte(nil), clientIdentity.PublicKeyDER...),
		},
		Sessions:     store,
		Now:          nowFunc,
		SessionTTL:   DefaultSessionTTL,
		AllowedModes: []string{KeyModeDerive, KeyModePubEncrypt},
	})
	if err != nil {
		tb.Fatal(err)
	}
	client, err := NewClient(ClientConfig{
		ClientID:           "app_credit",
		Crypto:             p,
		Identity:           clientIdentity,
		ServerPublicKeyDER: serverIdentity.PublicKeyDER,
		Now:                nowFunc,
		KeyMode:            KeyModePubEncrypt,
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		client.Close()
		_ = server.Close()
		clientIdentity.Close()
		serverIdentity.Close()
	})
	return &benchmarkHandshakeFixture{
		provider: p,
		now:      nowFunc,
		server:   server,
		client:   client,
	}
}

func (f *benchmarkHandshakeFixture) createSession(tb testing.TB) string {
	tb.Helper()
	hello, pending, err := f.client.CreateHello()
	if err != nil {
		tb.Fatal(err)
	}
	defer pending.Close()
	serverHello, err := f.server.Handshake(hello)
	if err != nil {
		tb.Fatal(err)
	}
	clientSession, err := f.client.CompleteHello(pending, *serverHello)
	if err != nil {
		tb.Fatal(err)
	}
	sessionID := clientSession.SessionID
	clientSession.Close()
	return sessionID
}

func BenchmarkHandshakeColdPubEncrypt(b *testing.B) {
	f := newBenchmarkHandshakeFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hello, pending, err := f.client.CreateHello()
		if err != nil {
			b.Fatal(err)
		}
		serverHello, err := f.server.Handshake(hello)
		if err != nil {
			pending.Close()
			b.Fatal(err)
		}
		clientSession, err := f.client.CompleteHello(pending, *serverHello)
		if err != nil {
			pending.Close()
			b.Fatal(err)
		}
		clientSession.Close()
		pending.Close()
	}
}

func BenchmarkSessionLookupHot(b *testing.B) {
	f := newBenchmarkHandshakeFixture(b)
	sessionID := f.createSession(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := f.server.Lookup(sessionID)
		if err != nil {
			b.Fatal(err)
		}
		if !session.Keys.Valid() {
			b.Fatal("invalid session keys")
		}
		session.Close()
	}
}

type benchmarkRequest struct {
	context aead.RequestContext
	body    []byte
	auth    string
}

func BenchmarkRequestHotPathSessionAndCrypto(b *testing.B) {
	for _, size := range []int{1024, 16384} {
		b.Run(fmt.Sprintf("%dKB", size/1024), func(b *testing.B) {
			f := newBenchmarkHandshakeFixture(b)
			sessionID := f.createSession(b)
			keysView := f.server.sessions.GetSessionKeys(sessionID)
			if !keysView.Valid() {
				b.Fatal("invalid session keys")
			}
			payload := bytes.Repeat([]byte("gm-perf-payload-"), size/16)
			payload = payload[:size]
			requests := make([]benchmarkRequest, b.N)
			for i := range requests {
				rc := aead.RequestContext{
					SessionID:   sessionID,
					TraceID:     fmt.Sprintf("bench-%d", i),
					Seq:         uint64(i + 1),
					TimestampMS: 1760000000000 + int64(i),
					Method:      "POST",
					Path:        "/v1/chat/completions",
				}
				codec, err := aead.NewCodec(aead.Keys{EncKey: keysView.EncKey(), MacKey: keysView.MACKey()})
				if err != nil {
					b.Fatal(err)
				}
				body, auth, err := codec.EncodeRequest(rc, payload)
				if err != nil {
					b.Fatal(err)
				}
				requests[i] = benchmarkRequest{context: rc, body: body, auth: auth}
			}
			keysView.Zeroize()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				session, err := f.server.Lookup(sessionID)
				if err != nil {
					b.Fatal(err)
				}
				codec, err := aead.NewCodec(aead.Keys{EncKey: session.Keys.EncKey(), MacKey: session.Keys.MACKey()})
				if err != nil {
					session.Close()
					b.Fatal(err)
				}
				plaintext, err := codec.DecodeRequest(requests[i].context, requests[i].body, requests[i].auth)
				if err != nil {
					session.Close()
					b.Fatal(err)
				}
				if len(plaintext) != size {
					session.Close()
					b.Fatalf("decoded size %d, want %d", len(plaintext), size)
				}
				session.Close()
			}
		})
	}
}
