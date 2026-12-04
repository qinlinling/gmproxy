package keys

import (
	"bytes"
	"testing"
	"time"
)

func TestMemoryProviderTTLZeroizesSessionKeys(t *testing.T) {
	now := time.Unix(1760000000, 0)
	p, err := NewMemoryProviderWithClock(bytes.Repeat([]byte{0xA5}, 32), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	enc := bytes.Repeat([]byte{0x11}, EncKeyBytes)
	mac := bytes.Repeat([]byte{0x22}, MACKeyBytes)
	sessionKeys, err := NewSessionKeys(enc, mac)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.StoreSession("ses_0123456789abcdef0123456789abcdef", sessionKeys, 1800); err != nil {
		t.Fatal(err)
	}
	view := p.GetSessionKeys("ses_0123456789abcdef0123456789abcdef")
	stored := p.sessions["ses_0123456789abcdef0123456789abcdef"].keys
	if !view.Valid() {
		t.Fatal("stored session is not valid")
	}

	now = now.Add(30 * time.Minute)
	if p.GetSessionKeys("ses_0123456789abcdef0123456789abcdef").Valid() {
		t.Fatal("expired session remained valid")
	}
	if !bytes.Equal(stored.EncKey(), make([]byte, EncKeyBytes)) || !bytes.Equal(stored.MACKey(), make([]byte, MACKeyBytes)) {
		t.Fatal("expired stored session key bytes were not zeroized")
	}
	if !view.Valid() {
		t.Fatal("caller-owned session key clone should remain independently closable")
	}
	view.Zeroize()
}

func TestMemoryProviderRejectsLongerTTL(t *testing.T) {
	p, err := NewMemoryProvider(bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sessionKeys, err := NewSessionKeys(make([]byte, EncKeyBytes), make([]byte, MACKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.StoreSession("ses_0123456789abcdef0123456789abcdef", sessionKeys, 1801); err == nil {
		t.Fatal("expected TTL over 30 minutes to fail")
	}
}

func TestMemoryProviderSessionExpirationMatchesStoreTTL(t *testing.T) {
	now := time.Unix(1760000000, 0)
	p, err := NewMemoryProviderWithClock(bytes.Repeat([]byte{0xA5}, 32), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sessionKeys, err := NewSessionKeys(make([]byte, EncKeyBytes), make([]byte, MACKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "ses_0123456789abcdef0123456789abcdef"
	if err := p.StoreSession(sessionID, sessionKeys, 1800); err != nil {
		t.Fatal(err)
	}
	expiresAt, ok := p.SessionExpiresAt(sessionID)
	if !ok || !expiresAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("expiration=%v ok=%v, want %v", expiresAt, ok, now.Add(30*time.Minute))
	}
	now = now.Add(30*time.Minute - time.Nanosecond)
	if _, ok := p.SessionExpiresAt(sessionID); !ok {
		t.Fatal("session disappeared before TTL")
	}
	now = now.Add(time.Nanosecond)
	if _, ok := p.SessionExpiresAt(sessionID); ok {
		t.Fatal("expired session still exposed")
	}
}
