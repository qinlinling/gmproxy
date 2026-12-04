package keys

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	MaxSessionTTL  = 30 * time.Minute
	masterKEKBytes = 32
)

type memoryEntry struct {
	keys      SessionKeys
	expiresAt time.Time
}

type MemoryProvider struct {
	mu        sync.RWMutex
	sessions  map[string]*memoryEntry
	masterKEK []byte
	now       func() time.Time
	closed    bool
}

func NewMemoryProvider(masterKEK []byte) (*MemoryProvider, error) {
	return NewMemoryProviderWithClock(masterKEK, time.Now)
}

func NewMemoryProviderWithClock(masterKEK []byte, now func() time.Time) (*MemoryProvider, error) {
	if len(masterKEK) != masterKEKBytes {
		return nil, fmt.Errorf("master KEK must be %d bytes", masterKEKBytes)
	}
	if now == nil {
		return nil, errors.New("nil clock")
	}
	return &MemoryProvider{
		sessions:  make(map[string]*memoryEntry),
		masterKEK: append([]byte(nil), masterKEK...),
		now:       now,
	}, nil
}

// NewFromEnv constructs the development env backend. The value is copied into
// memory and the environment variable is not modified or logged.
func NewFromEnv() (*MemoryProvider, error) {
	value := os.Getenv("GM_MASTER_KEK")
	if value == "" {
		return nil, errors.New("GM_MASTER_KEK is required")
	}
	return NewMemoryProvider([]byte(value))
}

func (p *MemoryProvider) GetSessionKeys(sessionID string) SessionKeys {
	now := p.now()
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return SessionKeys{}
	}
	entry := p.sessions[sessionID]
	if entry == nil {
		p.mu.RUnlock()
		return SessionKeys{}
	}
	if !now.Before(entry.expiresAt) {
		p.mu.RUnlock()
		p.mu.Lock()
		current := p.sessions[sessionID]
		if current == entry {
			if !p.now().Before(entry.expiresAt) {
				entry.keys.Zeroize()
				delete(p.sessions, sessionID)
				p.mu.Unlock()
				return SessionKeys{}
			}
			cloned, err := entry.keys.Clone()
			p.mu.Unlock()
			if err != nil {
				return SessionKeys{}
			}
			return cloned
		}
		p.mu.Unlock()
		if current == nil {
			return SessionKeys{}
		}
		return p.GetSessionKeys(sessionID)
	}
	cloned, err := entry.keys.Clone()
	p.mu.RUnlock()
	if err != nil {
		return SessionKeys{}
	}
	return cloned
}

func (p *MemoryProvider) DeleteSession(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry := p.sessions[id]; entry != nil {
		entry.keys.Zeroize()
		delete(p.sessions, id)
	}
}

func (p *MemoryProvider) SessionExpiresAt(sessionID string) (time.Time, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return time.Time{}, false
	}
	entry := p.sessions[sessionID]
	if entry == nil || !p.now().Before(entry.expiresAt) {
		return time.Time{}, false
	}
	return entry.expiresAt, true
}

func (p *MemoryProvider) StoreSession(sessionID string, sessionKeys SessionKeys, ttlSeconds int64) error {
	if err := validateID(sessionID); err != nil {
		return err
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl <= 0 || ttl > MaxSessionTTL {
		return ErrInvalidTTL
	}
	stored, err := sessionKeys.Clone()
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		stored.Zeroize()
		return ErrClosed
	}
	if old := p.sessions[sessionID]; old != nil {
		old.keys.Zeroize()
	}
	p.sessions[sessionID] = &memoryEntry{
		keys:      stored,
		expiresAt: p.now().Add(ttl),
	}
	return nil
}

func (p *MemoryProvider) GetMasterKEK() []byte {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return nil
	}
	return p.masterKEK
}

func (p *MemoryProvider) RotateVKeySecret(vkeyID string) ([]byte, error) {
	if vkeyID == "" {
		return nil, ErrEmptyVKeyID
	}
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return nil, ErrClosed
	}
	secret := make([]byte, masterKEKBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate virtual key secret: %w", err)
	}
	return secret, nil
}

func (p *MemoryProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	for _, entry := range p.sessions {
		entry.keys.Zeroize()
	}
	clear(p.sessions)
	zero(p.masterKEK)
	p.masterKEK = nil
	p.closed = true
	return nil
}

var _ Provider = (*MemoryProvider)(nil)
