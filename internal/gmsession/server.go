package gmsession

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm2"
	"gmproxy/internal/keys"
)

type ClientKeyResolver interface {
	ResolveClientPublicKey(clientID string) ([]byte, error)
}

type StaticClientKeyResolver map[string][]byte

func (r StaticClientKeyResolver) ResolveClientPublicKey(clientID string) ([]byte, error) {
	der, ok := r[clientID]
	if !ok {
		return nil, errors.New("unknown client_id")
	}
	return append([]byte(nil), der...), nil
}

type ServerConfig struct {
	Crypto       provider.CryptoProvider
	Identity     Identity
	Clients      ClientKeyResolver
	Sessions     keys.Provider
	Now          func() time.Time
	SessionTTL   time.Duration
	AllowedModes []string
}

type Server struct {
	crypto       provider.CryptoProvider
	identity     Identity
	clients      ClientKeyResolver
	sessions     keys.Provider
	now          func() time.Time
	sessionTTL   time.Duration
	allowedModes map[string]struct{}

	mu              sync.RWMutex
	seenClientNonce map[string]time.Time
	sessionExpiry   map[string]time.Time
	sessionClients  map[string]string
	sequences       *SequenceAllocator
	closed          bool
}

func NewServer(config ServerConfig) (*Server, error) {
	p := config.Crypto
	if p == nil {
		p = provider.Default()
	}
	if err := config.Identity.validate(p); err != nil {
		return nil, newError(CodeInternal, "invalid server identity", err)
	}
	if config.Clients == nil {
		return nil, errors.New("client key resolver is required")
	}
	if config.Sessions == nil {
		return nil, errors.New("session key provider is required")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	ttl := config.SessionTTL
	if ttl == 0 {
		ttl = DefaultSessionTTL
	}
	if ttl != DefaultSessionTTL {
		return nil, fmt.Errorf("session TTL must be %s", DefaultSessionTTL)
	}
	allowedModes := map[string]struct{}{KeyModeDerive: {}, KeyModePubEncrypt: {}}
	if len(config.AllowedModes) > 0 {
		allowedModes = make(map[string]struct{}, len(config.AllowedModes))
		for _, mode := range config.AllowedModes {
			if err := validateKeyMode(mode); err != nil {
				return nil, err
			}
			allowedModes[mode] = struct{}{}
		}
	}
	return &Server{
		crypto:          p,
		identity:        config.Identity,
		clients:         config.Clients,
		sessions:        config.Sessions,
		now:             now,
		sessionTTL:      ttl,
		allowedModes:    allowedModes,
		seenClientNonce: make(map[string]time.Time),
		sessionExpiry:   make(map[string]time.Time),
		sessionClients:  make(map[string]string),
		sequences:       NewSequenceAllocator(),
	}, nil
}

type Session struct {
	ClientID  string
	SessionID string
	Keys      keys.SessionKeys
	ExpiresAt time.Time
	Sequences *SequenceAllocator
}

// NextBatch allocates consecutive unique request sequences for this session.
// Timestamps remain per request context and are not allocated here.
func (s *Session) NextBatch(count int) ([]uint64, error) {
	if s == nil || s.Sequences == nil {
		return nil, newError(CodeSessionExpired, "session sequence allocator unavailable", nil)
	}
	return s.Sequences.NextBatch(s.SessionID, count)
}

// NextSequence allocates the next unique request sequence for this session.
// Sequence uniqueness is independent of per-request timestamp ordering.
func (s *Session) NextSequence(timestampMS int64) (uint64, error) {
	if s == nil || s.Sequences == nil {
		return 0, newError(CodeSessionExpired, "session sequence allocator unavailable", nil)
	}
	return s.Sequences.Next(s.SessionID, timestampMS)
}

func (s *Session) Close() {
	if s == nil {
		return
	}
	s.Keys.Zeroize()
	s.SessionID = ""
	s.ClientID = ""
	s.ExpiresAt = time.Time{}
	s.Sequences = nil
}

func (s *Server) Handshake(hello ClientHello) (*ServerHello, error) {
	decoded, err := hello.decode()
	if err != nil {
		return nil, err
	}
	now := s.now()
	if err := validateTimestamp(now, decoded.timestampMS); err != nil {
		return nil, err
	}
	if _, ok := s.allowedModes[decoded.keyMode]; !ok {
		return nil, newError(CodeKeyModeUnsupported, "key_mode is not enabled by server", nil)
	}

	expectedClientPub, err := s.clients.ResolveClientPublicKey(decoded.clientID)
	if err != nil {
		return nil, newError(CodeAuthRequired, "client identity is not registered", err)
	}
	if !bytes.Equal(expectedClientPub, decoded.clientPubDER) {
		return nil, newError(CodeAuthRequired, "client public key is not registered", nil)
	}
	clientPub, err := sm2.ParsePublicKeyDERWith(s.crypto, decoded.clientPubDER)
	if err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid client SM2 public key", err)
	}
	defer clientPub.Reset()

	clientTranscriptInput := ClientTranscriptInput{
		ClientID:     decoded.clientID,
		ClientPubDER: decoded.clientPubDER,
		NonceC:       decoded.nonceC,
		TimestampMS:  decoded.timestampMS,
		KeyMode:      decoded.keyMode,
		KeyMaterial:  decoded.keyMaterial,
	}
	clientTranscript, err := BuildClientTranscript(clientTranscriptInput)
	if err != nil {
		return nil, newError(CodeInternal, "build client transcript failed", err)
	}
	if err := sm2.VerifyDERWith(s.crypto, clientPub, clientTranscript, decoded.signature); err != nil {
		return nil, newError(CodeAuthBadSignature, "client signature verification failed", err)
	}

	releaseNonce, err := s.reserveClientNonce(decoded.nonceC, now)
	if err != nil {
		return nil, err
	}
	keepNonce := false
	defer func() {
		if !keepNonce {
			releaseNonce()
		}
	}()

	sessionID, err := newSessionID(s)
	if err != nil {
		return nil, err
	}
	nonceS, err := randomBytes(NonceBytes)
	if err != nil {
		return nil, newError(CodeInternal, "generate server nonce failed", err)
	}
	serverHello := ServerHello{
		SessionID:  sessionID,
		ServerPub:  encodeBase64(s.identity.PublicKeyDER),
		NonceS:     encodeBase64(nonceS),
		SessionTTL: int64(s.sessionTTL / time.Second),
		KeyMode:    decoded.keyMode,
	}
	serverTranscript, err := BuildServerTranscript(ServerTranscriptInput{
		Client:          clientTranscriptInput,
		ClientSignature: decoded.signature,
		ServerPubDER:    s.identity.PublicKeyDER,
		NonceS:          nonceS,
		SessionTTL:      uint64(s.sessionTTL / time.Second),
		KeyMode:         decoded.keyMode,
	})
	if err != nil {
		return nil, newError(CodeInternal, "build server transcript failed", err)
	}
	signature, err := sm2.SignDERWith(s.crypto, s.identity.PrivateKey, serverTranscript)
	if err != nil {
		return nil, newError(CodeCryptoUnavailable, "server signature failed", err)
	}
	serverHello.Signature = encodeBase64(signature)

	var sharedInput, secret []byte
	switch decoded.keyMode {
	case KeyModeDerive:
		sharedInput, err = deriveSharedInput(s.crypto, s.identity.PrivateKey, decoded.clientPubDER)
		if err != nil {
			return nil, err
		}
	case KeyModePubEncrypt:
		secret, err = decryptSessionSecret(s.crypto, s.identity.PrivateKey, decoded.keyMaterial)
		if err != nil {
			return nil, err
		}
		sharedInput = secret
	default:
		return nil, newError(CodeKeyModeUnsupported, "unsupported key_mode", nil)
	}
	defer zero(sharedInput)
	defer zero(secret)

	sessionKeys, err := deriveSessionKeys(s.crypto, sharedInput, decoded.nonceC, nonceS, sessionID, decoded.keyMode)
	if err != nil {
		return nil, err
	}
	if err := s.sessions.StoreSession(sessionID, sessionKeys, int64(s.sessionTTL/time.Second)); err != nil {
		sessionKeys.Zeroize()
		return nil, newError(CodeInternal, "store session keys failed", err)
	}
	sessionKeys.Zeroize()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		sessionKeys.Zeroize()
		_ = s.sessions.StoreSession(sessionID, keys.SessionKeys{}, 1)
		return nil, newError(CodeSessionExpired, "server is closed", nil)
	}
	expiresAt := now.Add(s.sessionTTL)
	if providerExpiry, ok := s.sessions.(keys.SessionExpirationProvider); ok {
		if value, exists := providerExpiry.SessionExpiresAt(sessionID); exists {
			expiresAt = value
		}
	}
	s.sessionExpiry[sessionID] = expiresAt
	s.sessionClients[sessionID] = decoded.clientID
	s.mu.Unlock()
	_ = s.sequences.Reset(sessionID)
	keepNonce = true
	return &serverHello, nil
}

func (s *Server) Lookup(sessionID string) (Session, error) {
	if err := validateSessionID(sessionID); err != nil {
		return Session{}, newError(CodeAuthBadMessage, "invalid session_id", err)
	}
	now := s.now()
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return Session{}, newError(CodeSessionExpired, "server is closed", nil)
	}
	expiresAt, tracked := s.sessionExpiry[sessionID]
	clientID := s.sessionClients[sessionID]
	if !tracked || !now.Before(expiresAt) {
		s.mu.RUnlock()
		if tracked {
			s.Invalidate(sessionID)
		}
		return Session{}, newError(CodeSessionExpired, "session not found or expired", nil)
	}
	material := s.sessions.GetSessionKeys(sessionID)
	s.mu.RUnlock()
	if !material.Valid() {
		s.Invalidate(sessionID)
		return Session{}, newError(CodeSessionExpired, "session not active", nil)
	}
	return Session{SessionID: sessionID, ClientID: clientID, Keys: material, ExpiresAt: expiresAt, Sequences: s.sequences}, nil
}

// Invalidate closes admission to a session and clears provider-owned keys when supported.
func (s *Server) Invalidate(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessionExpiry, id)
	delete(s.sessionClients, id)
	if provider, ok := s.sessions.(interface{ DeleteSession(string) }); ok {
		provider.DeleteSession(id)
	}
	s.sequences.Delete(id)
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	clear(s.seenClientNonce)
	clear(s.sessionExpiry)
	clear(s.sessionClients)
	s.mu.Unlock()
	s.sequences.ResetAll()
	return s.sessions.Close()
}

func (s *Server) reserveClientNonce(nonce []byte, now time.Time) (func(), error) {
	key := hex.EncodeToString(nonce)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, newError(CodeSessionExpired, "server is closed", nil)
	}
	s.cleanupNoncesLocked(now)
	if _, exists := s.seenClientNonce[key]; exists {
		return nil, newError(CodeAuthReplay, "duplicate client handshake nonce", nil)
	}
	if len(s.seenClientNonce) >= 16384 {
		return nil, newError(CodeAuthReplay, "handshake nonce cache is full", nil)
	}
	s.seenClientNonce[key] = now.Add(MaxClockSkew)
	var released bool
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !released {
			delete(s.seenClientNonce, key)
			released = true
		}
	}, nil
}

func (s *Server) cleanupNoncesLocked(now time.Time) {
	for nonce, expiresAt := range s.seenClientNonce {
		if !now.Before(expiresAt) {
			delete(s.seenClientNonce, nonce)
		}
	}
}

func newSessionID(s *Server) (string, error) {
	for attempts := 0; attempts < 4; attempts++ {
		raw, err := randomBytes(16)
		if err != nil {
			return "", newError(CodeInternal, "generate session_id failed", err)
		}
		id := SessionIDPrefix + hex.EncodeToString(raw)
		s.mu.Lock()
		_, exists := s.sessionExpiry[id]
		s.mu.Unlock()
		if !exists {
			return id, nil
		}
	}
	return "", newError(CodeInternal, "session_id collision", nil)
}

func randomBytes(length int) ([]byte, error) {
	out := make([]byte, length)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return out, nil
}

func zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
