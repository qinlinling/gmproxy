package gmsession

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm2"
	"gmproxy/internal/keys"
)

type ClientConfig struct {
	ClientID           string
	Crypto             provider.CryptoProvider
	Identity           Identity
	ServerPublicKeyDER []byte
	Now                func() time.Time
	KeyMode            string
}

type Client struct {
	clientID     string
	crypto       provider.CryptoProvider
	identity     Identity
	serverPubDER []byte
	now          func() time.Time
	keyMode      string
}

func NewClient(config ClientConfig) (*Client, error) {
	p := config.Crypto
	if p == nil {
		p = provider.Default()
	}
	if err := validateClientID(config.ClientID); err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid client_id", err)
	}
	if err := config.Identity.validate(p); err != nil {
		return nil, newError(CodeInternal, "invalid client identity", err)
	}
	if len(config.ServerPublicKeyDER) == 0 {
		return nil, errors.New("server public key DER is required")
	}
	if _, err := sm2.ParsePublicKeyDERWith(p, config.ServerPublicKeyDER); err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid server public key DER", err)
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	mode := config.KeyMode
	if mode == "" {
		mode = KeyModePubEncrypt
	}
	if err := validateKeyMode(mode); err != nil {
		return nil, err
	}
	return &Client{
		clientID:     config.ClientID,
		crypto:       p,
		identity:     config.Identity,
		serverPubDER: append([]byte(nil), config.ServerPublicKeyDER...),
		now:          now,
		keyMode:      mode,
	}, nil
}

type PendingHandshake struct {
	client    *Client
	input     ClientTranscriptInput
	signature []byte
	secret    []byte
	mu        sync.Mutex
	completed bool
	closed    bool
}

func (p *PendingHandshake) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	zero(p.secret)
	zero(p.signature)
	p.secret = nil
	p.signature = nil
	p.closed = true
}

type ClientSession struct {
	SessionID string
	Keys      keys.SessionKeys
	ExpiresAt time.Time
	Sequences *SequenceAllocator
}

// NextBatch allocates consecutive unique request sequences for this client
// session. Timestamps remain per request context and are not allocated here.
func (s *ClientSession) NextBatch(count int) ([]uint64, error) {
	if s == nil || s.Sequences == nil {
		return nil, errors.New("client session is closed")
	}
	return s.Sequences.NextBatch(s.SessionID, count)
}

// NextSequence allocates a unique request sequence for this client session.
func (s *ClientSession) NextSequence(timestampMS int64) (uint64, error) {
	if s == nil || s.Sequences == nil {
		return 0, errors.New("client session is closed")
	}
	return s.Sequences.Next(s.SessionID, timestampMS)
}

func (s *ClientSession) Close() {
	if s == nil {
		return
	}
	s.Keys.Zeroize()
	s.SessionID = ""
	s.ExpiresAt = time.Time{}
	s.Sequences = nil
}

func (c *Client) CreateHello() (ClientHello, *PendingHandshake, error) {
	nonceC, err := randomBytes(NonceBytes)
	if err != nil {
		return ClientHello{}, nil, newError(CodeInternal, "generate client nonce failed", err)
	}
	timestampMS := uint64(c.now().UnixMilli())
	input := ClientTranscriptInput{
		ClientID:     c.clientID,
		ClientPubDER: c.identity.PublicKeyDER,
		NonceC:       nonceC,
		TimestampMS:  timestampMS,
		KeyMode:      c.keyMode,
	}
	pending := &PendingHandshake{client: c, input: input}

	if c.keyMode == KeyModePubEncrypt {
		secret, err := randomBytes(SessionSecretBytes)
		if err != nil {
			return ClientHello{}, nil, newError(CodeInternal, "generate session secret failed", err)
		}
		pending.secret = secret
		encrypted, err := encryptSessionSecret(c.crypto, c.serverPubDER, secret)
		if err != nil {
			pending.Close()
			return ClientHello{}, nil, err
		}
		input.KeyMaterial = encrypted
		pending.input.KeyMaterial = append([]byte(nil), encrypted...)
	}

	transcript, err := BuildClientTranscript(input)
	if err != nil {
		pending.Close()
		return ClientHello{}, nil, newError(CodeInternal, "build client transcript failed", err)
	}
	signature, err := sm2.SignDERWith(c.crypto, c.identity.PrivateKey, transcript)
	if err != nil {
		pending.Close()
		return ClientHello{}, nil, newError(CodeCryptoUnavailable, "client signature failed", err)
	}
	pending.signature = append([]byte(nil), signature...)

	hello := ClientHello{
		ClientID:    input.ClientID,
		ClientPub:   encodeBase64(input.ClientPubDER),
		NonceC:      encodeBase64(input.NonceC),
		TimestampMS: int64(input.TimestampMS),
		KeyMode:     input.KeyMode,
		Signature:   encodeBase64(signature),
	}
	if input.KeyMaterial != nil {
		hello.KeyMaterial = encodeBase64(input.KeyMaterial)
	}
	return hello, pending, nil
}

func (c *Client) CompleteHello(pending *PendingHandshake, hello ServerHello) (ClientSession, error) {
	if pending == nil || pending.client != c {
		return ClientSession{}, errors.New("pending handshake does not belong to client")
	}
	pending.mu.Lock()
	defer pending.mu.Unlock()
	if pending.closed || pending.completed {
		return ClientSession{}, errors.New("pending handshake already used or closed")
	}

	decoded, err := hello.decode()
	if err != nil {
		return ClientSession{}, err
	}
	if decoded.keyMode != pending.input.KeyMode {
		return ClientSession{}, newError(CodeKeyModeUnsupported, "server changed key_mode", nil)
	}
	if !bytes.Equal(decoded.serverPubDER, c.serverPubDER) {
		return ClientSession{}, newError(CodeAuthRequired, "server public key does not match configured key", nil)
	}
	serverPub, err := sm2.ParsePublicKeyDERWith(c.crypto, decoded.serverPubDER)
	if err != nil {
		return ClientSession{}, newError(CodeAuthBadMessage, "invalid server SM2 public key", err)
	}
	defer serverPub.Reset()

	serverTranscript, err := BuildServerTranscript(ServerTranscriptInput{
		Client:          pending.input,
		ClientSignature: pending.signature,
		ServerPubDER:    decoded.serverPubDER,
		NonceS:          decoded.nonceS,
		SessionTTL:      uint64(decoded.ttl),
		KeyMode:         decoded.keyMode,
	})
	if err != nil {
		return ClientSession{}, newError(CodeInternal, "build server transcript failed", err)
	}
	if err := sm2.VerifyDERWith(c.crypto, serverPub, serverTranscript, decoded.signature); err != nil {
		return ClientSession{}, newError(CodeAuthBadSignature, "server signature verification failed", err)
	}

	var sharedInput []byte
	if decoded.keyMode == KeyModePubEncrypt {
		sharedInput = pending.secret
	} else {
		sharedInput, err = deriveSharedInput(c.crypto, c.identity.PrivateKey, decoded.serverPubDER)
		if err != nil {
			return ClientSession{}, err
		}
	}
	defer zero(sharedInput)

	sessionKeys, err := deriveSessionKeys(c.crypto, sharedInput, pending.input.NonceC, decoded.nonceS, decoded.sessionID, decoded.keyMode)
	if err != nil {
		return ClientSession{}, err
	}
	pending.completed = true
	sequences := NewSequenceAllocator()
	if err := sequences.Reset(decoded.sessionID); err != nil {
		sessionKeys.Zeroize()
		return ClientSession{}, err
	}
	return ClientSession{
		SessionID: decoded.sessionID,
		Keys:      sessionKeys,
		ExpiresAt: c.now().Add(time.Duration(decoded.ttl) * time.Second),
		Sequences: sequences,
	}, nil
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	zero(c.serverPubDER)
	c.serverPubDER = nil
	c.identity.Close()
}
