package gmsession

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

const (
	DomainPrefix       = "GM-WIRE-V1"
	SessionInfoPrefix  = "GM-SESSION-V1"
	KeyModeDerive      = "sm2_derive"
	KeyModePubEncrypt  = "sm2_pubencrypt"
	SessionIDPrefix    = "ses_"
	DefaultSessionTTL  = 30 * time.Minute
	MaxClockSkew       = 300 * time.Second
	NonceBytes         = 32
	SessionSecretBytes = 32
	SessionKeyBytes    = 48
)

type ClientHello struct {
	ClientID    string `json:"client_id"`
	ClientPub   string `json:"client_pub"`
	NonceC      string `json:"nonce_c"`
	TimestampMS int64  `json:"ts"`
	KeyMode     string `json:"key_mode"`
	KeyMaterial string `json:"key_material,omitempty"`
	Signature   string `json:"sig"`
}

type ServerHello struct {
	SessionID  string `json:"session_id"`
	ServerPub  string `json:"server_pub"`
	NonceS     string `json:"nonce_s"`
	SessionTTL int64  `json:"session_ttl"`
	KeyMode    string `json:"key_mode"`
	Signature  string `json:"sig"`
}

type decodedClientHello struct {
	clientID     string
	clientPubDER []byte
	nonceC       []byte
	timestampMS  uint64
	keyMode      string
	keyMaterial  []byte
	signature    []byte
}

func (h ClientHello) decode() (decodedClientHello, error) {
	out := decodedClientHello{
		clientID: h.ClientID,
		keyMode:  h.KeyMode,
	}
	if err := validateClientID(h.ClientID); err != nil {
		return decodedClientHello{}, newError(CodeAuthBadMessage, "invalid client_id", err)
	}
	var err error
	if out.clientPubDER, err = decodeBase64("client_pub", h.ClientPub, 1, 1024); err != nil {
		return decodedClientHello{}, err
	}
	if out.nonceC, err = decodeBase64("nonce_c", h.NonceC, NonceBytes, NonceBytes); err != nil {
		return decodedClientHello{}, err
	}
	if h.TimestampMS <= 0 {
		return decodedClientHello{}, newError(CodeAuthBadMessage, "ts must be positive milliseconds", nil)
	}
	out.timestampMS = uint64(h.TimestampMS)
	if err := validateKeyMode(h.KeyMode); err != nil {
		return decodedClientHello{}, err
	}
	if h.KeyMode == KeyModePubEncrypt {
		if out.keyMaterial, err = decodeBase64("key_material", h.KeyMaterial, SessionSecretBytes, 1024); err != nil {
			return decodedClientHello{}, err
		}
	} else if h.KeyMaterial != "" {
		return decodedClientHello{}, newError(CodeAuthBadMessage, "key_material is only valid for sm2_pubencrypt", nil)
	}
	if out.signature, err = decodeBase64("sig", h.Signature, 1, 512); err != nil {
		return decodedClientHello{}, err
	}
	return out, nil
}

func (h ServerHello) decode() (decodedServerHello, error) {
	out := decodedServerHello{
		sessionID: h.SessionID,
		keyMode:   h.KeyMode,
		ttl:       h.SessionTTL,
	}
	if err := validateSessionID(h.SessionID); err != nil {
		return decodedServerHello{}, newError(CodeAuthBadMessage, "invalid session_id", err)
	}
	var err error
	if out.serverPubDER, err = decodeBase64("server_pub", h.ServerPub, 1, 1024); err != nil {
		return decodedServerHello{}, err
	}
	if out.nonceS, err = decodeBase64("nonce_s", h.NonceS, NonceBytes, NonceBytes); err != nil {
		return decodedServerHello{}, err
	}
	if h.SessionTTL != int64(DefaultSessionTTL/time.Second) {
		return decodedServerHello{}, newError(CodeAuthBadMessage, "session_ttl must be 1800 seconds", nil)
	}
	if err := validateKeyMode(h.KeyMode); err != nil {
		return decodedServerHello{}, err
	}
	if out.signature, err = decodeBase64("sig", h.Signature, 1, 512); err != nil {
		return decodedServerHello{}, err
	}
	return out, nil
}

type decodedServerHello struct {
	sessionID    string
	serverPubDER []byte
	nonceS       []byte
	ttl          int64
	keyMode      string
	signature    []byte
}

func validateKeyMode(mode string) error {
	if mode != KeyModeDerive && mode != KeyModePubEncrypt {
		return newError(CodeKeyModeUnsupported, "unsupported key_mode", nil)
	}
	return nil
}

func validateClientID(id string) error {
	if len(id) == 0 || len(id) > 128 {
		return fmt.Errorf("client_id length must be 1..128")
	}
	if strings.IndexByte(id, 0) >= 0 {
		return fmt.Errorf("client_id contains NUL")
	}
	return nil
}

func validateSessionID(id string) error {
	// strings.HasPrefix avoids the two []byte conversions the previous
	// bytes.HasPrefix form allocated on every call; this runs on the
	// per-request session lookup path as well as every sequence allocation.
	if len(id) != len(SessionIDPrefix)+32 {
		return fmt.Errorf("session_id length must be 36")
	}
	if !strings.HasPrefix(id, SessionIDPrefix) {
		return fmt.Errorf("session_id must start with ses_")
	}
	return nil
}

func decodeBase64(name, value string, minLen, maxLen int) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid base64 "+name, err)
	}
	if len(decoded) < minLen || len(decoded) > maxLen {
		return nil, newError(CodeAuthBadMessage, fmt.Sprintf("%s length must be %d..%d", name, minLen, maxLen), nil)
	}
	return decoded, nil
}

func encodeBase64(value []byte) string {
	return base64.StdEncoding.EncodeToString(value)
}

func validateTimestamp(now time.Time, timestampMS uint64) error {
	ts := time.UnixMilli(int64(timestampMS))
	delta := now.Sub(ts)
	if delta < 0 {
		delta = -delta
	}
	if delta > MaxClockSkew {
		return newError(CodeAuthClockSkew, "timestamp outside +/-300 seconds", nil)
	}
	return nil
}
