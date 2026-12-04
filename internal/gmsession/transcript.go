package gmsession

import (
	"encoding/binary"
	"fmt"
	"time"
)

type ClientTranscriptInput struct {
	ClientID     string
	ClientPubDER []byte
	NonceC       []byte
	TimestampMS  uint64
	KeyMode      string
	KeyMaterial  []byte
}

type ServerTranscriptInput struct {
	Client          ClientTranscriptInput
	ClientSignature []byte
	ServerPubDER    []byte
	NonceS          []byte
	SessionTTL      uint64
	KeyMode         string
}

// BuildClientTranscript implements docs/wire-format.md section 3. For
// sm2_derive the encoding is byte-for-byte the published transcript.
// sm2_pubencrypt needs an additional signed key_material field because the
// fallback ciphertext is absent from wire-format v0.2; see
// decision-request-fallback-wire.md.
func BuildClientTranscript(input ClientTranscriptInput) ([]byte, error) {
	if len(input.NonceC) != NonceBytes {
		return nil, fmt.Errorf("nonce_c must be %d bytes", NonceBytes)
	}
	if err := validateKeyMode(input.KeyMode); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 256+len(input.ClientID)+len(input.ClientPubDER)+len(input.KeyMaterial))
	out = append(out, DomainPrefix...)
	out = append(out, "client"...)
	out = appendField(out, []byte(input.ClientID))
	out = appendField(out, input.ClientPubDER)
	out = append(out, input.NonceC...)
	out = appendU64(out, input.TimestampMS)
	out = appendField(out, []byte(input.KeyMode))
	if input.KeyMode == KeyModePubEncrypt {
		out = appendField(out, input.KeyMaterial)
	} else if len(input.KeyMaterial) != 0 {
		return nil, fmt.Errorf("key_material is not permitted in sm2_derive transcript")
	}
	return out, nil
}

func BuildServerTranscript(input ServerTranscriptInput) ([]byte, error) {
	clientTranscript, err := BuildClientTranscript(input.Client)
	if err != nil {
		return nil, err
	}
	if len(input.NonceS) != NonceBytes {
		return nil, fmt.Errorf("nonce_s must be %d bytes", NonceBytes)
	}
	if input.SessionTTL != uint64(DefaultSessionTTL/time.Second) {
		return nil, fmt.Errorf("session_ttl must be %d seconds", DefaultSessionTTL/time.Second)
	}
	if err := validateKeyMode(input.KeyMode); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(clientTranscript)+256+len(input.ServerPubDER))
	out = append(out, clientTranscript...)
	out = appendField(out, input.ClientSignature)
	out = append(out, "server"...)
	out = appendField(out, input.ServerPubDER)
	out = append(out, input.NonceS...)
	out = appendU64(out, input.SessionTTL)
	out = appendField(out, []byte(input.KeyMode))
	return out, nil
}

func appendField(dst, value []byte) []byte {
	dst = appendU32(dst, uint32(len(value)))
	return append(dst, value...)
}

func appendU32(dst []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(dst, encoded[:]...)
}

func appendU64(dst []byte, value uint64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	return append(dst, encoded[:]...)
}
