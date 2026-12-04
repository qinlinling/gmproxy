package aead

import (
	"crypto/subtle"
	"encoding/hex"

	tsm3 "github.com/tongsuo-project/tongsuo-go-sdk/crypto/sm3"
)

func SM3Body(body []byte) ([]byte, error) {
	var sum [32]byte
	if err := sm3BodyInto(&sum, body); err != nil {
		return nil, err
	}
	return append([]byte(nil), sum[:]...), nil
}

func sm3BodyInto(out *[32]byte, body []byte) error {
	*out = tsm3.Sum(body)
	return nil
}

func HMACSM3(macKey, input []byte) ([]byte, error) {
	var mac [MacKeyBytes]byte
	if err := hmacSM3Into(mac[:], macKey, input); err != nil {
		return nil, err
	}
	return append([]byte(nil), mac[:]...), nil
}

func requestMACInto(out *[MacKeyBytes]byte, macKey, body []byte, rc RequestContext) error {
	var bodyHash [32]byte
	if err := sm3BodyInto(&bodyHash, body); err != nil {
		return err
	}
	var scratch [256]byte
	input, err := authInputInto(scratch[:0], rc, bodyHash[:])
	if err != nil {
		return err
	}
	return hmacSM3Into(out[:], macKey, input)
}

func requestMAC(macKey []byte, rc RequestContext, body []byte) ([]byte, error) {
	var mac [MacKeyBytes]byte
	if err := requestMACInto(&mac, macKey, body, rc); err != nil {
		return nil, err
	}
	return append([]byte(nil), mac[:]...), nil
}

func SignRequest(macKey []byte, rc RequestContext, body []byte) (string, error) {
	var mac [MacKeyBytes]byte
	if err := requestMACInto(&mac, macKey, body, rc); err != nil {
		return "", err
	}
	return formatAuth(mac[:]), nil
}

func formatAuth(mac []byte) string {
	return hex.EncodeToString(mac)
}

func VerifyRequest(macKey []byte, rc RequestContext, body []byte, authHex string) error {
	var expected [MacKeyBytes]byte
	if err := requestMACInto(&expected, macKey, body, rc); err != nil {
		return err
	}
	return verifyAuthMAC(expected[:], authHex)
}

func verifyAuthMAC(expected []byte, authHex string) error {
	if len(authHex) != 64 {
		return ErrInvalidAuth
	}
	var got [32]byte
	for i := 0; i < len(got); i++ {
		hi, okHi := hexNibble(authHex[2*i])
		lo, okLo := hexNibble(authHex[2*i+1])
		if !okHi || !okLo {
			return ErrInvalidAuth
		}
		got[i] = hi<<4 | lo
	}
	if subtle.ConstantTimeCompare(expected, got[:]) != 1 {
		return ErrInvalidAuth
	}
	return nil
}

func hexNibble(ch byte) (byte, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return ch - '0', true
	case ch >= 'a' && ch <= 'f':
		return ch - 'a' + 10, true
	default:
		return 0, false
	}
}
