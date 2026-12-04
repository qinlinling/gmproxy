package aead

/*
#include <openssl/evp.h>
#include <openssl/hmac.h>
*/
import "C"

import (
	"fmt"
	"unsafe"
)

type Keys struct {
	EncKey []byte
	MacKey []byte
}

type Codec struct {
	cipher Cipher
	macKey [MacKeyBytes]byte
}

func NewCodec(keys Keys) (*Codec, error) {
	return NewCodecWithLimit(keys, DefaultMaxPlaintextBytes)
}

func NewCodecWithLimit(keys Keys, maxPlaintextBytes int) (*Codec, error) {
	if len(keys.MacKey) != MacKeyBytes {
		return nil, ErrInvalidKey
	}
	codec := &Codec{}
	if err := initCipher(&codec.cipher, keys.EncKey, maxPlaintextBytes); err != nil {
		return nil, err
	}
	copy(codec.macKey[:], keys.MacKey)
	return codec, nil
}

func hmacSM3Into(out, key, input []byte) error {
	if len(out) != MacKeyBytes || len(key) != MacKeyBytes {
		return ErrInvalidKey
	}
	var producedLen C.uint
	var inputPtr unsafe.Pointer
	if len(input) > 0 {
		inputPtr = unsafe.Pointer(&input[0])
	}
	if C.HMAC(C.EVP_sm3(), unsafe.Pointer(&key[0]), C.int(len(key)), (*C.uchar)(inputPtr), C.size_t(len(input)), (*C.uchar)(unsafe.Pointer(&out[0])), &producedLen) == nil {
		return ErrInvalidAuth
	}
	if producedLen != MacKeyBytes {
		return ErrInvalidAuth
	}
	return nil
}

func hmacSM3OneShot(key, input []byte) ([]byte, error) {
	var out [MacKeyBytes]byte
	if err := hmacSM3Into(out[:], key, input); err != nil {
		return nil, err
	}
	return append([]byte(nil), out[:]...), nil
}

func (c *Codec) requestMACInto(out *[MacKeyBytes]byte, rc RequestContext, body []byte) error {
	return requestMACInto(out, c.macKey[:], body, rc)
}

func (c *Codec) requestMAC(rc RequestContext, body []byte) ([]byte, error) {
	var mac [MacKeyBytes]byte
	if err := c.requestMACInto(&mac, rc, body); err != nil {
		return nil, err
	}
	return append([]byte(nil), mac[:]...), nil
}

func (c *Codec) signRequest(rc RequestContext, body []byte) (string, error) {
	var mac [MacKeyBytes]byte
	if err := c.requestMACInto(&mac, rc, body); err != nil {
		return "", err
	}
	return formatAuth(mac[:]), nil
}

func (c *Codec) verifyRequest(rc RequestContext, body []byte, authHex string) error {
	var expected [MacKeyBytes]byte
	if err := c.requestMACInto(&expected, rc, body); err != nil {
		return err
	}
	return verifyAuthMAC(expected[:], authHex)
}

// Zeroize clears the codec's copies of the session key material. Callers that
// cache a codec for a session lifetime use this when the session ends so key
// bytes do not outlive the session in process memory.
func (c *Codec) Zeroize() {
	if c == nil {
		return
	}
	clear(c.cipher.key[:])
	clear(c.macKey[:])
}

func (c *Codec) EncodeRequest(rc RequestContext, plaintext []byte) ([]byte, string, error) {
	return c.encode(rc, plaintext)
}

func (c *Codec) DecodeRequest(rc RequestContext, body []byte, authHex string) ([]byte, error) {
	return c.decode(rc, body, authHex)
}

func (c *Codec) EncodeResponse(rc RequestContext, plaintext []byte) ([]byte, string, error) {
	return c.encode(rc, plaintext)
}

func (c *Codec) DecodeResponse(rc RequestContext, body []byte, authHex string) ([]byte, error) {
	return c.decode(rc, body, authHex)
}

func (c *Codec) encode(rc RequestContext, plaintext []byte) ([]byte, string, error) {
	env, err := c.cipher.sealForContextValue(plaintext, rc)
	if err != nil {
		return nil, "", err
	}
	body, err := env.MarshalJSON()
	if err != nil {
		return nil, "", err
	}
	auth, err := c.signRequest(rc, body)
	if err != nil {
		return nil, "", err
	}
	return body, auth, nil
}

func (c *Codec) decode(rc RequestContext, body []byte, authHex string) ([]byte, error) {
	if len(body) > DefaultMaxJSONBytes {
		return nil, ErrPayloadTooLarge
	}
	if err := c.verifyRequest(rc, body, authHex); err != nil {
		return nil, err
	}
	var env Envelope
	var iv [IVBytes]byte
	var tag [TagBytes]byte
	if err := unmarshalEnvelopeInto(body, &env, iv[:], tag[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	return c.cipher.openForContextValue(&env, rc)
}

func MarshalEnvelope(env *Envelope) ([]byte, error) {
	if env == nil {
		return nil, ErrInvalidEnvelope
	}
	return env.MarshalJSON()
}

func UnmarshalEnvelope(body []byte) (*Envelope, error) {
	if len(body) > DefaultMaxJSONBytes {
		return nil, ErrPayloadTooLarge
	}
	var env Envelope
	if err := env.UnmarshalJSON(body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if len(env.IV) != IVBytes || len(env.Tag) != TagBytes {
		return nil, ErrInvalidEnvelope
	}
	return &env, nil
}
