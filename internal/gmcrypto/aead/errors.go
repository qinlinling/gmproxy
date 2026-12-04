package aead

import "errors"

var (
	ErrInvalidKey      = errors.New("aead: invalid key")
	ErrInvalidIV       = errors.New("aead: invalid IV")
	ErrInvalidTag      = errors.New("aead: invalid tag")
	ErrInvalidContext  = errors.New("aead: invalid context")
	ErrInvalidEnvelope = errors.New("aead: invalid envelope")
	ErrAuthentication  = errors.New("aead: authentication failed")
	ErrInvalidAuth     = errors.New("aead: invalid X-Auth")
	ErrPayloadTooLarge = errors.New("aead: payload too large")
	ErrIVReuse         = errors.New("aead: IV reuse detected")
	ErrIVExhausted     = errors.New("aead: IV tracking capacity exhausted")
)
