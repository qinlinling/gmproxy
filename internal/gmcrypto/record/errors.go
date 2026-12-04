package record

import "errors"

var (
	ErrInvalidKey      = errors.New("record: invalid key")
	ErrInvalidIV       = errors.New("record: invalid IV")
	ErrInvalidTag      = errors.New("record: invalid tag")
	ErrInvalidRecord   = errors.New("record: invalid record")
	ErrAuthentication  = errors.New("record: authentication failed")
	ErrPayloadTooLarge = errors.New("record: payload too large")
	ErrIVReuse         = errors.New("record: IV reuse detected")
	ErrIVExhausted     = errors.New("record: IV tracking capacity exhausted")
	ErrOutOfOrder      = errors.New("record: stream sequence out of order")
	ErrDuplicate       = errors.New("record: duplicate stream sequence")
	ErrFinalized       = errors.New("record: stream already finalized")
	ErrInvalidContext  = errors.New("record: invalid context")
)
