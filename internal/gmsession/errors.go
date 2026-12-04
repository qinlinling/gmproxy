package gmsession

import (
	"errors"
	"fmt"
)

type ErrorCode string

const (
	CodeAuthRequired       ErrorCode = "AUTH_REQUIRED"
	CodeAuthBadSignature   ErrorCode = "AUTH_BAD_SIG"
	CodeAuthClockSkew      ErrorCode = "AUTH_CLOCK_SKEW"
	CodeAuthReplay         ErrorCode = "AUTH_REPLAY"
	CodeAuthBadMessage     ErrorCode = "AUTH_BAD_MESSAGE"
	CodeKeyModeUnsupported ErrorCode = "KEY_MODE_UNSUPPORTED"
	CodeKeyMaterialInvalid ErrorCode = "KEY_MATERIAL_INVALID"
	CodeSessionExpired     ErrorCode = "SESSION_EXPIRED"
	CodeSessionKeysInvalid ErrorCode = "SESSION_KEYS_INVALID"
	CodeCryptoUnavailable  ErrorCode = "CRYPTO_UNAVAILABLE"
	CodeInternal           ErrorCode = "INTERNAL"
)

type ProtocolError struct {
	Code    ErrorCode
	Message string
	Err     error
}

func (e *ProtocolError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
}

func (e *ProtocolError) Unwrap() error { return e.Err }

func newError(code ErrorCode, message string, err error) error {
	return &ProtocolError{Code: code, Message: message, Err: err}
}

func ErrorCodeOf(err error) ErrorCode {
	var protocolErr *ProtocolError
	if errors.As(err, &protocolErr) {
		return protocolErr.Code
	}
	return CodeInternal
}
