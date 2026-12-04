package admin

import "errors"

var (
	ErrPolicyVersionConflict = errors.New("POLICY_VERSION_CONFLICT")
	ErrPolicyInvalid         = errors.New("POLICY_INVALID")
	ErrForbidden             = errors.New("FORBIDDEN")
)
