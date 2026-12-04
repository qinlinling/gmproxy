package vkey

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// State is the lifecycle state defined by the frozen Virtual Key schema.
type State string

const (
	StateActive   State = "active"
	StateDisabled State = "disabled"
	StateRevoked  State = "revoked"
)

func (s State) Valid() bool {
	return s == StateActive || s == StateDisabled || s == StateRevoked
}

// Scope is the three-dimensional authorization scope: app, user, and models.
type Scope struct {
	App    string   `json:"app"`
	User   string   `json:"user"`
	Models []string `json:"models"`
}

// Record is the persisted Virtual Key record. It never contains a plaintext secret.
type Record struct {
	VKeyID         string            `json:"vkey_id"`
	SecretHash     string            `json:"secret_hash"`
	Salt           string            `json:"salt"`
	Scope          Scope             `json:"scope"`
	State          State             `json:"state"`
	RateLimitQPS   int               `json:"rate_limit_qps"`
	QuotaTokensDay int64             `json:"quota_tokens_day"`
	IPWhitelist    []string          `json:"ip_whitelist"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	RevokedAt      *time.Time        `json:"revoked_at"`
	Labels         map[string]string `json:"labels"`
}

// IssueInput contains all non-secret fields supplied by the Admin service.
type IssueInput struct {
	VKeyID         string
	Scope          Scope
	RateLimitQPS   int
	QuotaTokensDay int64
	IPWhitelist    []string
	Labels         map[string]string
}

// IssueResult is returned exactly once by Issue. Secret is intentionally not
// part of Record and must never be logged or persisted.
type IssueResult struct {
	Record Record `json:"record"`
	Secret string `json:"secret"`
}

// ListFilter is the stable query surface for the Admin service.
type ListFilter struct {
	App    string
	State  State
	Limit  int
	Offset int
}

// Error codes are stable across the service and HTTP adapter layers.
const (
	CodeNotFound            = "VK_NOT_FOUND"
	CodeAuthFailed          = "VK_AUTH_FAILED"
	CodeStateDisabled       = "VK_STATE_DISABLED"
	CodeStateRevoked        = "VK_STATE_REVOKED"
	CodeStateConflict       = "VK_STATE_CONFLICT"
	CodeRevokeImmutable     = "VK_REVOKE_IMMUTABLE"
	CodeScopeAppDenied      = "VK_SCOPE_APP_DENIED"
	CodeScopeUserDenied     = "VK_SCOPE_USER_DENIED"
	CodeScopeModelDenied    = "VK_SCOPE_MODEL_DENIED"
	CodeIPDenied            = "VK_IP_DENIED"
	CodeValidationFailed    = "VK_VALIDATION_FAILED"
	CodeStorage             = "VK_STORAGE"
	CodeInvalidationFailed  = "VK_INVALIDATION_FAILED"
	CodeInvalidStateRequest = "VK_INVALID_STATE_REQUEST"
)

// Error is a typed service error carrying a stable reason code.
type Error struct {
	Code string
	Msg  string
	Err  error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Msg, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Msg)
}

func (e *Error) Unwrap() error { return e.Err }

func newError(code, msg string, err error) error {
	return &Error{Code: code, Msg: msg, Err: err}
}

func ErrorCode(err error) string {
	var ve *Error
	if errors.As(err, &ve) {
		return ve.Code
	}
	return ""
}

func validateIssue(in IssueInput) error {
	if strings.TrimSpace(in.Scope.App) == "" {
		return newError(CodeValidationFailed, "scope.app is required", nil)
	}
	if strings.TrimSpace(in.Scope.User) == "" {
		return newError(CodeValidationFailed, "scope.user is required", nil)
	}
	if len(in.Scope.Models) == 0 {
		return newError(CodeValidationFailed, "scope.models must not be empty", nil)
	}
	seen := make(map[string]struct{}, len(in.Scope.Models))
	for _, model := range in.Scope.Models {
		if strings.TrimSpace(model) == "" {
			return newError(CodeValidationFailed, "scope.models contains an empty model", nil)
		}
		if _, ok := seen[model]; ok {
			return newError(CodeValidationFailed, "scope.models contains a duplicate", nil)
		}
		seen[model] = struct{}{}
	}
	if in.RateLimitQPS < 1 {
		return newError(CodeValidationFailed, "rate_limit_qps must be >= 1", nil)
	}
	if in.QuotaTokensDay < 1 {
		return newError(CodeValidationFailed, "quota_tokens_day must be >= 1", nil)
	}
	for _, cidr := range in.IPWhitelist {
		if strings.TrimSpace(cidr) == "" {
			return newError(CodeValidationFailed, "ip_whitelist contains an empty entry", nil)
		}
	}
	for k := range in.Labels {
		if strings.TrimSpace(k) == "" {
			return newError(CodeValidationFailed, "labels contains an empty key", nil)
		}
	}
	return nil
}

func cloneStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneRecord(in Record) Record {
	out := in
	out.Scope.Models = cloneStrings(in.Scope.Models)
	out.IPWhitelist = cloneStrings(in.IPWhitelist)
	out.Labels = cloneLabels(in.Labels)
	if in.RevokedAt != nil {
		t := *in.RevokedAt
		out.RevokedAt = &t
	}
	return out
}
