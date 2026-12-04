package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// VKeyService is implemented by M05's service layer. Admin never edits M05
// storage or cache internals. State transitions must synchronously invalidate
// auth caches and publish the F2 invalidation event before returning.
type VKeyService interface {
	Create(ctx context.Context, input CreateVKeyRequest) (VKey, string, error)
	SetState(ctx context.Context, id string, state VKeyState) (VKey, error)
	List(ctx context.Context) ([]VKey, error)
	Get(ctx context.Context, id string) (VKey, error)
}

type VKeyState string

const (
	VKeyActive   VKeyState = "active"
	VKeyDisabled VKeyState = "disabled"
	VKeyRevoked  VKeyState = "revoked"
)

type Scope struct {
	App    string   `json:"app"`
	User   string   `json:"user"`
	Models []string `json:"models"`
}

type CreateVKeyRequest struct {
	Scope          Scope             `json:"scope"`
	RateLimitQPS   int               `json:"rate_limit_qps"`
	QuotaTokensDay int               `json:"quota_tokens_day"`
	IPWhitelist    []string          `json:"ip_whitelist"`
	Labels         map[string]string `json:"labels"`
}

type VKey struct {
	VKeyID         string            `json:"vkey_id"`
	SecretHash     string            `json:"secret_hash"`
	Salt           string            `json:"salt"`
	Scope          Scope             `json:"scope"`
	State          VKeyState         `json:"state"`
	RateLimitQPS   int               `json:"rate_limit_qps"`
	QuotaTokensDay int               `json:"quota_tokens_day"`
	IPWhitelist    []string          `json:"ip_whitelist"`
	CreatedAt      string            `json:"created_at"`
	UpdatedAt      string            `json:"updated_at"`
	RevokedAt      *string           `json:"revoked_at"`
	Labels         map[string]string `json:"labels"`
}

type CreateVKeyResponse struct {
	VKey VKey `json:"vkey"`
	// Secret is serialized exactly once in this response and is never audited,
	// logged, persisted by Admin, or returned by any later query.
	Secret string `json:"secret"`
}

// PolicyService is implemented by internal/config.Manager.
type PolicyService interface {
	CurrentVersion() int
	UpdatePolicy(ctx context.Context, expectedVersion int, yaml []byte) (int, error)
}

type PolicyResponse struct {
	Version int `json:"version"`
}

// AdminAuditEvent is the M09-to-M06 adapter contract. The event deliberately
// contains no request body, secret, complete prompt, complete output or policy
// YAML. M06 maps it into the frozen audit chain while preserving actor/action.
type AdminAuditEvent struct {
	Timestamp time.Time `json:"ts"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Result    string    `json:"result"`
	TraceID   string    `json:"trace_id"`
}

type AuditQuery struct {
	TraceID string
	VKeyID  string
	From    time.Time
	To      time.Time
}

// AuditService is implemented by M06. Query results are kept as raw JSON so
// Admin does not redefine or drift the frozen audit schema.
type AuditService interface {
	RecordAdmin(ctx context.Context, event AdminAuditEvent) error
	Query(ctx context.Context, query AuditQuery) ([]json.RawMessage, error)
	ExportJSONL(ctx context.Context, query AuditQuery, writer io.Writer) error
}

var (
	ErrNotFound           = errors.New("NOT_FOUND")
	ErrInvalidRequest     = errors.New("INVALID_REQUEST")
	ErrStateTransition    = errors.New("INVALID_STATE_TRANSITION")
	ErrServiceUnavailable = errors.New("SERVICE_UNAVAILABLE")
)
