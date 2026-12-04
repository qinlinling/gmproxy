package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gmproxy/internal/audit"
	"gmproxy/internal/config"
	"gmproxy/internal/vkey"
)

// ServiceError is the stable error envelope source. Its ErrorCode is used by
// the HTTP adapter without exposing upstream implementation details.
type ServiceError struct {
	Code    string
	Message string
	Cause   error
}

func (e *ServiceError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *ServiceError) Unwrap() error { return e.Cause }

func (e *ServiceError) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

func newServiceError(code, message string, cause error) error {
	return &ServiceError{Code: code, Message: message, Cause: cause}
}

type vkeyServiceAdapter struct {
	service *vkey.Service
}

// NewVKeyAdapter maps M05's service API to Admin interfaces without changing
// M05 storage, cache or invalidation internals.
func NewVKeyAdapter(service *vkey.Service) VKeyService {
	return &vkeyServiceAdapter{service: service}
}

func (a *vkeyServiceAdapter) Create(ctx context.Context, input CreateVKeyRequest) (VKey, string, error) {
	if a == nil || a.service == nil {
		return VKey{}, "", ErrServiceUnavailable
	}
	result, err := a.service.Issue(ctx, vkey.IssueInput{
		Scope: vkey.Scope{
			App:    input.Scope.App,
			User:   input.Scope.User,
			Models: append([]string(nil), input.Scope.Models...),
		},
		RateLimitQPS:   input.RateLimitQPS,
		QuotaTokensDay: int64(input.QuotaTokensDay),
		IPWhitelist:    append([]string(nil), input.IPWhitelist...),
		Labels:         cloneStringMap(input.Labels),
	})
	if err != nil {
		return VKey{}, "", mapVKeyError(err)
	}
	return mapVKeyRecord(result.Record), result.Secret, nil
}

func (a *vkeyServiceAdapter) SetState(ctx context.Context, id string, state VKeyState) (VKey, error) {
	if a == nil || a.service == nil {
		return VKey{}, ErrServiceUnavailable
	}
	var (
		record vkey.Record
		err    error
	)
	switch state {
	case VKeyActive:
		record, err = a.service.Enable(ctx, id)
	case VKeyDisabled:
		record, err = a.service.Disable(ctx, id)
	case VKeyRevoked:
		record, err = a.service.Revoke(ctx, id)
	default:
		return VKey{}, ErrInvalidRequest
	}
	if err != nil {
		return VKey{}, mapVKeyError(err)
	}
	return mapVKeyRecord(record), nil
}

func (a *vkeyServiceAdapter) List(ctx context.Context) ([]VKey, error) {
	if a == nil || a.service == nil {
		return nil, ErrServiceUnavailable
	}
	records, err := a.service.List(ctx, vkey.ListFilter{})
	if err != nil {
		return nil, mapVKeyError(err)
	}
	out := make([]VKey, 0, len(records))
	for _, record := range records {
		out = append(out, mapVKeyRecord(record))
	}
	return out, nil
}

func (a *vkeyServiceAdapter) Get(ctx context.Context, id string) (VKey, error) {
	if a == nil || a.service == nil {
		return VKey{}, ErrServiceUnavailable
	}
	record, err := a.service.Get(ctx, id)
	if err != nil {
		return VKey{}, mapVKeyError(err)
	}
	return mapVKeyRecord(record), nil
}

func mapVKeyRecord(record vkey.Record) VKey {
	var revokedAt *string
	if record.RevokedAt != nil {
		value := record.RevokedAt.UTC().Format(time.RFC3339Nano)
		revokedAt = &value
	}
	return VKey{
		VKeyID:         record.VKeyID,
		SecretHash:     record.SecretHash,
		Salt:           record.Salt,
		Scope:          Scope{App: record.Scope.App, User: record.Scope.User, Models: append([]string(nil), record.Scope.Models...)},
		State:          VKeyState(record.State),
		RateLimitQPS:   record.RateLimitQPS,
		QuotaTokensDay: int(record.QuotaTokensDay),
		IPWhitelist:    append([]string(nil), record.IPWhitelist...),
		CreatedAt:      record.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:      record.UpdatedAt.UTC().Format(time.RFC3339Nano),
		RevokedAt:      revokedAt,
		Labels:         cloneStringMap(record.Labels),
	}
}

func mapVKeyError(err error) error {
	if err == nil {
		return nil
	}
	switch vkey.ErrorCode(err) {
	case vkey.CodeNotFound:
		return newServiceError("NOT_FOUND", "virtual key not found", ErrNotFound)
	case vkey.CodeValidationFailed, vkey.CodeInvalidStateRequest:
		return newServiceError("INVALID_REQUEST", "virtual key request is invalid", ErrInvalidRequest)
	case vkey.CodeStateConflict, vkey.CodeRevokeImmutable, vkey.CodeStateDisabled, vkey.CodeStateRevoked:
		return newServiceError("INVALID_STATE_TRANSITION", "virtual key state transition is not allowed", ErrStateTransition)
	case vkey.CodeAuthFailed, vkey.CodeScopeAppDenied, vkey.CodeScopeUserDenied, vkey.CodeScopeModelDenied, vkey.CodeIPDenied:
		return newServiceError("FORBIDDEN", "virtual key operation is forbidden", ErrForbidden)
	case vkey.CodeStorage, vkey.CodeInvalidationFailed:
		return newServiceError("SERVICE_UNAVAILABLE", "virtual key dependency unavailable", ErrServiceUnavailable)
	default:
		return newServiceError("INTERNAL", "virtual key operation failed", err)
	}
}

type policyServiceAdapter struct {
	manager *config.Manager
}

// NewPolicyAdapter maps M09's config.Manager to the Admin policy contract.
func NewPolicyAdapter(manager *config.Manager) PolicyService {
	return &policyServiceAdapter{manager: manager}
}

func (a *policyServiceAdapter) CurrentVersion() int {
	if a == nil || a.manager == nil {
		return 0
	}
	return a.manager.CurrentVersion()
}

func (a *policyServiceAdapter) UpdatePolicy(ctx context.Context, expectedVersion int, yaml []byte) (int, error) {
	if a == nil || a.manager == nil {
		return 0, ErrServiceUnavailable
	}
	updated, err := a.manager.Update(ctx, expectedVersion, yaml)
	if err != nil {
		if config.IsConflict(err) {
			return 0, newServiceError("POLICY_VERSION_CONFLICT", "policy version conflict", err)
		}
		if errors.Is(err, config.ErrPolicyInvalid) {
			return 0, newServiceError("POLICY_INVALID", "policy YAML is invalid", err)
		}
		return 0, newServiceError("SERVICE_UNAVAILABLE", "policy dependency unavailable", err)
	}
	return updated.Version, nil
}

// AuditQuerySource is the read-only JSONL source used for Admin query/export.
// M06 exposes enqueue/chain APIs but no query API, so the adapter reads the
// configured immutable chain path without modifying M06 internals.
type AuditQuerySource interface {
	Query(ctx context.Context, query AuditQuery) ([]json.RawMessage, error)
	ExportJSONL(ctx context.Context, query AuditQuery, writer io.Writer) error
}

type auditServiceAdapter struct {
	service *audit.Service
	source  AuditQuerySource
}

// NewAuditAdapter maps M06's Service to the Admin AuditService contract.
func NewAuditAdapter(service *audit.Service, querySource AuditQuerySource) (AuditService, error) {
	if service == nil {
		return nil, errors.New("audit service is required")
	}
	if querySource == nil {
		return nil, errors.New("audit query source is required")
	}
	return &auditServiceAdapter{service: service, source: querySource}, nil
}

func (a *auditServiceAdapter) RecordAdmin(ctx context.Context, event AdminAuditEvent) error {
	if a == nil || a.service == nil {
		return ErrServiceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	status, action, errCode := adminAuditOutcome(event.Result)
	flags := []string{"ADMIN_OPERATION", "ADMIN_RESULT_" + strings.ToUpper(event.Result)}
	record := audit.NewAdminRecord(event.Actor, event.Action, event.Timestamp, event.TraceID, status, action, errCode, flags)
	switch event.Action {
	case "vkey.create", "vkey.get", "vkey.disable", "vkey.enable", "vkey.revoke":
		record.VKeyID = event.Target
	default:
		record.SessionID = "admin-target:" + event.Target
	}
	return a.service.Enqueue(record)
}

func adminAuditOutcome(result string) (int, string, string) {
	switch strings.ToLower(result) {
	case "success", "ok", "allowed":
		return 200, "allow", ""
	case "invalid":
		return 400, "block", "INVALID_REQUEST"
	case "denied":
		return 403, "block", "FORBIDDEN"
	case "error":
		return 500, "block", "INTERNAL"
	default:
		return 200, "review", ""
	}
}

func (a *auditServiceAdapter) Query(ctx context.Context, query AuditQuery) ([]json.RawMessage, error) {
	if a == nil || a.source == nil {
		return nil, ErrServiceUnavailable
	}
	return a.source.Query(ctx, query)
}

func (a *auditServiceAdapter) ExportJSONL(ctx context.Context, query AuditQuery, writer io.Writer) error {
	if a == nil || a.source == nil {
		return ErrServiceUnavailable
	}
	return a.source.ExportJSONL(ctx, query, writer)
}

// NewJSONLAuditSource creates the read-only query/export source for an M06
// JSONL chain path. It performs no writes and returns only frozen audit JSON.
func NewJSONLAuditSource(path string) AuditQuerySource {
	return jsonlAuditSource{path: path}
}

type jsonlAuditSource struct {
	path string
}

func (s jsonlAuditSource) Query(ctx context.Context, query AuditQuery) ([]json.RawMessage, error) {
	items, _, err := s.scan(ctx, query, nil)
	return items, err
}

func (s jsonlAuditSource) ExportJSONL(ctx context.Context, query AuditQuery, writer io.Writer) error {
	if writer == nil {
		return errors.New("audit export writer is required")
	}
	_, _, err := s.scan(ctx, query, writer)
	return err
}

func (s jsonlAuditSource) scan(ctx context.Context, query AuditQuery, writer io.Writer) ([]json.RawMessage, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(s.path) == "" {
		return nil, false, errors.New("audit JSONL path is required")
	}
	file, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []json.RawMessage{}, false, nil
		}
		return nil, false, fmt.Errorf("open audit JSONL: %w", err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	items := make([]json.RawMessage, 0)
	for decoder.More() {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, false, fmt.Errorf("decode audit JSONL: %w", err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, false, fmt.Errorf("decode audit entry: %w", err)
		}
		if !auditEntryMatches(fields, query) {
			continue
		}
		if writer != nil {
			if _, err := writer.Write(append(append([]byte(nil), raw...), '\n')); err != nil {
				return nil, false, err
			}
		}
		items = append(items, raw)
	}
	return items, true, nil
}

func auditEntryMatches(fields map[string]json.RawMessage, query AuditQuery) bool {
	if query.TraceID != "" && jsonScalar(fields["trace_id"]) != query.TraceID {
		return false
	}
	if query.VKeyID != "" && jsonScalar(fields["vkey_id"]) != query.VKeyID {
		return false
	}
	ts := jsonScalar(fields["ts"])
	if !query.From.IsZero() || !query.To.IsZero() {
		parsed, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return false
		}
		if !query.From.IsZero() && parsed.Before(query.From) {
			return false
		}
		if !query.To.IsZero() && parsed.After(query.To) {
			return false
		}
	}
	return true
}

func jsonScalar(raw json.RawMessage) string {
	var value string
	if len(raw) == 0 {
		return ""
	}
	_ = json.Unmarshal(raw, &value)
	return value
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
