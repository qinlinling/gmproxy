package vkey

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteStore is the durable backend required by the Virtual Key contract.
// The plaintext secret is never passed to this package's SQL statements.
type SQLiteStore struct {
	db      *sql.DB
	writeMu sync.Mutex
}

const sqliteDDL = `
CREATE TABLE IF NOT EXISTS virtual_keys (
  vkey_id TEXT PRIMARY KEY,
  secret_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  scope_app TEXT NOT NULL,
  scope_user TEXT NOT NULL,
  scope_models TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active','disabled','revoked')),
  rate_limit_qps INTEGER NOT NULL CHECK (rate_limit_qps >= 1),
  quota_tokens_day INTEGER NOT NULL CHECK (quota_tokens_day >= 1),
  ip_whitelist TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT,
  labels TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS virtual_keys_state_idx ON virtual_keys(state);
CREATE INDEX IF NOT EXISTS virtual_keys_app_idx ON virtual_keys(scope_app);
`

func sqliteDSN(path string) string {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + "_busy_timeout=5000&_journal_mode=wal&_synchronous=normal&_foreign_keys=on"
}

func OpenSQLite(path string) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, newError(CodeValidationFailed, "sqlite path is required", nil)
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, newError(CodeStorage, "open sqlite", err)
	}
	// Reads can overlap safely in WAL mode; writes are serialized by writeMu
	// and the durable transition API keeps state changes ordered.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, newError(CodeStorage, "ping sqlite", err)
	}
	for _, statement := range strings.Split(sqliteDDL, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			return nil, newError(CodeStorage, "initialize sqlite", err)
		}
	}
	return &SQLiteStore{db: db}, nil
}

func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLiteStore) Create(ctx context.Context, record Record) error {
	models, err := json.Marshal(record.Scope.Models)
	if err != nil {
		return newError(CodeStorage, "encode models", err)
	}
	ips, err := json.Marshal(record.IPWhitelist)
	if err != nil {
		return newError(CodeStorage, "encode ip whitelist", err)
	}
	labels, err := json.Marshal(record.Labels)
	if err != nil {
		return newError(CodeStorage, "encode labels", err)
	}
	var revoked any
	if record.RevokedAt != nil {
		revoked = record.RevokedAt.UTC().Format(time.RFC3339Nano)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.db.ExecContext(ctx, `
INSERT INTO virtual_keys (
  vkey_id, secret_hash, salt, scope_app, scope_user, scope_models, state,
  rate_limit_qps, quota_tokens_day, ip_whitelist, created_at, updated_at,
  revoked_at, labels
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.VKeyID, record.SecretHash, record.Salt, record.Scope.App,
		record.Scope.User, string(models), string(record.State),
		record.RateLimitQPS, record.QuotaTokensDay, string(ips),
		record.CreatedAt.UTC().Format(time.RFC3339Nano),
		record.UpdatedAt.UTC().Format(time.RFC3339Nano),
		revoked, string(labels),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return newError(CodeValidationFailed, "vkey_id already exists", err)
		}
		return newError(CodeStorage, "insert virtual key", err)
	}
	return nil
}

func (s *SQLiteStore) Get(ctx context.Context, vkeyID string) (Record, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT vkey_id, secret_hash, salt, scope_app, scope_user, scope_models, state,
       rate_limit_qps, quota_tokens_day, ip_whitelist, created_at, updated_at,
       revoked_at, labels
FROM virtual_keys WHERE vkey_id = ?`, vkeyID)
	record, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrStoreNotFound
	}
	if err != nil {
		return Record{}, newError(CodeStorage, "get virtual key", err)
	}
	return record, nil
}

func (s *SQLiteStore) List(ctx context.Context, filter ListFilter) ([]Record, error) {
	query := `
SELECT vkey_id, secret_hash, salt, scope_app, scope_user, scope_models, state,
       rate_limit_qps, quota_tokens_day, ip_whitelist, created_at, updated_at,
       revoked_at, labels
FROM virtual_keys`
	args := []any{}
	clauses := []string{}
	if filter.App != "" {
		clauses = append(clauses, "scope_app = ?")
		args = append(args, filter.App)
	}
	if filter.State != "" {
		clauses = append(clauses, "state = ?")
		args = append(args, string(filter.State))
	}
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY created_at ASC, vkey_id ASC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
	}
	if filter.Offset > 0 {
		if filter.Limit <= 0 {
			query += " LIMIT -1"
		}
		query += " OFFSET ?"
		args = append(args, filter.Offset)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, newError(CodeStorage, "list virtual keys", err)
	}
	defer rows.Close()
	out := make([]Record, 0)
	for rows.Next() {
		record, err := scanRecord(rows)
		if err != nil {
			return nil, newError(CodeStorage, "scan virtual key", err)
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, newError(CodeStorage, "iterate virtual keys", err)
	}
	return out, nil
}

func (s *SQLiteStore) Transition(ctx context.Context, vkeyID string, from []State, to State, at time.Time) (Record, error) {
	if len(from) == 0 {
		return Record{}, newError(CodeInvalidStateRequest, "transition source state is required", nil)
	}
	placeholders := make([]string, len(from))
	args := make([]any, 0, len(from)+4)
	args = append(args, string(to), at.UTC().Format(time.RFC3339Nano), nil, vkeyID)
	if to == StateRevoked {
		args[2] = at.UTC().Format(time.RFC3339Nano)
	}
	for i, state := range from {
		placeholders[i] = "?"
		args = append(args, string(state))
	}
	query := `
UPDATE virtual_keys
SET state = ?, updated_at = ?, revoked_at = ?
WHERE vkey_id = ? AND state IN (` + strings.Join(placeholders, ",") + `)`
	s.writeMu.Lock()
	result, err := s.db.ExecContext(ctx, query, args...)
	s.writeMu.Unlock()
	if err != nil {
		return Record{}, newError(CodeStorage, "transition virtual key", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return Record{}, newError(CodeStorage, "read transition result", err)
	}
	if n == 0 {
		if _, getErr := s.Get(ctx, vkeyID); errors.Is(getErr, ErrStoreNotFound) {
			return Record{}, ErrStoreNotFound
		}
		return Record{}, newError(CodeStateConflict, "virtual key state does not allow transition", nil)
	}
	return s.Get(ctx, vkeyID)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	var (
		record                          Record
		state                           string
		modelsJSON, ipsJSON, labelsJSON string
		createdAt, updatedAt            string
		revokedAt                       sql.NullString
	)
	err := row.Scan(
		&record.VKeyID, &record.SecretHash, &record.Salt,
		&record.Scope.App, &record.Scope.User, &modelsJSON, &state,
		&record.RateLimitQPS, &record.QuotaTokensDay, &ipsJSON,
		&createdAt, &updatedAt, &revokedAt, &labelsJSON,
	)
	if err != nil {
		return Record{}, err
	}
	if err := json.Unmarshal([]byte(modelsJSON), &record.Scope.Models); err != nil {
		return Record{}, fmt.Errorf("decode models: %w", err)
	}
	if err := json.Unmarshal([]byte(ipsJSON), &record.IPWhitelist); err != nil {
		return Record{}, fmt.Errorf("decode ip whitelist: %w", err)
	}
	if err := json.Unmarshal([]byte(labelsJSON), &record.Labels); err != nil {
		return Record{}, fmt.Errorf("decode labels: %w", err)
	}
	record.State = State(state)
	record.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return Record{}, fmt.Errorf("decode created_at: %w", err)
	}
	record.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return Record{}, fmt.Errorf("decode updated_at: %w", err)
	}
	if revokedAt.Valid && revokedAt.String != "" {
		t, err := time.Parse(time.RFC3339Nano, revokedAt.String)
		if err != nil {
			return Record{}, fmt.Errorf("decode revoked_at: %w", err)
		}
		record.RevokedAt = &t
	}
	return record, nil
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}
