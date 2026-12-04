package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gmproxy/internal/audit"
	"gmproxy/internal/vkey"
)

type mockAuditHasher struct{}

func (mockAuditHasher) Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func TestAuditAdapterMapsRealM06ServiceWithoutSecret(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	service, err := audit.NewService(audit.Config{
		Path:           path,
		QueueSize:      16,
		BatchSize:      1,
		FlushInterval:  time.Millisecond,
		OverflowPolicy: audit.OverflowLocalFallback,
		UserSalt:       "MOCK_TEST_ONLY_SALT",
		Hasher:         mockAuditHasher{},
	})
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}
	adapter, err := NewAuditAdapter(service, NewJSONLAuditSource(path))
	if err != nil {
		t.Fatalf("NewAuditAdapter: %v", err)
	}
	event := AdminAuditEvent{
		Timestamp: time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC),
		Actor:     "admin-alice",
		Action:    "vkey.create",
		Target:    "vk_demo",
		Result:    "success",
		TraceID:   "trc-adapter",
	}
	if err := adapter.RecordAdmin(context.Background(), event); err != nil {
		t.Fatalf("RecordAdmin: %v", err)
	}
	if err := service.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	items, err := adapter.Query(context.Background(), AuditQuery{TraceID: event.TraceID})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("query items = %d", len(items))
	}
	entryJSON := string(items[0])
	for _, secret := range []string{"admin-alice", mockAdminSecret} {
		if strings.Contains(entryJSON, secret) {
			t.Fatalf("sensitive value leaked: %s", entryJSON)
		}
	}
	for _, expected := range []string{`"model":"vkey.create"`, `"vkey_id":"vk_demo"`, `"tenant":"admin"`, `"upstream":"admin-api"`} {
		if !strings.Contains(entryJSON, expected) {
			t.Fatalf("admin mapping missing %s: %s", expected, entryJSON)
		}
	}
}

func TestJSONLAuditSourceFiltersAndExports(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lines := []string{
		`{"trace_id":"trc-1","vkey_id":"vk-1","ts":"2026-10-07T12:00:00Z","action":"allow"}`,
		`{"trace_id":"trc-2","vkey_id":"vk-2","ts":"2026-10-07T12:01:00Z","action":"block"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := NewJSONLAuditSource(path)
	query := AuditQuery{
		TraceID: "trc-2",
		VKeyID:  "vk-2",
		From:    time.Date(2026, 10, 7, 12, 0, 30, 0, time.UTC),
		To:      time.Date(2026, 10, 7, 12, 1, 30, 0, time.UTC),
	}
	items, err := source.Query(context.Background(), query)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(items) != 1 || !strings.Contains(string(items[0]), "trc-2") {
		t.Fatalf("query items = %s", items)
	}
	var out strings.Builder
	if err := source.ExportJSONL(context.Background(), AuditQuery{}, &out); err != nil {
		t.Fatalf("ExportJSONL: %v", err)
	}
	if strings.Count(out.String(), "\n") != 2 {
		t.Fatalf("export output = %q", out.String())
	}
}

func TestVKeyAdapterMapsRealM05Service(t *testing.T) {
	t.Parallel()
	store, err := vkey.OpenSQLite(filepath.Join(t.TempDir(), "vkeys.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	hasher, err := vkey.NewSecretHasher(func(data []byte) [32]byte {
		return sha256.Sum256(data) // MOCK non-SM3 fixture.
	})
	if err != nil {
		t.Fatalf("NewSecretHasher: %v", err)
	}
	service, err := vkey.NewService(store, hasher, vkey.Options{CacheTTL: time.Second})
	if err != nil {
		t.Fatalf("vkey.NewService: %v", err)
	}
	defer service.Close()
	adapter := NewVKeyAdapter(service)
	record, secret, err := adapter.Create(context.Background(), CreateVKeyRequest{
		Scope:          Scope{App: "fin-app", User: "u-01", Models: []string{"fin-llm-70b"}},
		RateLimitQPS:   10,
		QuotaTokensDay: 100,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if secret == "" || record.SecretHash == secret {
		t.Fatalf("one-time secret mapping is unsafe: %+v", record)
	}
	if _, err := adapter.SetState(context.Background(), record.VKeyID, VKeyRevoked); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_, err = adapter.SetState(context.Background(), record.VKeyID, VKeyActive)
	var coded interface{ ErrorCode() string }
	if err == nil || !errors.As(err, &coded) || coded.ErrorCode() != "INVALID_STATE_TRANSITION" {
		t.Fatalf("revoke reversal error = %v", err)
	}
}
