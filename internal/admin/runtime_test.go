package admin

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gmproxy/internal/audit"
	"gmproxy/internal/config"
	"gmproxy/internal/vkey"
)

func TestNewServerFromRuntimeWiresRealAdapters(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	policyData, err := os.ReadFile(filepath.Join("..", "..", "deploy", "config", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, policyData, 0o600); err != nil {
		t.Fatal(err)
	}
	manager := config.NewManager(policyPath)
	if _, err := manager.Load(); err != nil {
		t.Fatalf("policy Load: %v", err)
	}

	store, err := vkey.OpenSQLite(filepath.Join(dir, "vkeys.db"))
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := vkey.NewSecretHasher(func(data []byte) [32]byte {
		return sha256.Sum256(data) // MOCK non-SM3 fixture.
	})
	if err != nil {
		t.Fatal(err)
	}
	vkeyService, err := vkey.NewService(store, hasher, vkey.Options{CacheTTL: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer vkeyService.Close()

	auditPath := filepath.Join(dir, "audit.jsonl")
	auditService, err := audit.NewService(audit.Config{
		Path:           auditPath,
		QueueSize:      16,
		BatchSize:      1,
		FlushInterval:  time.Millisecond,
		OverflowPolicy: audit.OverflowLocalFallback,
		UserSalt:       "MOCK_TEST_ONLY_SALT",
		Hasher:         mockAuditHasher{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer auditService.Close()

	t.Setenv("GM_ADMIN_ADDR", "127.0.0.1:0")
	t.Setenv("GM_ADMIN_BASIC_USER", mockAdminUser)
	t.Setenv("GM_ADMIN_BASIC_PASSWORD", mockAdminPassword)
	t.Setenv("GM_ADMIN_BASIC_PASSWORD_FILE", "")
	t.Setenv("GM_ADMIN_TLS_CERT_FILE", "")
	t.Setenv("GM_ADMIN_TLS_KEY_FILE", "")
	t.Setenv("GM_ADMIN_MTLS_CA_FILE", "")
	t.Setenv("GM_MASTER_KEK", "MOCK_MASTER_KEK_MUST_NOT_BE_READ")

	server, err := NewServerFromRuntime(RuntimeDependencies{
		VKeys:     vkeyService,
		Policy:    manager,
		Audit:     auditService,
		AuditPath: auditPath,
	})
	if err != nil {
		t.Fatalf("NewServerFromRuntime: %v", err)
	}
	body := `{"scope":{"app":"runtime-app","user":"u-01","models":["fin-llm-70b"]},"rate_limit_qps":5,"quota_tokens_day":100}`
	request := httptest.NewRequest(http.MethodPost, "/admin/v1/vkeys", strings.NewReader(body))
	request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("runtime create status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "MOCK_MASTER_KEK_MUST_NOT_BE_READ") {
		t.Fatal("data-plane master KEK leaked into Admin response")
	}
	if manager.CurrentVersion() != 1 {
		t.Fatalf("policy version = %d", manager.CurrentVersion())
	}
}
