package admin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	mockAdminUser     = "admin-test"
	mockAdminPassword = "test-only-password-16"
	mockAdminSecret   = "MOCK_SECRET_ONLY_ONCE"
)

type mockVKeys struct {
	mu      sync.Mutex
	records map[string]VKey
	secrets map[string]string
}

func newMockVKeys() *mockVKeys {
	return &mockVKeys{records: map[string]VKey{}, secrets: map[string]string{}}
}

func (m *mockVKeys) Create(_ context.Context, input CreateVKeyRequest) (VKey, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := "vk_" + strings.ReplaceAll(input.Scope.App, "-", "_")
	record := VKey{
		VKeyID:         id,
		SecretHash:     "MOCK_HASH",
		Salt:           "MOCK_SALT",
		Scope:          input.Scope,
		State:          VKeyActive,
		RateLimitQPS:   input.RateLimitQPS,
		QuotaTokensDay: input.QuotaTokensDay,
		IPWhitelist:    input.IPWhitelist,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		Labels:         input.Labels,
	}
	m.records[id] = record
	m.secrets[id] = mockAdminSecret
	return record, mockAdminSecret, nil
}

func (m *mockVKeys) SetState(_ context.Context, id string, state VKeyState) (VKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.records[id]
	if !ok {
		return VKey{}, ErrNotFound
	}
	if record.State == VKeyRevoked {
		return VKey{}, ErrStateTransition
	}
	if state == VKeyRevoked {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		record.RevokedAt = &now
	}
	record.State = state
	record.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	m.records[id] = record
	return record, nil
}

func (m *mockVKeys) List(context.Context) ([]VKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]VKey, 0, len(m.records))
	for _, record := range m.records {
		out = append(out, record)
	}
	return out, nil
}

func (m *mockVKeys) Get(_ context.Context, id string) (VKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.records[id]
	if !ok {
		return VKey{}, ErrNotFound
	}
	return record, nil
}

type mockPolicy struct {
	mu      sync.Mutex
	version int
	raw     string
}

func (m *mockPolicy) CurrentVersion() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *mockPolicy) UpdatePolicy(_ context.Context, expected int, yaml []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected != m.version {
		return 0, newServiceError("POLICY_VERSION_CONFLICT", "policy version conflict", ErrPolicyVersionConflict)
	}
	text := string(yaml)
	if strings.Contains(text, "invalid: true") {
		return 0, newServiceError("POLICY_INVALID", "policy YAML is invalid", ErrPolicyInvalid)
	}
	m.version++
	m.raw = text
	return m.version, nil
}

type mockAudit struct {
	mu     sync.Mutex
	events []AdminAuditEvent
	items  []json.RawMessage
}

func (m *mockAudit) RecordAdmin(_ context.Context, event AdminAuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	raw, _ := json.Marshal(map[string]any{
		"trace_id": event.TraceID,
		"vkey_id":  event.Target,
		"ts":       event.Timestamp.UTC().Format(time.RFC3339Nano),
		"action":   event.Action,
		"secret":   "",
	})
	m.items = append(m.items, raw)
	return nil
}

func (m *mockAudit) Query(_ context.Context, query AuditQuery) ([]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]json.RawMessage, 0, len(m.items))
	for _, raw := range m.items {
		var fields map[string]any
		_ = json.Unmarshal(raw, &fields)
		if query.TraceID != "" && fields["trace_id"] != query.TraceID {
			continue
		}
		out = append(out, raw)
	}
	return out, nil
}

func (m *mockAudit) ExportJSONL(ctx context.Context, query AuditQuery, writer io.Writer) error {
	items, err := m.Query(ctx, query)
	if err != nil {
		return err
	}
	for _, item := range items {
		if _, err := writer.Write(append(append([]byte(nil), item...), '\n')); err != nil {
			return err
		}
	}
	return nil
}

// The production interface uses io.Writer; this wrapper keeps the fixture
// implementation readable while satisfying it exactly.
func (m *mockAudit) exportCompat(ctx context.Context, query AuditQuery, writer interface{ Write([]byte) (int, error) }) error {
	return m.ExportJSONL(ctx, query, writer)
}

func testServer(t *testing.T) (*Server, *mockVKeys, *mockPolicy, *mockAudit) {
	t.Helper()
	vkeys := newMockVKeys()
	policy := &mockPolicy{version: 3}
	audit := &mockAudit{}
	server, err := NewServer(Config{
		Basic:  BasicCredentials{Username: mockAdminUser, Password: []byte(mockAdminPassword)},
		VKeys:  vkeys,
		Policy: policy,
		Audit:  audit,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return server, vkeys, policy, audit
}

func adminRequest(t *testing.T, server *Server, method, path string, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, path, reader)
	request.Header.Set("Content-Type", "application/json")
	if auth {
		request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func decodeError(t *testing.T, recorder *httptest.ResponseRecorder) errorDetail {
	t.Helper()
	var body errorBody
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error envelope: %v (%s)", err, recorder.Body.String())
	}
	return body.Error
}

func TestAdminAuthRequiredAndAudited(t *testing.T) {
	server, _, _, audit := testServer(t)
	recorder := adminRequest(t, server, http.MethodGet, "/admin/v1/vkeys", "", false)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	detail := decodeError(t, recorder)
	if detail.Code != "AUTH_REQUIRED" || detail.TraceID == "" {
		t.Fatalf("error envelope = %+v", detail)
	}
	if len(audit.events) != 1 || audit.events[0].Actor != "anonymous" || audit.events[0].Result != "denied" {
		t.Fatalf("auth audit = %+v", audit.events)
	}
	if strings.Contains(recorder.Body.String(), mockAdminPassword) {
		t.Fatal("password leaked in unauthorized response")
	}
}

func TestAdminVKeyLifecycleAndSecretOnlyOnce(t *testing.T) {
	server, _, _, audit := testServer(t)
	create := `{"scope":{"app":"fin-app","user":"u-01","models":["fin-llm-70b"]},"rate_limit_qps":10,"quota_tokens_day":100,"ip_whitelist":["127.0.0.1/32"],"labels":{"env":"test"}}`
	recorder := adminRequest(t, server, http.MethodPost, "/admin/v1/vkeys", create, true)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	if strings.Count(recorder.Body.String(), mockAdminSecret) != 1 {
		t.Fatalf("one-time secret count != 1: %s", recorder.Body.String())
	}
	var created CreateVKeyResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id := created.VKey.VKeyID
	for _, path := range []string{"/admin/v1/vkeys/" + id, "/admin/v1/vkeys"} {
		response := adminRequest(t, server, http.MethodGet, path, "", true)
		if response.Code != http.StatusOK {
			t.Fatalf("query %s status = %d", path, response.Code)
		}
		if strings.Contains(response.Body.String(), mockAdminSecret) {
			t.Fatalf("secret leaked from %s: %s", path, response.Body.String())
		}
	}
	for _, action := range []string{"disable", "enable", "revoke"} {
		response := adminRequest(t, server, http.MethodPost, "/admin/v1/vkeys/"+id+":"+action, "", true)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", action, response.Code, response.Body.String())
		}
	}
	revokeAgain := adminRequest(t, server, http.MethodPost, "/admin/v1/vkeys/"+id+":revoke", "", true)
	if revokeAgain.Code != http.StatusConflict {
		t.Fatalf("second revoke status = %d, want 409", revokeAgain.Code)
	}
	if detail := decodeError(t, revokeAgain); detail.Code != "INVALID_STATE_TRANSITION" {
		t.Fatalf("second revoke error = %+v", detail)
	}
	for _, event := range audit.events {
		if strings.Contains(event.Target, mockAdminSecret) {
			t.Fatalf("secret leaked into audit target: %+v", event)
		}
	}
}

func TestAdminPolicyExpectedVersionConflict(t *testing.T) {
	server, _, policy, _ := testServer(t)
	body := strings.Replace(`version: 4
upstreams: []
`, "upstreams: []", "upstreams: []", 1)
	request := httptest.NewRequest(http.MethodPut, "/admin/v1/policy", strings.NewReader(body))
	request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	request.Header.Set("Content-Type", "application/yaml")
	request.Header.Set("X-Expected-Version", "3")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("policy update status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if policy.CurrentVersion() != 4 {
		t.Fatalf("policy version = %d, want 4", policy.CurrentVersion())
	}
	request = httptest.NewRequest(http.MethodPut, "/admin/v1/policy", strings.NewReader("version: 5\n"))
	request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	request.Header.Set("Content-Type", "application/yaml")
	request.Header.Set("If-Match", `"3"`)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if detail := decodeError(t, recorder); detail.Code != "POLICY_VERSION_CONFLICT" {
		t.Fatalf("conflict error = %+v", detail)
	}
}

func TestAdminAuditQueryExport(t *testing.T) {
	server, _, _, audit := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/admin/v1/audit?trace_id=trc-1&format=json", nil)
	request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("query status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), mockAdminSecret) {
		t.Fatalf("mock audit secret leaked: %s", recorder.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/admin/v1/audit?format=jsonl", nil)
	request.SetBasicAuth(mockAdminUser, mockAdminPassword)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "\n") {
		t.Fatalf("export status = %d body=%q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), mockAdminSecret) {
		t.Fatalf("export secret leaked: %s", recorder.Body.String())
	}
	if len(audit.events) < 2 {
		t.Fatalf("admin audit events missing: %+v", audit.events)
	}
}

func TestAdminMTLSIdentity(t *testing.T) {
	server, _, _, _ := testServer(t)
	certificate := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "admin-mtls"},
		SerialNumber: big.NewInt(7),
	}
	request := httptest.NewRequest(http.MethodGet, "/admin/v1/vkeys", nil)
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{certificate},
		VerifiedChains:   [][]*x509.Certificate{{certificate}},
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("mTLS status = %d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestEnvCredentialsRequireIndependentAdminMaterial(t *testing.T) {
	for _, key := range []string{
		"GM_ADMIN_BASIC_USER",
		"GM_ADMIN_BASIC_PASSWORD",
		"GM_ADMIN_BASIC_PASSWORD_FILE",
		"GM_ADMIN_TLS_CERT_FILE",
		"GM_ADMIN_TLS_KEY_FILE",
		"GM_ADMIN_MTLS_CA_FILE",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("GM_MASTER_KEK", "MOCK_MASTER_KEK_MUST_NOT_BE_READ")
	if _, _, err := EnvCredentials(); err == nil {
		t.Fatal("EnvCredentials accepted missing admin credentials")
	}
}

func TestNewServerRejectsShortBasicPassword(t *testing.T) {
	vkeys := newMockVKeys()
	policy := &mockPolicy{version: 1}
	audit := &mockAudit{}
	_, err := NewServer(Config{
		Basic:  BasicCredentials{Username: mockAdminUser, Password: []byte("too-short")},
		VKeys:  vkeys,
		Policy: policy,
		Audit:  audit,
	})
	if err == nil {
		t.Fatal("NewServer accepted a short Basic password")
	}
}
