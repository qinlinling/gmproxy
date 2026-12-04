package admin

import (
	"errors"
	"os"
	"strings"

	"gmproxy/internal/audit"
	"gmproxy/internal/config"
	"gmproxy/internal/vkey"
)

// RuntimeDependencies are the real upstream services owned by M05/M06 and the
// M09 policy manager. AuditPath is M06's read-only JSONL chain file.
type RuntimeDependencies struct {
	VKeys     *vkey.Service
	Policy    *config.Manager
	Audit     *audit.Service
	AuditPath string
}

// DefaultConfig applies the Admin-specific secure defaults and maps upstream
// services to Admin interfaces. It never reads GM_MASTER_KEK or data-plane
// credentials.
func DefaultConfig(deps RuntimeDependencies) (Config, error) {
	basic, tlsMaterial, err := EnvCredentials()
	if err != nil {
		return Config{}, err
	}
	auditService, err := NewAuditAdapter(deps.Audit, NewJSONLAuditSource(deps.AuditPath))
	if err != nil {
		return Config{}, err
	}
	addr := strings.TrimSpace(os.Getenv("GM_ADMIN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	return Config{
		Addr:   addr,
		Basic:  basic,
		TLS:    tlsMaterial,
		VKeys:  NewVKeyAdapter(deps.VKeys),
		Policy: NewPolicyAdapter(deps.Policy),
		Audit:  auditService,
	}, nil
}

// NewServerFromRuntime is the M01 integration entry point: it wires the real
// upstream services and starts with DefaultConfig. Call ListenAndServe on the
// returned server.
func NewServerFromRuntime(deps RuntimeDependencies) (*Server, error) {
	if deps.VKeys == nil {
		return nil, errors.New("admin runtime requires vkey service")
	}
	if deps.Policy == nil {
		return nil, errors.New("admin runtime requires config manager")
	}
	cfg, err := DefaultConfig(deps)
	if err != nil {
		return nil, err
	}
	return NewServer(cfg)
}
