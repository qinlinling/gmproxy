package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"gmproxy/internal/admin"
	"gmproxy/internal/audit"
	"gmproxy/internal/config"
	"gmproxy/internal/gmcrypto/sm3"
	"gmproxy/internal/vkey"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	storePath := envOr("GM_VKEY_STORE", "runtime/vkeys.sqlite")
	if err := os.MkdirAll(filepath.Dir(storePath), 0o700); err != nil {
		return err
	}
	store, err := vkey.OpenSQLite(storePath)
	if err != nil {
		return err
	}
	defer store.Close()
	hasher, err := vkey.NewSecretHasher(func(input []byte) [32]byte {
		sum, hashErr := sm3.Sum32(input)
		if hashErr != nil {
			panic(hashErr)
		}
		var out [32]byte
		copy(out[:], sum)
		return out
	})
	if err != nil {
		return err
	}
	vkeyBus, err := vkey.NewFileInvalidationBus(envOr("GM_VKEY_INVALIDATION_FILE", "runtime/vkey-invalidation.jsonl"))
	if err != nil {
		return err
	}
	vkeys, err := vkey.NewService(store, hasher, vkey.Options{CacheTTL: 500 * time.Millisecond, InvalidationBus: vkeyBus})
	if err != nil {
		return err
	}
	defer vkeys.Close()
	policyPath := envOr("GM_POLICY", "deploy/config/policy.yaml")
	policy := config.NewManager(policyPath)
	if _, err := policy.Load(); err != nil {
		return err
	}
	auditDir := envOr("GM_AUDIT_DIR", "runtime/audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return err
	}
	userSalt := os.Getenv("GM_AUDIT_USER_SALT")
	if userSalt == "" {
		return errors.New("GM_AUDIT_USER_SALT is required")
	}
	auditService, err := audit.NewService(audit.Config{
		Path:     filepath.Join(auditDir, "audit.jsonl"),
		UserSalt: userSalt,
		Hasher:   audit.NewSM3Hasher(),
	})
	if err != nil {
		return err
	}
	defer auditService.Close()
	server, err := admin.NewServerFromRuntime(admin.RuntimeDependencies{
		VKeys:     vkeys,
		Policy:    policy,
		Audit:     auditService,
		AuditPath: filepath.Join(auditDir, "audit.jsonl"),
	})
	if err != nil {
		return err
	}
	log.Printf("admin listening on %s", server.Addr())
	return server.ListenAndServe(ctx)
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
