package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const policyV3 = `version: 3
upstreams:
  - name: mock-01
    endpoint: http://127.0.0.1:9001
    models: [fin-llm-70b, fin-llm-7b]
    timeout_ms: 30000
detection:
  l1_sync:
    pii_patterns: [idcard, phone, bankcard, aksk]
    prompt_injection: true
    max_input_bytes: 65536
    regex_timeout_ms: 5
  l2_async:
    entropy_check: true
    entropy_threshold: 4.5
    auto_fuse_on_inject: true
masking:
  prompt_preview_len: 80
  store_vault: false
audit:
  queue_size: 8192
  batch_size: 64
  flush_interval_ms: 200
  overflow: local_fallback
session:
  ttl_minutes: 30
  replay_window_sec: 300
  nonce_cache_max: 1000000
ratelimit:
  default_qps: 10
  burst: 20
`

func TestParseAndValidateFrozenExample(t *testing.T) {
	parsed, err := ParseAndValidate([]byte(policyV3))
	if err != nil {
		t.Fatalf("ParseAndValidate: %v", err)
	}
	if parsed.Version != 3 {
		t.Fatalf("version = %d, want 3", parsed.Version)
	}
	if parsed.Policy.Upstreams[0].Name != "mock-01" {
		t.Fatalf("upstream name = %q", parsed.Policy.Upstreams[0].Name)
	}
	if parsed.Policy.Detection.L2Async.EntropyThreshold != 4.5 {
		t.Fatalf("entropy threshold = %v", parsed.Policy.Detection.L2Async.EntropyThreshold)
	}
}

func TestParseRejectsUnknownAndDuplicateFields(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"unknown":   func(s string) string { return strings.Replace(s, "version: 3", "version: 3\nproduct_extra: true", 1) },
		"duplicate": func(s string) string { return strings.Replace(s, "version: 3", "version: 3\nversion: 3", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseAndValidate([]byte(mutate(policyV3)))
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("error = %v, want ErrPolicyInvalid", err)
			}
		})
	}
}

func TestValidationRejectsUnsafePrototypeValues(t *testing.T) {
	data := strings.Replace(policyV3, "store_vault: false", "store_vault: true", 1)
	_, err := ParseAndValidate([]byte(data))
	if !errors.Is(err, ErrPolicyInvalid) || !strings.Contains(err.Error(), "store_vault") {
		t.Fatalf("error = %v, want store_vault validation", err)
	}
}

func TestManagerAtomicUpdateAndConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(policyV3), 0o640); err != nil {
		t.Fatal(err)
	}
	manager := NewManager(path)
	if _, err := manager.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	next := strings.Replace(policyV3, "version: 3", "version: 4", 1)
	next = strings.Replace(next, "default_qps: 10", "default_qps: 25", 1)
	updated, err := manager.Update(context.Background(), 3, []byte(next))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Version != 4 || manager.Snapshot().Policy.RateLimit.DefaultQPS != 25 {
		t.Fatalf("snapshot = %+v", manager.Snapshot())
	}
	if _, err := manager.Update(context.Background(), 3, []byte(next)); !IsConflict(err) {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
}

func TestManagerInvalidUpdateKeepsOldSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(policyV3), 0o640); err != nil {
		t.Fatal(err)
	}
	manager := NewManager(path)
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	invalid := strings.Replace(policyV3, "version: 3", "version: 4", 1)
	invalid = strings.Replace(invalid, "regex_timeout_ms: 5", "regex_timeout_ms: 0", 1)
	if _, err := manager.Update(context.Background(), 3, []byte(invalid)); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("error = %v, want ErrPolicyInvalid", err)
	}
	snapshot := manager.Snapshot()
	if snapshot.Version != 3 || snapshot.Policy.Detection.L1Sync.RegexTimeoutMS != 5 {
		t.Fatalf("old snapshot changed: %+v", snapshot)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != policyV3 {
		t.Fatal("invalid update changed the persisted file")
	}
}

func TestWatchRejectsInvalidExternalEditWithoutRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(policyV3), 0o640); err != nil {
		t.Fatal(err)
	}
	manager := NewManager(path)
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.Watch(ctx, 5*time.Millisecond, func(err error) {
		select {
		case errCh <- err:
		default:
		}
	})
	invalid := strings.Replace(policyV3, "max_input_bytes: 65536", "max_input_bytes: 0", 1)
	if err := os.WriteFile(path, []byte(invalid), 0o640); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrPolicyInvalid) {
			t.Fatalf("watch error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("watch did not report invalid edit")
	}
	if manager.Snapshot().Version != 3 {
		t.Fatalf("snapshot changed after invalid edit")
	}
}
