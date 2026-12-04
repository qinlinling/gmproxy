package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeployPolicyMatchesFrozenV1Schema(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "config", "policy.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read deploy policy: %v", err)
	}
	parsed, err := ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate deploy policy: %v", err)
	}
	if parsed.Version != 1 || parsed.Policy.Masking.StoreVault || parsed.Policy.Audit.Overflow != "local_fallback" {
		t.Fatalf("unsafe deploy policy: %+v", parsed.Policy)
	}
}
