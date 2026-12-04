package l1

import (
	"context"
	"testing"

	"gmproxy/internal/detect/contract"
)

func TestPIIMaskActionRemainsAvailable(t *testing.T) {
	policy := contract.DefaultActionPolicy()
	policy.PII = contract.ActionMask
	policy.Credential = contract.ActionBlock
	registry, err := NewRegistry(contract.YAMLToggles{
		PIIPatterns:    []string{"phone"},
		MaxInputBytes:  64 * 1024,
		RegexTimeoutMS: 5,
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	got := registry.Detect(context.Background(), &contract.InspectInput{Text: "联系电话 138-0013-8000"})
	assertHit(t, got, contract.ActionMask, "PII_PHONE")
}
