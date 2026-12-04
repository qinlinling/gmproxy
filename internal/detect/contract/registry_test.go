package contract

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type testRule struct {
	name    string
	verdict Verdict
	delay   time.Duration
	panic   bool
}

func (r *testRule) Name() string { return r.name }

func (r *testRule) Detect(ctx context.Context, in *InspectInput) Verdict {
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return Verdict{Action: ActionAllow}
		}
	}
	if r.panic {
		panic("rule panic")
	}
	return r.verdict
}

func TestActionPolicyValidate(t *testing.T) {
	policy := DefaultActionPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("default policy invalid: %v", err)
	}
	policy.PII = "redact"
	if err := policy.Validate(); err == nil {
		t.Fatal("invalid action accepted")
	}
	if _, err := ParseAction("BLOCK"); err != nil {
		t.Fatalf("ParseAction BLOCK: %v", err)
	}
	if _, err := ParseAction("drop"); err == nil {
		t.Fatal("ParseAction drop accepted")
	}
}

func TestRegistryMergePrecedenceAndSafeDetail(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []Rule{
		&testRule{name: "review-rule", verdict: Verdict{Action: ActionReview, Flags: []string{"REVIEW"}, Confidence: 0.5, Detail: "raw prompt must not leak"}},
		&testRule{name: "mask-rule", verdict: Verdict{Action: ActionMask, Flags: []string{"PII_PHONE"}, Confidence: 0.8, Detail: "secret must not leak"}},
		&testRule{name: "block-rule", verdict: Verdict{Action: ActionBlock, Flags: []string{"PROMPT_INJECTION"}, Confidence: 0.99, Detail: "full output must not leak"}},
	} {
		if err := registry.Register(rule); err != nil {
			t.Fatal(err)
		}
	}
	got := registry.Detect(context.Background(), &InspectInput{Text: "sensitive"})
	if got.Action != ActionBlock {
		t.Fatalf("action = %q, want block", got.Action)
	}
	if got.Confidence != 0.99 {
		t.Fatalf("confidence = %v, want 0.99", got.Confidence)
	}
	wantFlags := "PII_PHONE,PROMPT_INJECTION,REVIEW"
	if strings.Join(got.Flags, ",") != wantFlags {
		t.Fatalf("flags = %q, want %q", got.Flags, wantFlags)
	}
	for _, forbidden := range []string{"raw prompt", "secret", "full output"} {
		if strings.Contains(got.Detail, forbidden) {
			t.Fatalf("detail leaked %q: %q", forbidden, got.Detail)
		}
	}
}

func TestRegistryTimeoutFailsClosed(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{
		Timeout:       2 * time.Millisecond,
		TimeoutAction: ActionBlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{
		name:    "slow-rule",
		verdict: Verdict{Action: ActionAllow},
		delay:   25 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got := registry.Detect(context.Background(), &InspectInput{Text: "bounded"})
	elapsed := time.Since(start)
	if got.Action != ActionBlock || !contains(got.Flags, FlagDetectTimeout) {
		t.Fatalf("timeout verdict = %#v", got)
	}
	if elapsed >= 20*time.Millisecond {
		t.Fatalf("timeout returned after %v", elapsed)
	}
}

func TestRegistryRecoversRulePanic(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{name: "panic-rule", panic: true}); err != nil {
		t.Fatal(err)
	}
	got := registry.Detect(context.Background(), &InspectInput{Text: "bounded"})
	if got.Action != ActionBlock || !contains(got.Flags, FlagDetectPanic) {
		t.Fatalf("panic verdict = %#v", got)
	}
}

func TestRegistryYAMLToggleMapping(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{RuleIDCard, RulePhone, RuleBankcard, RuleAKSK, RulePromptInjection, "custom"} {
		if err := registry.Register(&testRule{name: name, verdict: Verdict{Action: ActionAllow}}); err != nil {
			t.Fatal(err)
		}
	}
	err = registry.ApplyYAML(YAMLToggles{
		PIIPatterns:     []string{"ID_CARD", "bankcard", "aksK"},
		PromptInjection: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		RuleIDCard:          true,
		RulePhone:           false,
		RuleBankcard:        true,
		RuleAKSK:            true,
		RulePromptInjection: true,
		"custom":            true,
	} {
		if got := registry.Enabled(name); got != want {
			t.Fatalf("enabled(%s) = %v, want %v", name, got, want)
		}
	}
	err = registry.ApplyYAML(YAMLToggles{PIIPatterns: []string{"unknown"}})
	if !errors.Is(err, ErrUnknownRule) {
		t.Fatalf("unknown YAML rule error = %v", err)
	}
	err = registry.ApplyToggleMap(map[string]bool{"missing": true})
	if !errors.Is(err, ErrUnknownRule) {
		t.Fatalf("unknown toggle error = %v", err)
	}
}

func TestRegistryRejectsDuplicateAndNil(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	rule := &testRule{name: "same", verdict: Verdict{Action: ActionAllow}}
	if err := registry.Register(rule); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(rule); !errors.Is(err, ErrDuplicateRule) {
		t.Fatalf("duplicate error = %v", err)
	}
	if err := registry.Register(nil); !errors.Is(err, ErrNilRule) {
		t.Fatalf("nil error = %v", err)
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
