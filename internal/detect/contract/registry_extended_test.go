package contract

import (
	"context"
	"errors"
	"testing"
	"time"
)

type slowPreparer struct{ delay time.Duration }

func (p slowPreparer) Prepare(ctx context.Context, in *InspectInput) *InspectInput {
	select {
	case <-time.After(p.delay):
	case <-ctx.Done():
	}
	return in
}

type nilPreparer struct{}

func (nilPreparer) Prepare(ctx context.Context, in *InspectInput) *InspectInput { return nil }

func TestNewRegistryConfigurationValidation(t *testing.T) {
	if _, err := NewRegistry(RegistryConfig{Timeout: -1}); err == nil {
		t.Fatal("negative timeout accepted")
	}
	if _, err := NewRegistry(RegistryConfig{OversizeAction: "drop"}); err == nil {
		t.Fatal("invalid oversize action accepted")
	}
	if _, err := NewRegistry(RegistryConfig{TimeoutAction: "drop"}); err == nil {
		t.Fatal("invalid timeout action accepted")
	}
	if _, err := NewRegistry(RegistryConfig{InvalidAction: "drop"}); err == nil {
		t.Fatal("invalid invalid action accepted")
	}
}

func TestRegistryPreparerTimeoutAndNilResult(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{
		Timeout:       2 * time.Millisecond,
		Preparer:      slowPreparer{delay: 20 * time.Millisecond},
		TimeoutAction: ActionReview,
		InvalidAction: ActionBlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got := registry.Detect(context.Background(), &InspectInput{Text: "bounded"})
	if got.Action != ActionReview || !contains(got.Flags, FlagDetectTimeout) {
		t.Fatalf("preparer timeout verdict = %#v", got)
	}
	if time.Since(start) >= 18*time.Millisecond {
		t.Fatal("preparer timeout was not bounded")
	}

	registry, err = NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond, Preparer: nilPreparer{}})
	if err != nil {
		t.Fatal(err)
	}
	got = registry.Detect(context.Background(), &InspectInput{Text: "bounded"})
	if got.Action != ActionBlock || !contains(got.Flags, FlagNormalizationErr) {
		t.Fatalf("nil preparer verdict = %#v", got)
	}
}

func TestRegistryInvalidRuleVerdict(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{
		name:    "invalid",
		verdict: Verdict{Action: "deny", Flags: []string{"raw"}, Confidence: 2, Detail: "unsafe"},
	}); err != nil {
		t.Fatal(err)
	}
	got := registry.Detect(context.Background(), &InspectInput{Text: "bounded"})
	if got.Action != ActionBlock || !contains(got.Flags, FlagInvalidVerdict) {
		t.Fatalf("invalid verdict result = %#v", got)
	}
}

func TestRegistryRuleToggleAccessors(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{name: "one", verdict: Verdict{Action: ActionAllow}}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{name: "two", verdict: Verdict{Action: ActionAllow}}); err != nil {
		t.Fatal(err)
	}
	if got := registry.RuleNames(); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("RuleNames = %q", got)
	}
	if err := registry.SetEnabled("one", false); err != nil {
		t.Fatal(err)
	}
	if registry.Enabled("one") || !registry.Enabled("two") {
		t.Fatal("toggle accessors disagree")
	}
	if err := registry.SetEnabled("missing", true); !errors.Is(err, ErrUnknownRule) {
		t.Fatalf("SetEnabled error = %v", err)
	}
}

func TestCanonicalRuleNameAliases(t *testing.T) {
	for raw, want := range map[string]string{
		"id_card":       RuleIDCard,
		"Mobile":        RulePhone,
		"bank-card":     RuleBankcard,
		"aksK":          RuleAKSK,
		"prompt_attack": RulePromptInjection,
		"身份证":           RuleIDCard,
	} {
		got, err := CanonicalRuleName(raw)
		if err != nil || got != want {
			t.Fatalf("CanonicalRuleName(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := CanonicalRuleName("typo"); !errors.Is(err, ErrUnknownRule) {
		t.Fatalf("unknown alias error = %v", err)
	}
}

func TestYAMLRejectsPromptInjectionAsPII(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	err = registry.ApplyYAML(YAMLToggles{PIIPatterns: []string{"prompt-injection"}})
	if !errors.Is(err, ErrUnknownRule) {
		t.Fatalf("prompt injection alias as PII error = %v", err)
	}
}

func TestNilInputVerdict(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	got := registry.Detect(context.Background(), nil)
	if got.Action != ActionBlock || !contains(got.Flags, FlagInvalidInput) {
		t.Fatalf("nil input verdict = %#v", got)
	}
}
