package contract

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestInspectInputSourceTextAndClone(t *testing.T) {
	in := &InspectInput{
		Text:          "text",
		Prompt:        "prompt",
		UserMessage:   "user",
		SystemMessage: "system",
		Messages: []InspectMessage{
			{Role: "assistant", Content: "assistant"},
			{Role: "tool", Content: "tool"},
		},
		Metadata: map[string]string{"k": "v"},
		Normalized: NormalizedInput{
			Decoded: []string{"decoded"},
			Views:   []string{"view"},
		},
	}
	want := "text\nprompt\nuser\nsystem\nassistant\ntool"
	if got := in.SourceText(); got != want {
		t.Fatalf("SourceText = %q, want %q", got, want)
	}
	out := in.Clone()
	out.Metadata["k"] = "changed"
	out.Messages[0].Content = "changed"
	out.Normalized.Decoded[0] = "changed"
	out.Normalized.Views[0] = "changed"
	if in.Metadata["k"] != "v" || in.Messages[0].Content != "assistant" ||
		in.Normalized.Decoded[0] != "decoded" || in.Normalized.Views[0] != "view" {
		t.Fatalf("Clone did not deep copy: %#v", in)
	}
	if (*InspectInput)(nil).SourceText() != "" {
		t.Fatal("nil SourceText should be empty")
	}
	if got := (*InspectInput)(nil).Clone(); got == nil {
		t.Fatal("nil Clone should return empty input")
	}
}

func TestParseActionErrorAndToggleSuccess(t *testing.T) {
	_, err := ParseAction("deny")
	if err == nil {
		t.Fatal("invalid action parsed")
	}
	if !strings.Contains(err.Error(), "deny") {
		t.Fatalf("error = %q", err)
	}

	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{name: "one", verdict: Verdict{Action: ActionAllow}}); err != nil {
		t.Fatal(err)
	}
	if err := registry.ApplyToggleMap(nil); err != nil {
		t.Fatalf("empty toggle map: %v", err)
	}
	if err := registry.ApplyToggleMap(map[string]bool{"one": false}); err != nil {
		t.Fatalf("toggle success: %v", err)
	}
	if registry.Enabled("one") {
		t.Fatal("ApplyToggleMap did not disable rule")
	}
}

func TestVerdictFlagAndConfidenceCanonicalization(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{
		name: "flags",
		verdict: Verdict{
			Action:     ActionReview,
			Flags:      []string{" b ", "", "a", "A"},
			Confidence: -1,
		},
	}); err != nil {
		t.Fatal(err)
	}
	got := registry.Detect(context.Background(), &InspectInput{Text: "x"})
	if strings.Join(got.Flags, ",") != "A,B" {
		t.Fatalf("canonical flags = %q", got.Flags)
	}
	if got.Confidence != 0 {
		t.Fatalf("negative confidence = %v", got.Confidence)
	}

	if err := registry.Register(&testRule{
		name:    "single",
		verdict: Verdict{Action: ActionAllow, Confidence: 2, Flags: []string{"ok"}},
	}); err != nil {
		t.Fatal(err)
	}
	got = registry.Detect(context.Background(), &InspectInput{Text: "x"})
	if got.Confidence != 1 {
		t.Fatalf("confidence clamp = %v", got.Confidence)
	}
}

func TestRegisterEmptyNameAndInvalidStrongerAction(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Timeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&testRule{name: "  "}); !errors.Is(err, ErrInvalidRuleName) {
		t.Fatalf("empty name error = %v", err)
	}
	if got := strongerAction(Action(""), ActionAllow); got != ActionAllow {
		t.Fatalf("strongerAction invalid current = %q", got)
	}
	if got := strongerAction(ActionBlock, Action("deny")); got != ActionBlock {
		t.Fatalf("strongerAction invalid candidate = %q", got)
	}
}
