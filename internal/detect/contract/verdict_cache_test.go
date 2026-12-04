package contract

import (
	"context"
	"reflect"
	"testing"
)

func cacheTestInput(text string) *InspectInput {
	return &InspectInput{
		TraceID:   "trc_cache_test",
		SessionID: "ses_cache_test",
		Messages:  []InspectMessage{{Role: "user", Content: text}},
	}
}

func TestVerdictCacheHitMatchesUncached(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Preparer: nil})
	if err != nil {
		t.Fatal(err)
	}
	rule := &cacheTestRule{name: "cache-test", verdict: Verdict{Action: ActionReview, Flags: []string{"CACHE_TEST"}, Confidence: 0.5}}
	if err := registry.Register(rule); err != nil {
		t.Fatal(err)
	}
	in := cacheTestInput("same prompt text")
	first := registry.Detect(context.Background(), in)
	second := registry.Detect(context.Background(), in)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("cached verdict mismatch:\nfirst=%#v\nsecond=%#v", first, second)
	}
	hits, misses, stores, size := registry.VerdictCacheStats()
	if hits == 0 || misses == 0 || stores != 1 || size != 1 {
		t.Fatalf("unexpected cache stats: hits=%d misses=%d stores=%d size=%d", hits, misses, stores, size)
	}
	// Mutating the returned verdict must not poison the cache.
	second.Flags[0] = "MUTATED"
	third := registry.Detect(context.Background(), in)
	if third.Flags[0] != "CACHE_TEST" {
		t.Fatalf("cache entry was mutated through returned verdict: %#v", third)
	}
}

func TestVerdictCacheInvalidatedOnRuleChange(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Preparer: nil})
	if err != nil {
		t.Fatal(err)
	}
	in := cacheTestInput("stable prompt")
	base := registry.Detect(context.Background(), in)
	if base.Action != ActionAllow {
		t.Fatalf("expected allow with no rules, got %#v", base)
	}
	if err := registry.Register(&cacheTestRule{name: "late-rule", verdict: Verdict{Action: ActionBlock, Flags: []string{"LATE"}}}); err != nil {
		t.Fatal(err)
	}
	after := registry.Detect(context.Background(), in)
	if after.Action != ActionBlock {
		t.Fatalf("registration must invalidate the verdict cache: %#v", after)
	}
	if err := registry.SetEnabled("late-rule", false); err != nil {
		t.Fatal(err)
	}
	disabled := registry.Detect(context.Background(), in)
	if disabled.Action != ActionAllow {
		t.Fatalf("disable must invalidate the verdict cache: %#v", disabled)
	}
}

func TestVerdictCacheIgnoresCanceledContext(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Preparer: nil})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(cacheCtxRule{}); err != nil {
		t.Fatal(err)
	}
	in := cacheTestInput("cancel probe")
	if got := registry.Detect(context.Background(), in); got.Action != ActionAllow {
		t.Fatalf("warmup verdict: %#v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := registry.Detect(ctx, in)
	if got.Action != registry.timeoutAction {
		t.Fatalf("canceled context must produce the timeout verdict even on a hit: %#v", got)
	}
	for _, flag := range got.Flags {
		if flag == FlagDetectTimeout {
			return
		}
	}
	t.Fatalf("canceled context verdict missing timeout flag: %#v", got)
}

func TestVerdictCacheDoesNotStoreLoadDependentVerdicts(t *testing.T) {
	registry, err := NewRegistry(RegistryConfig{Preparer: &cacheTimeoutPreparer{}, TimeoutAction: ActionBlock})
	if err != nil {
		t.Fatal(err)
	}
	in := cacheTestInput("timeout probe")
	got := registry.Detect(context.Background(), in)
	found := false
	for _, flag := range got.Flags {
		if flag == FlagDetectTimeout {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected timeout verdict, got %#v", got)
	}
	if _, _, stores, size := registry.VerdictCacheStats(); stores != 0 || size != 0 {
		t.Fatalf("timeout verdict must not be cached: stores=%d size=%d", stores, size)
	}
}

type cacheTestRule struct {
	name    string
	verdict Verdict
}

func (r *cacheTestRule) Name() string { return r.name }

func (r *cacheTestRule) Detect(context.Context, *InspectInput) Verdict { return r.verdict }

type cacheTimeoutPreparer struct{}

func (cacheTimeoutPreparer) Prepare(ctx context.Context, in *InspectInput) *InspectInput {
	<-ctx.Done()
	return in
}

// cacheCtxRule honors the detection deadline so a canceled parent context is
// observable even without a preparer.
type cacheCtxRule struct{}

func (cacheCtxRule) Name() string { return "ctx-rule" }

func (cacheCtxRule) Bounded() {}

func (cacheCtxRule) Detect(ctx context.Context, _ *InspectInput) Verdict {
	if ctx.Err() != nil {
		return Verdict{Action: ActionBlock, Flags: []string{FlagDetectTimeout}, Confidence: 1, Detail: "detection deadline exceeded"}
	}
	return Verdict{Action: ActionAllow}
}
