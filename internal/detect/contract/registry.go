package contract

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultTimeout is the default synchronous L1 budget from policy v1.0.
	DefaultTimeout = 5 * time.Millisecond

	FlagInputTruncated   = "INPUT_TRUNCATED"
	FlagDetectTimeout    = "DETECT_TIMEOUT"
	FlagDetectPanic      = "DETECT_PANIC"
	FlagInvalidInput     = "INVALID_INPUT"
	FlagInvalidVerdict   = "INVALID_VERDICT"
	FlagNormalizationErr = "NORMALIZATION_ERROR"
)

var (
	ErrNilRule         = errors.New("detect rule must not be nil")
	ErrDuplicateRule   = errors.New("detect rule already registered")
	ErrUnknownRule     = errors.New("detect rule is not registered")
	ErrInvalidRuleName = errors.New("detect rule name must not be empty")
)

// RegistryConfig configures the bounded synchronous rule runner.
type RegistryConfig struct {
	Timeout        time.Duration
	Preparer       InputPreparer
	OversizeAction Action
	TimeoutAction  Action
	InvalidAction  Action
}

type registeredRule struct {
	rule    Rule
	enabled bool
}

type ruleSetSnapshot struct {
	bounded []registeredRule
	pending []registeredRule
}

// Registry runs enabled rules under a total L1 deadline and merges verdicts.
// It is safe for policy hot reload and concurrent Detect calls.
type Registry struct {
	mu             sync.RWMutex
	rules          []registeredRule
	byName         map[string]int
	snapshot       atomic.Pointer[ruleSetSnapshot]
	timeout        time.Duration
	preparer       InputPreparer
	oversizeAction Action
	timeoutAction  Action
	invalidAction  Action
	verdicts       *verdictCache
}

// NewRegistry creates an empty bounded registry.
func NewRegistry(config RegistryConfig) (*Registry, error) {
	timeout := config.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return nil, errors.New("detect timeout must be positive")
	}
	oversize := config.OversizeAction
	if oversize == "" {
		oversize = ActionReview
	}
	timeoutAction := config.TimeoutAction
	if timeoutAction == "" {
		timeoutAction = ActionBlock
	}
	invalid := config.InvalidAction
	if invalid == "" {
		invalid = ActionBlock
	}
	for name, action := range map[string]Action{
		"oversize": oversize,
		"timeout":  timeoutAction,
		"invalid":  invalid,
	} {
		if !action.Valid() {
			return nil, fmt.Errorf("invalid %s action %q", name, action)
		}
	}
	registry := &Registry{
		byName:         make(map[string]int),
		timeout:        timeout,
		preparer:       config.Preparer,
		oversizeAction: oversize,
		timeoutAction:  timeoutAction,
		invalidAction:  invalid,
		verdicts:       newVerdictCache(),
	}
	registry.snapshot.Store(registry.buildSnapshotLocked())
	return registry, nil
}

func (r *Registry) buildSnapshotLocked() *ruleSetSnapshot {
	out := &ruleSetSnapshot{
		bounded: make([]registeredRule, 0, len(r.rules)),
		pending: make([]registeredRule, 0, len(r.rules)),
	}
	for _, item := range r.rules {
		if !item.enabled {
			continue
		}
		if _, bounded := item.rule.(BoundedRule); bounded {
			out.bounded = append(out.bounded, item)
		} else {
			out.pending = append(out.pending, item)
		}
	}
	return out
}

func (r *Registry) refreshSnapshotLocked() {
	r.snapshot.Store(r.buildSnapshotLocked())
	// Any rule-set or policy change invalidates cached verdicts as a whole so
	// a stored verdict can never outlive the configuration that produced it.
	r.verdicts.invalidate()
}

// Register adds a rule in enabled state. Registration order is preserved.
func (r *Registry) Register(rule Rule) error {
	if rule == nil {
		return ErrNilRule
	}
	name := strings.TrimSpace(rule.Name())
	if name == "" {
		return ErrInvalidRuleName
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[name]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateRule, name)
	}
	r.byName[name] = len(r.rules)
	r.rules = append(r.rules, registeredRule{rule: rule, enabled: true})
	r.refreshSnapshotLocked()
	return nil
}

// SetEnabled changes one rule's YAML/runtime toggle.
func (r *Registry) SetEnabled(name string, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	index, ok := r.byName[strings.TrimSpace(name)]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownRule, name)
	}
	r.rules[index].enabled = enabled
	r.refreshSnapshotLocked()
	return nil
}

// Enabled reports whether a registered rule is enabled.
func (r *Registry) Enabled(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	index, ok := r.byName[strings.TrimSpace(name)]
	return ok && r.rules[index].enabled
}

// RuleNames returns registered names in registration order.
func (r *Registry) RuleNames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.rules))
	for _, item := range r.rules {
		names = append(names, item.rule.Name())
	}
	return names
}

// ApplyToggleMap applies explicit enable/disable values. Unknown names are
// rejected so policy typos cannot silently disable security checks.
func (r *Registry) ApplyToggleMap(toggles map[string]bool) error {
	if len(toggles) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range toggles {
		if _, ok := r.byName[strings.TrimSpace(name)]; !ok {
			return fmt.Errorf("%w: %s", ErrUnknownRule, name)
		}
	}
	for name, enabled := range toggles {
		r.rules[r.byName[strings.TrimSpace(name)]].enabled = enabled
	}
	r.refreshSnapshotLocked()
	return nil
}

// YAMLToggles is the policy v1.0 detection.l1_sync enable/disable mapping.
// MaxInputBytes and RegexTimeoutMS are carried so one adapter can feed both
// normalization and timeout settings without changing the frozen schema.
type YAMLToggles struct {
	PIIPatterns     []string `json:"pii_patterns" yaml:"pii_patterns"`
	PromptInjection bool     `json:"prompt_injection" yaml:"prompt_injection"`
	MaxInputBytes   int      `json:"max_input_bytes" yaml:"max_input_bytes"`
	RegexTimeoutMS  int      `json:"regex_timeout_ms" yaml:"regex_timeout_ms"`
}

// Canonical built-in rule names.
const (
	RuleIDCard          = "idcard"
	RulePhone           = "phone"
	RuleBankcard        = "bankcard"
	RuleAKSK            = "aksk"
	RuleEmail           = "email"
	RulePromptInjection = "prompt-injection"
)

// CanonicalRuleName maps schema spellings such as aksK, bank_card and
// prompt_injection to stable registry names.
func CanonicalRuleName(raw string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	key = strings.NewReplacer(
		"_", "",
		"-", "",
		"/", "",
		" ", "",
	).Replace(key)
	switch key {
	case "idcard", "residentid", "nationalid", "身份证", "身份id":
		return RuleIDCard, nil
	case "phone", "mobile", "mobilephone", "phonenumber", "手机号", "电话":
		return RulePhone, nil
	case "bankcard", "bankaccount", "cardnumber", "银行卡", "卡号":
		return RuleBankcard, nil
	case "aksk", "akskcredential", "accesskey", "secretkey", "credential", "密钥":
		return RuleAKSK, nil
	case "email", "emailaddress", "mailbox", "邮箱", "电子邮箱":
		return RuleEmail, nil
	case "promptinjection", "injection", "promptattack", "提示注入":
		return RulePromptInjection, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownRule, raw)
	}
}

// ApplyYAML maps the frozen YAML fields to built-in rule toggles. Other custom
// rules remain unchanged and can be controlled with ApplyToggleMap/SetEnabled.
func (r *Registry) ApplyYAML(config YAMLToggles) error {
	enabled := map[string]bool{
		RuleIDCard:          false,
		RulePhone:           false,
		RuleBankcard:        false,
		RuleAKSK:            false,
		RuleEmail:           false,
		RulePromptInjection: config.PromptInjection,
	}
	for _, raw := range config.PIIPatterns {
		name, err := CanonicalRuleName(raw)
		if err != nil {
			return err
		}
		if name == RulePromptInjection {
			return fmt.Errorf("%w: prompt injection is controlled by prompt_injection", ErrUnknownRule)
		}
		enabled[name] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, state := range enabled {
		index, ok := r.byName[name]
		if ok {
			r.rules[index].enabled = state
		}
	}
	r.refreshSnapshotLocked()
	return nil
}

type indexedVerdict struct {
	index   int
	name    string
	verdict Verdict
	panic   bool
}

// Detect applies bounded normalization, runs enabled rules concurrently under
// one deadline and returns a deterministic, non-sensitive aggregate verdict.
// Detect runs the enabled rule set under the L1 deadline. For an unchanged
// rule set the verdict is a deterministic function of the inspectable source
// text, so deterministic outcomes are memoized in a bounded cache keyed by
// that exact text. Load-dependent outcomes (deadline, panic, normalization
// failure) are never cached. The cache is invalidated on every rule-set or
// policy change.
func (r *Registry) Detect(parent context.Context, in *InspectInput) Verdict {
	if in == nil {
		return Verdict{
			Action:     r.invalidAction,
			Flags:      []string{FlagInvalidInput},
			Confidence: 1,
			Detail:     "input is nil",
		}
	}
	key := in.SourceText()
	// An already-canceled parent means the L1 budget is exhausted: the
	// uncached path returns the timeout verdict, and the cache must not
	// mask that contract.
	if parent != nil && parent.Err() == nil {
		if cached, ok := r.verdicts.lookup(key); ok {
			return cached
		}
	}
	verdict := r.detectUncached(parent, in)
	if cacheableVerdict(verdict) {
		r.verdicts.store(key, verdict)
	}
	return verdict
}

// VerdictCacheStats exposes hit/miss/size counters for observability and
// tests. It does not change detection semantics.
func (r *Registry) VerdictCacheStats() (hits, misses, stores, size uint64) {
	return r.verdicts.stats()
}

func (r *Registry) detectUncached(parent context.Context, in *InspectInput) Verdict {
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()

	prepared := in
	if r.preparer != nil {
		if _, bounded := r.preparer.(BoundedInputPreparer); bounded {
			prepared = r.preparer.Prepare(ctx, in)
		} else {
			preparedCh := make(chan *InspectInput, 1)
			go func() {
				preparedCh <- r.preparer.Prepare(ctx, in)
			}()
			select {
			case candidate := <-preparedCh:
				prepared = candidate
			case <-ctx.Done():
				return Verdict{
					Action:     r.timeoutAction,
					Flags:      []string{FlagDetectTimeout},
					Confidence: 1,
					Detail:     "normalization deadline exceeded",
				}
			}
		}
	}
	if prepared == nil {
		return Verdict{
			Action:     r.invalidAction,
			Flags:      []string{FlagNormalizationErr},
			Confidence: 1,
			Detail:     "normalization returned nil",
		}
	}

	aggregate := Verdict{Action: ActionAllow}
	if prepared.Normalized.Truncated {
		aggregate.Action = strongerAction(aggregate.Action, r.oversizeAction)
		aggregate.Flags = append(aggregate.Flags, FlagInputTruncated)
		aggregate.Confidence = 1
	}

	snapshot := r.snapshot.Load()
	if len(snapshot.bounded) == 0 && len(snapshot.pending) == 0 {
		return finishVerdict(aggregate)
	}

	pendingRules := snapshot.pending
	for _, item := range snapshot.bounded {
		result, panicked := runRule(ctx, item.rule, prepared)
		if panicked {
			aggregate.Action = strongerAction(aggregate.Action, r.invalidAction)
			aggregate.Flags = append(aggregate.Flags, FlagDetectPanic)
			aggregate.Confidence = 1
			continue
		}
		mergeVerdict(&aggregate, result)
	}
	if len(pendingRules) == 0 {
		return finishVerdict(aggregate)
	}

	results := make(chan indexedVerdict, len(pendingRules))
	for index, item := range pendingRules {
		go func(index int, item registeredRule) {
			result, panicked := runRule(ctx, item.rule, prepared)
			results <- indexedVerdict{index: index, name: item.rule.Name(), verdict: result, panic: panicked}
		}(index, item)
	}

	pending := len(pendingRules)
	for pending > 0 {
		if ctx.Err() != nil {
			aggregate.Action = strongerAction(aggregate.Action, r.timeoutAction)
			aggregate.Flags = append(aggregate.Flags, FlagDetectTimeout)
			aggregate.Confidence = 1
			break
		}
		select {
		case result := <-results:
			pending--
			if result.panic {
				aggregate.Action = strongerAction(aggregate.Action, r.invalidAction)
				aggregate.Flags = append(aggregate.Flags, FlagDetectPanic)
				aggregate.Confidence = 1
			} else {
				mergeVerdict(&aggregate, result.verdict)
			}
		case <-ctx.Done():
			aggregate.Action = strongerAction(aggregate.Action, r.timeoutAction)
			aggregate.Flags = append(aggregate.Flags, FlagDetectTimeout)
			aggregate.Confidence = 1
			pending = 0
		}
	}
	return finishVerdict(aggregate)
}

func runRule(ctx context.Context, rule Rule, in *InspectInput) (result Verdict, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	result = rule.Detect(ctx, in)
	return result, false
}

func mergeVerdict(dst *Verdict, src Verdict) {
	if !src.Action.Valid() {
		dst.Action = strongerAction(dst.Action, ActionBlock)
		dst.Flags = append(dst.Flags, FlagInvalidVerdict)
		dst.Confidence = 1
		return
	}
	dst.Action = strongerAction(dst.Action, src.Action)
	dst.Flags = append(dst.Flags, src.Flags...)
	if !math.IsNaN(src.Confidence) && !math.IsInf(src.Confidence, 0) {
		if src.Confidence > dst.Confidence {
			dst.Confidence = src.Confidence
		}
	}
}

func finishVerdict(in Verdict) Verdict {
	in.Flags = canonicalFlags(in.Flags)
	if in.Confidence < 0 {
		in.Confidence = 0
	}
	if in.Confidence > 1 {
		in.Confidence = 1
	}
	switch len(in.Flags) {
	case 0:
		in.Detail = "no L1 rule matched"
	case 1:
		in.Detail = "matched: " + in.Flags[0]
	default:
		in.Detail = "matched: " + strings.Join(in.Flags, ",")
	}
	return in
}

func canonicalFlags(flags []string) []string {
	if len(flags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(flags))
	unique := make([]string, 0, len(flags))
	for _, flag := range flags {
		flag = strings.ToUpper(strings.TrimSpace(flag))
		if flag == "" {
			continue
		}
		if _, exists := seen[flag]; exists {
			continue
		}
		seen[flag] = struct{}{}
		unique = append(unique, flag)
	}
	sort.Strings(unique)
	return unique
}

func strongerAction(current, candidate Action) Action {
	rank := func(action Action) int {
		switch action {
		case ActionAllow:
			return 0
		case ActionReview:
			return 1
		case ActionMask:
			return 2
		case ActionBlock:
			return 3
		default:
			return -1
		}
	}
	if !current.Valid() {
		return candidate
	}
	if candidate.Valid() && rank(candidate) > rank(current) {
		return candidate
	}
	return current
}
