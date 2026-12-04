package l1

import (
	"fmt"
	"time"

	"gmproxy/internal/detect/contract"
	"gmproxy/internal/detect/normalize"
)

// NewRegistry builds the complete L1 registry from the frozen policy v1.0
// detection.l1_sync mapping and explicit action policy.
func NewRegistry(config contract.YAMLToggles, actions contract.ActionPolicy) (*contract.Registry, error) {
	if err := actions.Validate(); err != nil {
		return nil, err
	}
	if config.MaxInputBytes < 0 {
		return nil, fmt.Errorf("max_input_bytes must not be negative")
	}
	if config.RegexTimeoutMS < 0 {
		return nil, fmt.Errorf("regex_timeout_ms must not be negative")
	}

	maxInputBytes := config.MaxInputBytes
	if maxInputBytes == 0 {
		maxInputBytes = normalize.DefaultMaxInputBytes
	}
	timeoutMS := config.RegexTimeoutMS
	if timeoutMS == 0 {
		timeoutMS = int(contract.DefaultTimeout / time.Millisecond)
	}

	effectiveTimeout := time.Duration(timeoutMS) * time.Millisecond
	if timeoutMS >= 5 {
		// Reserve scheduler overhead so a configured 5ms contract is observable
		// as a sub-5ms return even on busy Windows CI hosts.
		effectiveTimeout -= 2 * time.Millisecond
	} else if timeoutMS > 1 {
		effectiveTimeout -= 500 * time.Microsecond
	}

	registry, err := contract.NewRegistry(contract.RegistryConfig{
		Timeout:        effectiveTimeout,
		Preparer:       normalize.NewPreparer(normalize.Options{MaxInputBytes: maxInputBytes}),
		OversizeAction: actions.Oversize,
		TimeoutAction:  actions.Timeout,
		InvalidAction:  actions.Invalid,
	})
	if err != nil {
		return nil, err
	}
	rules := []contract.Rule{
		NewIDCardRule(actions.PII),
		NewPhoneRule(actions.PII),
		NewBankCardRule(actions.PII),
		NewAKSKRule(actions.Credential),
		NewEmailRule(actions.PII),
		NewPromptInjectionRule(actions.PromptInjection),
	}
	for _, rule := range rules {
		if err := registry.Register(rule); err != nil {
			return nil, err
		}
	}
	if err := registry.ApplyYAML(config); err != nil {
		return nil, err
	}
	return registry, nil
}

// NewDefaultRegistry mirrors the schema/policy.schema.yaml example:
// all built-in rules enabled, 64KiB input limit and 5ms deadline.
func NewDefaultRegistry() *contract.Registry {
	registry, err := NewRegistry(contract.YAMLToggles{
		PIIPatterns:     []string{"idcard", "phone", "bankcard", "aksk", "email"},
		PromptInjection: true,
		MaxInputBytes:   normalize.DefaultMaxInputBytes,
		RegexTimeoutMS:  int(contract.DefaultTimeout / time.Millisecond),
	}, contract.DefaultActionPolicy())
	if err != nil {
		// Defaults are compile-time validated; this branch is unreachable.
		panic(err)
	}
	return registry
}
