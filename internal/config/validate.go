package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

var (
	// ErrPolicyVersionConflict is returned when the supplied expected version is
	// not the currently active version or the target is not the next version.
	ErrPolicyVersionConflict = errors.New("POLICY_VERSION_CONFLICT")
	// ErrPolicyInvalid marks deterministic schema/validation failures.
	ErrPolicyInvalid = errors.New("POLICY_INVALID")
)

type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", ErrPolicyInvalid, strings.Join(e.Problems, "; "))
}

func (e *ValidationError) Unwrap() error { return ErrPolicyInvalid }

// ParseAndValidate parses policy YAML v1.0 and enforces constraints that are
// represented in schema/policy.schema.yaml and the frozen §3.1.3 semantics.
func ParseAndValidate(data []byte) (VersionedPolicy, error) {
	object, err := parseYAML(data)
	if err != nil {
		return VersionedPolicy{}, &ValidationError{Problems: []string{err.Error()}}
	}
	policy, err := decodePolicy(object)
	if err != nil {
		return VersionedPolicy{}, &ValidationError{Problems: []string{err.Error()}}
	}
	problems := validatePolicy(policy)
	if len(problems) > 0 {
		return VersionedPolicy{}, &ValidationError{Problems: problems}
	}
	raw := make([]byte, len(data))
	copy(raw, data)
	return VersionedPolicy{Version: policy.Version, Policy: policy, RawYAML: raw}, nil
}

func validatePolicy(policy Policy) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if policy.Version < 1 {
		add("version must be >= 1")
	}
	if len(policy.Upstreams) == 0 {
		add("upstreams must not be empty")
	}
	seenUpstream := make(map[string]bool)
	seenModel := make(map[string]bool)
	for i, upstream := range policy.Upstreams {
		prefix := fmt.Sprintf("upstreams[%d]", i)
		if strings.TrimSpace(upstream.Name) == "" {
			add("%s.name must not be empty", prefix)
		}
		if seenUpstream[upstream.Name] {
			add("%s.name %q is duplicated", prefix, upstream.Name)
		}
		seenUpstream[upstream.Name] = true
		parsed, err := url.ParseRequestURI(upstream.Endpoint)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			add("%s.endpoint must be an http(s) URL", prefix)
		}
		if len(upstream.Models) == 0 {
			add("%s.models must not be empty", prefix)
		}
		for j, model := range upstream.Models {
			if strings.TrimSpace(model) == "" {
				add("%s.models[%d] must not be empty", prefix, j)
			}
			if seenModel[model] {
				add("%s.models[%d] %q is duplicated across upstreams", prefix, j, model)
			}
			seenModel[model] = true
		}
		if upstream.TimeoutMS < 1 {
			add("%s.timeout_ms must be >= 1", prefix)
		}
	}
	l1 := policy.Detection.L1Sync
	for i, pattern := range l1.PIIPatterns {
		if strings.TrimSpace(pattern) == "" {
			add("detection.l1_sync.pii_patterns[%d] must not be empty", i)
		}
	}
	if l1.MaxInputBytes < 1 {
		add("detection.l1_sync.max_input_bytes must be >= 1")
	}
	if l1.RegexTimeoutMS < 1 {
		add("detection.l1_sync.regex_timeout_ms must be >= 1")
	}
	l2 := policy.Detection.L2Async
	if l2.EntropyThreshold < 0 {
		add("detection.l2_async.entropy_threshold must be >= 0")
	}
	if policy.Masking.PromptPreviewLen < 0 || policy.Masking.PromptPreviewLen > 80 {
		add("masking.prompt_preview_len must be between 0 and 80")
	}
	if policy.Masking.StoreVault {
		add("masking.store_vault must be false for the prototype")
	}
	if policy.Audit.QueueSize < 1 {
		add("audit.queue_size must be >= 1")
	}
	if policy.Audit.BatchSize < 1 {
		add("audit.batch_size must be >= 1")
	}
	if policy.Audit.FlushIntervalMS < 1 {
		add("audit.flush_interval_ms must be >= 1")
	}
	if policy.Audit.Overflow != "local_fallback" {
		add("audit.overflow must be local_fallback")
	}
	if policy.Session.TTLMinutes < 1 {
		add("session.ttl_minutes must be >= 1")
	}
	if policy.Session.ReplayWindowSec < 1 || policy.Session.ReplayWindowSec > 300 {
		add("session.replay_window_sec must be between 1 and 300")
	}
	if policy.Session.NonceCacheMax < 1 {
		add("session.nonce_cache_max must be >= 1")
	}
	if policy.RateLimit.DefaultQPS < 1 {
		add("ratelimit.default_qps must be >= 1")
	}
	if policy.RateLimit.Burst < 1 {
		add("ratelimit.burst must be >= 1")
	}
	return problems
}
