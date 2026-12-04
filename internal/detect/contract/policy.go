package contract

import "fmt"

// ActionPolicy assigns policy actions to L1 finding classes. The schema v1.0
// does not expose these fields yet, so integrations pass them explicitly and
// keep schema semantics unchanged.
type ActionPolicy struct {
	PII             Action
	Credential      Action
	PromptInjection Action
	Oversize        Action
	Timeout         Action
	Invalid         Action
}

// DefaultActionPolicy implements the current safe prototype defaults:
// PII is blocked by default (mask remains configurable), prompt injection is blocked, over-limit input is reviewed,
// and detector failures fail closed with a block.
func DefaultActionPolicy() ActionPolicy {
	return ActionPolicy{
		PII:             ActionBlock,
		Credential:      ActionBlock,
		PromptInjection: ActionBlock,
		Oversize:        ActionReview,
		Timeout:         ActionBlock,
		Invalid:         ActionBlock,
	}
}

// Validate rejects missing or unknown action mappings.
func (p ActionPolicy) Validate() error {
	for name, action := range map[string]Action{
		"pii":              p.PII,
		"credential":       p.Credential,
		"prompt_injection": p.PromptInjection,
		"oversize":         p.Oversize,
		"timeout":          p.Timeout,
		"invalid":          p.Invalid,
	} {
		if !action.Valid() {
			return fmt.Errorf("invalid %s action %q", name, action)
		}
	}
	return nil
}
