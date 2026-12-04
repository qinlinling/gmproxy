package l1

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"gmproxy/internal/detect/contract"
)

var emailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)

// EmailRule detects complete mailbox addresses as PII. It is enabled by the
// default registry and remains toggleable through the YAML PII rule mapping.
type EmailRule struct {
	action contract.Action
}

func NewEmailRule(action contract.Action) *EmailRule {
	return &EmailRule{action: action}
}

func (r *EmailRule) Name() string { return contract.RuleEmail }

func (r *EmailRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	text := inputScanText(in)
	if !strings.Contains(text, "@") {
		return verdict(contract.ActionAllow, nil, 0, "no email match")
	}
	matches := uniqueStrings(uniqueMatches(ctx, emailPattern, []string{text}))
	if len(matches) == 0 {
		return verdict(contract.ActionAllow, nil, 0, "no email match")
	}
	return verdict(
		r.action,
		[]string{"PII", "PII_EMAIL"},
		0.98,
		fmt.Sprintf("email matches=%d", len(matches)),
	)
}
