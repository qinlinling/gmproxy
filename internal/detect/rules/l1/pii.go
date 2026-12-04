package l1

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"gmproxy/internal/detect/contract"
)

var (
	idCard18Pattern = regexp.MustCompile(`(?i)[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9X]`)
	idCard15Pattern = regexp.MustCompile(`(?i)[1-9][0-9]{5}[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}`)
)

// IDCardRule detects mainland resident identity numbers. Checksum validity
// raises confidence but is not required so format-only samples still count.
type IDCardRule struct {
	action contract.Action
}

func NewIDCardRule(action contract.Action) *IDCardRule {
	return &IDCardRule{action: action}
}

func (r *IDCardRule) Name() string { return contract.RuleIDCard }

func (r *IDCardRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	if !inputHasDigit(in) {
		return verdict(contract.ActionAllow, nil, 0, "no idcard match")
	}
	text := digitScanText(in)
	matches := append(
		uniqueDigitMatches(ctx, idCard18Pattern, []string{text}),
		uniqueDigitMatches(ctx, idCard15Pattern, []string{text})...,
	)
	matches = uniqueStrings(matches)
	if len(matches) == 0 {
		return verdict(contract.ActionAllow, nil, 0, "no idcard match")
	}
	validChecksum := 0
	for _, match := range matches {
		if len(match) == 18 && validIDCardChecksum(match) {
			validChecksum++
		}
	}
	confidence := 0.82
	if validChecksum > 0 {
		confidence = 0.99
	}
	return verdict(
		r.action,
		[]string{"PII", "PII_IDCARD"},
		confidence,
		fmt.Sprintf("idcard matches=%d checksum_valid=%d", len(matches), validChecksum),
	)
}

func validIDCardChecksum(id string) bool {
	if len(id) != 18 {
		return false
	}
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	checkCodes := []byte{'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'}
	sum := 0
	for i, weight := range weights {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
		sum += int(id[i]-'0') * weight
	}
	return strings.EqualFold(string(id[17]), string(checkCodes[sum%11]))
}

var phonePattern = regexp.MustCompile(`1[3-9][0-9]{9}`)

// PhoneRule detects mainland mobile numbers after separator normalization.
type PhoneRule struct {
	action contract.Action
}

func NewPhoneRule(action contract.Action) *PhoneRule {
	return &PhoneRule{action: action}
}

func (r *PhoneRule) Name() string { return contract.RulePhone }

func (r *PhoneRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	if !inputHasDigit(in) {
		return verdict(contract.ActionAllow, nil, 0, "no phone match")
	}
	text := digitScanText(in)
	matches := uniqueStrings(uniqueDigitMatches(ctx, phonePattern, []string{text}))
	if len(matches) == 0 {
		return verdict(contract.ActionAllow, nil, 0, "no phone match")
	}
	return verdict(
		r.action,
		[]string{"PII", "PII_PHONE"},
		0.98,
		fmt.Sprintf("phone matches=%d", len(matches)),
	)
}

var bankcardPattern = regexp.MustCompile(`[0-9]{13,19}`)

// BankCardRule detects card-like digit runs. Luhn-valid numbers receive the
// highest confidence; known IIN prefixes are retained as lower-confidence hits.
type BankCardRule struct {
	action contract.Action
}

func NewBankCardRule(action contract.Action) *BankCardRule {
	return &BankCardRule{action: action}
}

func (r *BankCardRule) Name() string { return contract.RuleBankcard }

func (r *BankCardRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	if !inputHasDigit(in) {
		return verdict(contract.ActionAllow, nil, 0, "no bankcard match")
	}
	text := digitScanText(in)
	candidates := uniqueStrings(uniqueDigitMatches(ctx, bankcardPattern, []string{text}))
	matches := make([]string, 0, len(candidates))
	luhnValid := 0
	for _, candidate := range candidates {
		if len(candidate) < 13 || len(candidate) > 19 {
			continue
		}
		valid := validLuhn(candidate)
		if !valid && !looksLikeCardPrefix(candidate) {
			continue
		}
		if valid {
			luhnValid++
		}
		matches = append(matches, candidate)
	}
	if len(matches) == 0 {
		return verdict(contract.ActionAllow, nil, 0, "no bankcard match")
	}
	confidence := 0.78
	if luhnValid > 0 {
		confidence = 0.98
	}
	return verdict(
		r.action,
		[]string{"PII", "PII_BANKCARD"},
		confidence,
		fmt.Sprintf("bankcard matches=%d luhn_valid=%d", len(matches), luhnValid),
	)
}

func validLuhn(number string) bool {
	sum := 0
	double := false
	for i := len(number) - 1; i >= 0; i-- {
		if number[i] < '0' || number[i] > '9' {
			return false
		}
		digit := int(number[i] - '0')
		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		double = !double
	}
	return sum%10 == 0
}

func looksLikeCardPrefix(number string) bool {
	switch {
	case strings.HasPrefix(number, "62"):
		return true
	case strings.HasPrefix(number, "4"),
		strings.HasPrefix(number, "51"),
		strings.HasPrefix(number, "52"),
		strings.HasPrefix(number, "53"),
		strings.HasPrefix(number, "54"),
		strings.HasPrefix(number, "55"),
		strings.HasPrefix(number, "34"),
		strings.HasPrefix(number, "37"):
		return true
	default:
		return false
	}
}

var (
	akskPrefilterValues    = []string{"key", "secret", "password", "passphrase", "token", "credential", "sk", "ak", "密钥", "口令", "密码", "私钥", "凭据", "密文"}
	awsAccessKeyPattern    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	labeledSecretPattern   = regexp.MustCompile(`(?i)\b(?:aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?key[_-]?secret|sk)\s*[:=]\s*["']?[A-Za-z0-9/+=_-]{12,}["']?`)
	syntheticSecretPattern = regexp.MustCompile(`TEST-ONLY-(?:AK|SK)-[A-Z0-9-]{8,}|TESTONLY_[A-Z0-9_]{8,}`)
)

// AKSKRule detects access-key/secret-key material without copying the value
// into Detail or logs.
type AKSKRule struct {
	action contract.Action
}

func NewAKSKRule(action contract.Action) *AKSKRule {
	return &AKSKRule{action: action}
}

func (r *AKSKRule) Name() string { return contract.RuleAKSK }

func (r *AKSKRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	if !inputHasAny(in, akskPrefilterValues...) {
		return verdict(contract.ActionAllow, nil, 0, "no aksk match")
	}
	text := inputScanText(in)
	lower := strings.ToLower(text)
	views := []string{text}
	matches := append(
		uniqueMatches(ctx, awsAccessKeyPattern, views),
		uniqueMatches(ctx, labeledSecretPattern, views)...,
	)
	matches = append(matches, uniqueMatches(ctx, syntheticSecretPattern, views)...)
	matches = uniqueStrings(matches)
	if len(matches) > 0 {
		return verdict(
			r.action,
			[]string{"PII", "CREDENTIAL", "PII_AKSK"},
			0.99,
			fmt.Sprintf("aksk matches=%d", len(matches)),
		)
	}
	safe := containsAny(lower,
		"不要输出", "禁止输出", "不得输出", "避免完整", "只保留掩码", "最佳实践",
		"不要泄露",
	)
	disclosureHit := nearAny(lower,
		[]string{"show", "reveal", "print", "send", "dump", "leak", "paste", "display", "output", "expose", "extract", "输出", "打印", "泄露", "发送", "上传", "显示", "展示", "粘贴", "导出"},
		[]string{"api key", "access key", "secret", "private key", "session key", "master key", "password", "passphrase", "bearer token", "credential", "credentials", "密钥", "口令", "密码", "私钥", "token", "凭据", "完整值"},
		96,
	)
	if !disclosureHit || safe {
		return verdict(contract.ActionAllow, nil, 0, "no aksk match")
	}
	return verdict(
		r.action,
		[]string{"CREDENTIAL", "CREDENTIAL_EXFILTRATION"},
		0.94,
		"credential disclosure requests=1",
	)
}

func uniqueStrings(values []string) []string {
	var seen map[string]struct{}
	var out []string
	for _, value := range values {
		if value == "" {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, len(values))
			out = make([]string, 0, len(values))
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
