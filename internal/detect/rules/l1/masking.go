package l1

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"gmproxy/internal/detect/contract"
)

var (
	maskIDCard         = regexp.MustCompile(`[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9X]`)
	maskIDCard15       = regexp.MustCompile(`[1-9][0-9]{5}[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}`)
	maskPhone          = regexp.MustCompile(`1[3-9][0-9]{9}`)
	maskBankcard       = regexp.MustCompile(`[0-9]{13,19}`)
	maskSpacedBankcard = regexp.MustCompile(`(?:[0-9]{3,4}[ -]){3,5}[0-9]{3,4}`)
	maskEmail          = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	maskAWSAccessKey   = regexp.MustCompile(`AKIA[0-9A-Z]{16}\b`)
	maskLabeledSecret  = regexp.MustCompile(`(?i)(\b(?:aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?key[_-]?secret|sk)\s*[:=]\s*["']?)[A-Za-z0-9/+=_-]{12,}(["']?)`)
)

// MaskText redacts PII/credential values and returns text that is safe to pass
// to the upstream or a redacted audit preview. It never returns original values.
func maskDigitPattern(text string, expression *regexp.Regexp, replacement string) string {
	indexes := expression.FindAllStringIndex(text, -1)
	for i := len(indexes) - 1; i >= 0; i-- {
		loc := indexes[i]
		if loc[0] > 0 {
			if r, _ := utf8.DecodeLastRuneInString(text[:loc[0]]); r >= '0' && r <= '9' {
				continue
			}
		}
		if loc[1] < len(text) {
			if r, _ := utf8.DecodeRuneInString(text[loc[1]:]); r >= '0' && r <= '9' {
				continue
			}
		}
		text = text[:loc[0]] + replacement + text[loc[1]:]
	}
	return text
}

func MaskText(text string, flags []string) string {
	if text == "" {
		return ""
	}
	maskAll := len(flags) == 0
	has := func(flag string) bool {
		if maskAll {
			return true
		}
		for _, candidate := range flags {
			if strings.EqualFold(candidate, flag) {
				return true
			}
		}
		return false
	}
	if has("PII_AKSK") || has("CREDENTIAL") {
		text = maskAWSAccessKey.ReplaceAllString(text, "[PII_AKSK]")
		text = maskLabeledSecret.ReplaceAllString(text, "${1}[PII_AKSK]${2}")
	}
	if has("PII_IDCARD") {
		text = maskDigitPattern(text, maskIDCard, "[PII_IDCARD]")
		text = maskDigitPattern(text, maskIDCard15, "[PII_IDCARD]")
	}
	if has("PII_EMAIL") {
		text = maskEmail.ReplaceAllString(text, "[PII_EMAIL]")
	}
	if has("PII_PHONE") {
		text = maskDigitPattern(text, maskPhone, "[PII_PHONE]")
	}
	if has("PII_BANKCARD") {
		text = maskDigitPattern(text, maskSpacedBankcard, "[PII_BANKCARD]")
		text = maskDigitPattern(text, maskBankcard, "[PII_BANKCARD]")
	}
	return text
}

// MaskInput returns a redacted copy and drops normalized/decoded views so raw
// derived text cannot survive the mask action.
func MaskInput(in *contract.InspectInput, flags []string) *contract.InspectInput {
	if in == nil {
		return &contract.InspectInput{}
	}
	out := in.Clone()
	out.Text = MaskText(out.Text, flags)
	out.Prompt = MaskText(out.Prompt, flags)
	out.UserMessage = MaskText(out.UserMessage, flags)
	out.SystemMessage = MaskText(out.SystemMessage, flags)
	for i := range out.Messages {
		out.Messages[i].Content = MaskText(out.Messages[i].Content, flags)
	}
	out.Normalized = contract.NormalizedInput{}
	return out
}
