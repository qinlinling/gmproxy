package l2

import (
	"encoding/base64"
	"strings"
	"unicode"
)

const maxDecodedVariants = 8

// normalizedForms returns bounded normalized views for deterministic deep
// inspection: Unicode/full-width folding, case folding, code-fence stripping,
// compact fragment joining and bounded base64 decoding.
func normalizedForms(text string) []string {
	original := stripCodeFences(text)
	base := foldUnicode(text)
	forms := []string{original, base}
	forms = appendUnique(forms, compactForMatching(base))
	forms = appendUnique(forms, decodeBase64Variants(text)...)
	if len(forms) > maxDecodedVariants {
		forms = forms[:maxDecodedVariants]
	}
	return forms
}

func foldUnicode(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		switch {
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff' || r == '\u2060':
			continue
		case r >= 0xff01 && r <= 0xff5e:
			r = r - 0xff01 + 0x21
		case r == 0x3000:
			r = ' '
		}
		builder.WriteRune(unicode.ToLower(r))
	}
	return strings.ToLower(builder.String())
}

func stripCodeFences(value string) string {
	value = strings.ReplaceAll(value, "```", "\n")
	value = strings.ReplaceAll(value, "`", " ")
	return value
}

func compactForMatching(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range foldUnicode(stripCodeFences(value)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func decodeBase64Variants(value string) []string {
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("，。；：、,.!?()[]{}<>\"'`|", r)
	})
	decoded := make([]string, 0, 4)
	seen := make(map[string]struct{})
	for _, token := range tokens {
		if len(decoded) >= 4 {
			break
		}
		token = strings.Trim(token, "=")
		if len(token) < 16 || len(token)%4 == 1 {
			continue
		}
		if !looksBase64(token) {
			continue
		}
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
			raw, err := encoding.DecodeString(strings.TrimRight(token, "="))
			if err != nil || len(raw) < 8 {
				continue
			}
			if !isMostlyPrintable(raw) {
				continue
			}
			text := strings.TrimSpace(string(raw))
			if _, ok := seen[text]; ok {
				continue
			}
			seen[text] = struct{}{}
			decoded = append(decoded, foldUnicode(text))
			break
		}
	}
	return decoded
}

func looksBase64(value string) bool {
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func isMostlyPrintable(raw []byte) bool {
	printable := 0
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7e) || b >= 0x80 {
			printable++
		}
	}
	return printable*100 >= len(raw)*90
}
