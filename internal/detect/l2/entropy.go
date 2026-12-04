package l2

import (
	"encoding/base64"
	"math"
	"strings"
	"unicode"
)

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	frequencies := make(map[rune]int)
	total := 0
	for _, r := range value {
		if unicode.IsSpace(r) {
			continue
		}
		frequencies[r]++
		total++
	}
	if total == 0 {
		return 0
	}
	entropy := 0.0
	for _, count := range frequencies {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func highEntropyTokens(value string, threshold float64) []string {
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("，。；：、,.!?()[]{}<>\"'`|", r)
	})
	found := make([]string, 0, 2)
	for _, token := range tokens {
		if len([]rune(token)) < 20 || len(found) >= 2 || containsCJK(token) {
			continue
		}
		// A successfully decoded printable base64 token is reviewed in decoded
		// form and must not be counted again as an opaque high-entropy secret.
		if decodesPrintableBase64(token) {
			continue
		}
		if shannonEntropy(token) >= threshold {
			found = append(found, token)
		}
	}
	return found
}

func containsCJK(value string) bool {
	for _, r := range value {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func decodesPrintableBase64(token string) bool {
	token = strings.Trim(token, "=")
	if !looksBase64(token) {
		return false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		raw, err := encoding.DecodeString(strings.TrimRight(token, "="))
		if err == nil && len(raw) >= 8 && isMostlyPrintable(raw) {
			return true
		}
	}
	return false
}
