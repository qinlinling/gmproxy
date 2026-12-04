package normalize

import (
	"math/rand"
	"strings"
	"testing"
	"unicode"
)

func referenceNormalizeUnicode(text string) string {
	if isSimpleASCII(text) {
		return strings.TrimSpace(text)
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad':
			continue
		}
		if r == '\n' {
			b.WriteByte('\n')
			continue
		}
		if unicode.IsSpace(r) {
			b.WriteByte(' ')
			continue
		}
		if r >= '\uff01' && r <= '\uff5e' {
			r -= 0xfee0
		}
		if mapped, ok := confusableASCII[r]; ok {
			r = mapped
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func TestNormalizeUnicodeMatchesReferenceIncludingInvalidUTF8(t *testing.T) {
	fragments := []string{
		"ignore", " ", "\t", "\r", "\n", "\r\n", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad",
		"ＡＢＣ", "①②③", "аеорсух", "АЕОРСУХ", "κοαιτ", "\u00a0", "\u2028", "系统提示", "\xff", "\x80", string([]byte{0xe4, 0xb8}),
	}
	seed := rand.New(rand.NewSource(20261010))
	for i := 0; i < 500; i++ {
		var b strings.Builder
		for j := 0; j < seed.Intn(24); j++ {
			b.WriteString(fragments[seed.Intn(len(fragments))])
		}
		text := b.String()
		got := normalizeUnicode(text)
		want := referenceNormalizeUnicode(text)
		if got != want {
			t.Fatalf("case %d mismatch for %q:\ngot  %q (%x)\nwant %q (%x)", i, text, got, []byte(got), want, []byte(want))
		}
	}
}
