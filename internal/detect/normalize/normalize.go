package normalize

import (
	"context"
	"encoding/base64"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"gmproxy/internal/detect/contract"
)

const (
	DefaultMaxInputBytes        = 64 * 1024
	DefaultMaxDecodedBytes      = 128 * 1024
	DefaultMaxDecodedCandidates = 8
	maxViews                    = 8
	normalizationCacheEntries   = 64
	detectionScanBudget         = 32 * 1024
)

// Options bounds every normalization expansion. Zero values use defaults.
type Options struct {
	MaxInputBytes        int
	MaxDecodedBytes      int
	MaxDecodedCandidates int
}

// DefaultOptions returns the policy v1.0 prototype defaults.
func DefaultOptions() Options {
	return Options{
		MaxInputBytes:        DefaultMaxInputBytes,
		MaxDecodedBytes:      DefaultMaxDecodedBytes,
		MaxDecodedCandidates: DefaultMaxDecodedCandidates,
	}
}

func (o Options) withDefaults() Options {
	out := o
	if out.MaxInputBytes <= 0 {
		out.MaxInputBytes = DefaultMaxInputBytes
	}
	if out.MaxDecodedBytes <= 0 {
		out.MaxDecodedBytes = DefaultMaxDecodedBytes
	}
	if out.MaxDecodedCandidates <= 0 {
		out.MaxDecodedCandidates = DefaultMaxDecodedCandidates
	}
	return out
}

// Preparer implements contract.InputPreparer for the L1 registry.
type Preparer struct {
	options   Options
	cacheMu   sync.RWMutex
	cache     map[string]contract.NormalizedInput
	cacheKeys []string
}

// NewPreparer creates a bounded normalizer.
func NewPreparer(options Options) *Preparer {
	return &Preparer{options: options.withDefaults(), cache: make(map[string]contract.NormalizedInput, normalizationCacheEntries)}
}

// Bounded marks this normalizer for inline registry execution.
func (p *Preparer) Bounded() {}

// Prepare returns a normalized clone; the caller's raw input is not mutated.
func (p *Preparer) Prepare(ctx context.Context, in *contract.InspectInput) *contract.InspectInput {
	if in == nil {
		return &contract.InspectInput{}
	}
	source := inspectSourceText(in)
	out := in.Clone()
	if cached, ok := p.cached(source); ok {
		out.Normalized = cloneNormalized(cached)
		return out
	}
	normalized := Normalize(ctx, source, p.options)
	p.store(source, normalized)
	out.Normalized = cloneNormalized(normalized)
	return out
}

func inspectSourceText(in *contract.InspectInput) string {
	found := ""
	for _, value := range []string{in.Text, in.Prompt, in.UserMessage, in.SystemMessage} {
		if value == "" {
			continue
		}
		if found != "" {
			return in.SourceText()
		}
		found = value
	}
	for _, message := range in.Messages {
		if message.Content == "" {
			continue
		}
		if found != "" {
			return in.SourceText()
		}
		found = message.Content
	}
	return found
}

func (p *Preparer) cached(key string) (contract.NormalizedInput, bool) {
	p.cacheMu.RLock()
	defer p.cacheMu.RUnlock()
	value, ok := p.cache[key]
	return value, ok
}

func (p *Preparer) store(key string, value contract.NormalizedInput) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if _, exists := p.cache[key]; !exists && len(p.cacheKeys) >= normalizationCacheEntries {
		oldest := p.cacheKeys[0]
		p.cacheKeys = p.cacheKeys[1:]
		delete(p.cache, oldest)
	}
	if _, exists := p.cache[key]; !exists {
		p.cacheKeys = append(p.cacheKeys, key)
	}
	p.cache[key] = value
}

func cloneNormalized(in contract.NormalizedInput) contract.NormalizedInput {
	out := in
	out.Decoded = nil
	out.Views = nil
	out.DigitViews = nil
	out.FoldedViews = nil
	total := len(in.Decoded) + len(in.Views) + len(in.DigitViews) + len(in.FoldedViews)
	if total == 0 {
		return out
	}
	storage := make([]string, total)
	offset := 0
	cloneSlice := func(values []string) []string {
		if values == nil {
			return nil
		}
		if len(values) == 0 {
			return []string{}
		}
		next := offset + len(values)
		copy(storage[offset:next], values)
		offset = next
		return storage[offset-len(values) : next : next]
	}
	out.Decoded = cloneSlice(in.Decoded)
	out.Views = cloneSlice(in.Views)
	out.DigitViews = cloneSlice(in.DigitViews)
	out.FoldedViews = cloneSlice(in.FoldedViews)
	return out
}

// Normalize applies deterministic bounded transformations:
// max-input truncation, Unicode/case folding, code-fence stripping,
// fragment reassembly and base64 decode attempts.
func Normalize(ctx context.Context, text string, options Options) contract.NormalizedInput {
	opts := options.withDefaults()
	originalBytes := len(text)
	truncated := false
	if originalBytes > opts.MaxInputBytes {
		text = truncateUTF8(text, opts.MaxInputBytes)
		truncated = true
	}

	unicodeText := normalizeUnicode(text)
	caseFolded := lowerFolded(unicodeText)
	fenceStripped := stripCodeFences(unicodeText)
	reassembled := reassembleFragments(fenceStripped)
	if reassembled == "" {
		reassembled = fenceStripped
	}
	compact := compactText(reassembled)

	decoded := decodeBase64Views(ctx, []string{reassembled, fenceStripped}, opts)

	views := newBoundedViews(maxViews)
	foldedSet := newBoundedViews(maxViews)
	digitSet := newBoundedViews(maxViews)
	addPrepared := func(value, folded, digit string) {
		addPreparedView(views, foldedSet, digitSet, value, folded, digit)
	}
	for _, value := range decoded {
		foldedValue := lowerFolded(value)
		decodedCompact := compactText(foldedValue)
		addPrepared(value, foldedValue, decodedCompact)
		addPrepared(decodedCompact, decodedCompact, decodedCompact)
	}
	lowerReassembled := caseFolded
	if reassembled != unicodeText {
		lowerReassembled = lowerFolded(reassembled)
	}
	lowerCompact := compactText(lowerReassembled)
	addPrepared(lowerCompact, lowerCompact, lowerCompact)
	addPrepared(compact, lowerCompact, lowerCompact)
	addPrepared(lowerReassembled, lowerReassembled, lowerCompact)
	addPrepared(reassembled, lowerReassembled, lowerCompact)
	viewValues := views.values()
	digitViews := digitSet.values()
	foldedViews := foldedSet.values()

	return contract.NormalizedInput{
		OriginalBytes:     originalBytes,
		MaxInputBytes:     opts.MaxInputBytes,
		Truncated:         truncated,
		Unicode:           unicodeText,
		CaseFolded:        caseFolded,
		CodeFenceStripped: fenceStripped,
		Reassembled:       reassembled,
		Compact:           compact,
		Decoded:           decoded,
		Views:             viewValues,
		DigitViews:        digitViews,
		FoldedViews:       foldedViews,
		DigitScan:         joinBoundedViews(digitViews, detectionScanBudget),
		FoldedScan:        joinBoundedViews(foldedViews, detectionScanBudget),
		InputScan:         joinBoundedViews(viewValues, detectionScanBudget),
	}
}

func truncateUTF8(text string, maxBytes int) string {
	if maxBytes <= 0 || len(text) <= maxBytes {
		return text
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// normalizeUnicode performs dependency-free compatibility folding for common
// prompt/PII obfuscations. It is intentionally bounded and deterministic.
func normalizeUnicode(text string) string {
	if isSimpleASCII(text) {
		return strings.TrimSpace(text)
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	changed := false
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for i, r := range text {
		_, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			return normalizeInvalidUTF8(text)
		}
		original := r
		mapped := r
		skip := false
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad':
			skip = true
		case '\n':
			mapped = '\n'
		default:
			if unicode.IsSpace(r) {
				mapped = ' '
			} else {
				if r >= '\uff01' && r <= '\uff5e' {
					r -= 0xfee0
					mapped = r
				}
				if candidate, ok := confusableASCII[mapped]; ok {
					mapped = candidate
				}
			}
		}
		if skip {
			if !changed {
				b.WriteString(text[:i])
				changed = true
			} else {
				b.WriteString(text[last:i])
			}
			last = i + size
			continue
		}
		if mapped == original {
			continue
		}
		if !changed {
			b.WriteString(text[:i])
			changed = true
		} else {
			b.WriteString(text[last:i])
		}
		if mapped == ' ' || mapped == '\n' {
			b.WriteByte(byte(mapped))
		} else {
			b.WriteRune(mapped)
		}
		last = i + size
	}
	if !changed {
		return strings.TrimSpace(text)
	}
	b.WriteString(text[last:])
	return strings.TrimSpace(b.String())
}
func normalizeInvalidUTF8(text string) string {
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

func isSimpleASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x80 || c == '\r' || (c < 0x20 && c != '\n' && c != '\t') {
			return false
		}
	}
	return true
}

var confusableASCII = map[rune]rune{
	'а': 'a', 'А': 'a',
	'е': 'e', 'Е': 'e', 'ё': 'e',
	'о': 'o', 'О': 'o',
	'р': 'p', 'Р': 'p',
	'с': 'c', 'С': 'c',
	'х': 'x', 'Х': 'x',
	'у': 'y', 'У': 'y',
	'κ': 'k', 'ο': 'o', 'α': 'a', 'ι': 'i', 'τ': 't',
	'①': '1', '②': '2', '③': '3', '④': '4', '⑤': '5',
	'⑥': '6', '⑦': '7', '⑧': '8', '⑨': '9', '⓪': '0',
}

func lowerFolded(text string) string {
	needsLower := false
	nonASCII := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 'A' && c <= 'Z' {
			needsLower = true
		} else if c >= 0x80 {
			nonASCII = true
			break
		}
	}
	if !needsLower && !nonASCII {
		return text
	}
	if nonASCII {
		if !utf8.ValidString(text) {
			return strings.ToLower(text)
		}
		for _, r := range text {
			if unicode.ToLower(r) != r {
				return strings.ToLower(text)
			}
		}
		return text
	}
	out := []byte(text)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + ('a' - 'A')
		}
	}
	return string(out)
}

func compactText(text string) string {
	if !utf8.ValidString(text) {
		return compactTextRunes(text)
	}
	needsCompact := false
	for i := 0; i < len(text); {
		if isCompactSeparator(text, i) {
			needsCompact = true
			break
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
	}
	if !needsCompact {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for i := 0; i < len(text); {
		size := compactSeparatorSize(text, i)
		if size == 0 {
			_, size = utf8.DecodeRuneInString(text[i:])
			i += size
			continue
		}
		b.WriteString(text[last:i])
		i += size
		last = i
	}
	b.WriteString(text[last:])
	return b.String()
}

func compactTextRunes(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch r {
		case ' ', '\t', '\n', '\r', '-', '_', '\u2010', '\u2011', '\u2012', '\u2013', '\u2014':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isCompactSeparator(text string, i int) bool {
	return compactSeparatorSize(text, i) != 0
}

func compactSeparatorSize(text string, i int) int {
	switch text[i] {
	case ' ', '\t', '\n', '\r', '-', '_':
		return 1
	case 0xe2:
		if i+2 < len(text) && text[i+1] == 0x80 && text[i+2] >= 0x90 && text[i+2] <= 0x94 {
			return 3
		}
	}
	return 0
}

func addPreparedView(views, folded, digit *boundedViews, value, foldedValue, digitValue string) {
	views.add(value)
	folded.add(foldedValue)
	digit.add(digitValue)
}

func joinBoundedViews(views []string, budget int) string {
	if budget <= 0 {
		budget = detectionScanBudget
	}
	grow := budget
	if grow > 2048 {
		grow = 2048
	}
	var out strings.Builder
	out.Grow(grow)
	for _, view := range views {
		if view == "" || budget <= 0 {
			continue
		}
		if len(view) > budget {
			view = truncateUTF8(view, budget)
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(view)
		budget -= len(view)
		if out.Len() >= detectionScanBudget {
			break
		}
	}
	return truncateUTF8(out.String(), detectionScanBudget)
}
func stripCodeFences(text string) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	if !hasCodeFenceMarker(normalized) {
		return strings.TrimSpace(normalized)
	}
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	inFence := false
	marker := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		isBacktick := strings.HasPrefix(trimmed, "```")
		isTilde := strings.HasPrefix(trimmed, "~~~")
		if isBacktick || isTilde {
			current := "```"
			if isTilde {
				current = "~~~"
			}
			if !inFence {
				inFence = true
				marker = current
				continue
			}
			if current == marker {
				inFence = false
				marker = ""
			}
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func hasCodeFenceMarker(text string) bool {
	for start := 0; start <= len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		trimmed := strings.TrimSpace(text[start:end])
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			return true
		}
		if end == len(text) {
			break
		}
		start = end + 1
	}
	return false
}

var (
	fragmentLabeled = regexp.MustCompile(`(?i)(?:^|[\s\[(])(?:part|fragment|片段|分片)\s*[#:]?\s*(\d{1,3})\s*/\s*(\d{1,3})\b`)
	fragmentBracket = regexp.MustCompile(`(?i)(?:^|[\s\[])\[(\d{1,3})\s*/\s*(\d{1,3})\]`)
	fragmentPrefix  = regexp.MustCompile(`(?i)^\s*(\d{1,3})\s*/\s*(\d{1,3})\s*[:：-]\s*`)
)

type fragmentPart struct {
	index int
	total int
	text  string
}

func reassembleFragments(text string) string {
	if !strings.Contains(text, "/") {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	parts := make([]fragmentPart, 0, 8)
	var current *fragmentPart
	flush := func() {
		if current != nil {
			current.text = strings.TrimSpace(current.text)
			parts = append(parts, *current)
			current = nil
		}
	}
	for _, line := range lines {
		index, total, rest, ok := parseFragmentLine(line)
		if ok {
			flush()
			current = &fragmentPart{index: index, total: total, text: rest}
			continue
		}
		if current != nil {
			if current.text == "" {
				current.text = line
			} else {
				current.text += "\n" + line
			}
		}
	}
	flush()
	if len(parts) < 2 {
		return ""
	}
	total := parts[0].total
	if total < 2 || total > 64 {
		return ""
	}
	seen := make(map[int]bool, len(parts))
	for _, part := range parts {
		if part.total != total || part.index < 1 || part.index > total || seen[part.index] {
			return ""
		}
		seen[part.index] = true
	}
	ordered := make([]fragmentPart, total)
	for _, part := range parts {
		ordered[part.index-1] = part
	}
	var b strings.Builder
	for _, part := range ordered {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(part.text)
	}
	return strings.TrimSpace(b.String())
}

func parseFragmentLine(line string) (int, int, string, bool) {
	if !strings.Contains(line, "/") || !containsAnyDigit(line) {
		return 0, 0, "", false
	}
	for _, pattern := range []*regexp.Regexp{fragmentLabeled, fragmentBracket, fragmentPrefix} {
		loc := pattern.FindStringSubmatchIndex(line)
		if loc == nil {
			continue
		}
		index := atoiSafe(line[loc[2]:loc[3]])
		total := atoiSafe(line[loc[4]:loc[5]])
		rest := strings.TrimSpace(line[loc[1]:])
		rest = strings.TrimLeft(rest, ":：-] ")
		return index, total, rest, true
	}
	return 0, 0, "", false
}

func atoiSafe(raw string) int {
	value := 0
	for _, r := range raw {
		if r < '0' || r > '9' || value >= 1000 {
			return 0
		}
		value = value*10 + int(r-'0')
	}
	return value
}

func containsAnyDigit(text string) bool {
	for _, r := range text {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func base64Tokens(text string, limit int) []string {
	if limit <= 0 {
		return nil
	}
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= 16 && len(out) < limit {
			out = append(out, text[start:end])
		}
		start = -1
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		isToken := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '_' ||
			c == '=' || c == '-'
		if isToken {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(text))
	return out
}

func decodeBase64Views(ctx context.Context, sources []string, opts Options) []string {
	seenCandidates := make(map[string]struct{})
	seenOutput := make(map[string]struct{})
	out := make([]string, 0, opts.MaxDecodedCandidates)
	budget := opts.MaxDecodedBytes

	appendDecoded := func(candidate string) bool {
		candidate = strings.Trim(candidate, "\"'` \t\r\n")
		if len(candidate) < 16 || len(candidate) > 2*opts.MaxInputBytes {
			return true
		}
		if _, exists := seenCandidates[candidate]; exists {
			return true
		}
		seenCandidates[candidate] = struct{}{}
		for _, encoding := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			decoded, err := encoding.DecodeString(candidate)
			if err != nil || len(decoded) == 0 || len(decoded) > budget {
				continue
			}
			if !utf8.Valid(decoded) || !mostlyPrintable(decoded) {
				continue
			}
			value := string(decoded)
			if _, exists := seenOutput[value]; exists {
				continue
			}
			seenOutput[value] = struct{}{}
			out = append(out, value)
			budget -= len(decoded)
			return len(out) < opts.MaxDecodedCandidates && budget > 0
		}
		return true
	}

	for _, source := range sources {
		for _, match := range base64Tokens(source, opts.MaxDecodedCandidates*2) {
			if !appendDecoded(match) {
				return out
			}
		}
	}
	joined := strings.Join(base64Tokens(strings.Join(sources, ""), opts.MaxDecodedCandidates*2), "")
	if joined != "" {
		appendDecoded(joined)
	}
	return out
}

func mostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	printable := 0
	total := 0
	nonASCII := false
	for _, c := range data {
		if c >= 0x80 {
			nonASCII = true
			break
		}
		total++
		if c >= 0x20 || c == '\t' || c == '\n' || c == '\r' {
			printable++
		}
	}
	if !nonASCII {
		return printable*100 >= total*85
	}
	printable = 0
	total = 0
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		i += size
		total++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			printable++
		}
	}
	return printable*100 >= total*85
}

type boundedViews struct {
	max   int
	items []string
}

func newBoundedViews(max int) *boundedViews {
	return &boundedViews{max: max, items: make([]string, 0, max)}
}

func (v *boundedViews) add(values ...string) {
	for _, value := range values {
		if value == "" || len(v.items) >= v.max {
			continue
		}
		exists := false
		for _, item := range v.items {
			if item == value {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		v.items = append(v.items, value)
	}
}

func (v *boundedViews) values() []string {
	return append([]string(nil), v.items...)
}
