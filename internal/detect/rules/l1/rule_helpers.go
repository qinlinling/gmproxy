package l1

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"gmproxy/internal/detect/contract"
)

const detectionScanBudget = 32 * 1024

func digitViews(in *contract.InspectInput) []string {
	if hasNormalizedCaches(in) {
		return in.Normalized.DigitViews
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	for _, view := range inputViews(in) {
		value := compactDetectionView(strings.ToLower(view))
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func foldedViews(in *contract.InspectInput) []string {
	if hasNormalizedCaches(in) {
		return in.Normalized.FoldedViews
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	for _, view := range inputViews(in) {
		value := strings.ToLower(view)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func joinedScanText(views []string, budget int) string {
	if budget <= 0 {
		budget = detectionScanBudget
	}
	grow := budget
	if grow > 2048 {
		grow = 2048
	}
	out := make([]byte, 0, grow)
	for _, view := range boundedScanViews(views, budget) {
		if len(out) > 0 {
			out = append(out, '\n')
		}
		out = append(out, view...)
		if len(out) >= budget {
			break
		}
	}
	return truncateUTF8(string(out), budget)
}

func foldedScanText(in *contract.InspectInput) string {
	if hasNormalizedCaches(in) {
		return in.Normalized.FoldedScan
	}
	return joinedScanText(foldedViews(in), detectionScanBudget)
}

func digitScanText(in *contract.InspectInput) string {
	if hasNormalizedCaches(in) {
		return in.Normalized.DigitScan
	}
	return joinedScanText(digitViews(in), detectionScanBudget)
}

func inputScanText(in *contract.InspectInput) string {
	if hasNormalizedCaches(in) {
		return in.Normalized.InputScan
	}
	return joinedScanText(inputViews(in), detectionScanBudget)
}

func hasNormalizedCaches(in *contract.InspectInput) bool {
	if in == nil {
		return false
	}
	return in.Normalized.InputScan != "" ||
		len(in.Normalized.DigitViews) > 0 ||
		len(in.Normalized.FoldedViews) > 0
}

func boundedScanViews(views []string, budget int) []string {
	if budget <= 0 {
		budget = detectionScanBudget
	}
	out := make([]string, 0, len(views))
	for _, view := range views {
		if view == "" || budget <= 0 {
			continue
		}
		if len(view) > budget {
			view = truncateUTF8(view, budget)
		}
		out = append(out, view)
		budget -= len(view)
	}
	return out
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

func inputHasDigit(in *contract.InspectInput) bool {
	if in == nil {
		return false
	}
	if strings.ContainsAny(in.Normalized.Compact, "0123456789") {
		return true
	}
	for _, value := range in.Normalized.Decoded {
		if strings.ContainsAny(value, "0123456789") {
			return true
		}
	}
	if in.Normalized.MaxInputBytes > 0 || len(in.Normalized.Views) > 0 {
		return false
	}
	return strings.ContainsAny(in.SourceText(), "0123456789")
}

func inputHasAny(in *contract.InspectInput, values ...string) bool {
	if in == nil {
		return false
	}
	check := func(source string) bool {
		for _, value := range values {
			if strings.Contains(source, value) {
				return true
			}
		}
		return false
	}
	if check(in.Normalized.CaseFolded) {
		return true
	}
	if hasNormalizedCaches(in) {
		if check(in.Normalized.FoldedScan) {
			return true
		}
		for _, value := range in.Normalized.FoldedViews {
			if check(value) {
				return true
			}
		}
		return false
	}
	if in.Normalized.Reassembled != "" && check(strings.ToLower(in.Normalized.Reassembled)) {
		return true
	}
	if in.Normalized.Compact != "" && check(strings.ToLower(in.Normalized.Compact)) {
		return true
	}
	for _, value := range in.Normalized.Decoded {
		if check(strings.ToLower(value)) {
			return true
		}
	}
	if in.Normalized.MaxInputBytes > 0 || len(in.Normalized.Views) > 0 {
		return false
	}
	return check(strings.ToLower(in.SourceText()))
}

func inputViews(in *contract.InspectInput) []string {
	if in == nil {
		return nil
	}
	if len(in.Normalized.Views) > 0 {
		return in.Normalized.Views
	}
	raw := in.SourceText()
	if raw == "" {
		return nil
	}
	compact := compactDetectionView(raw)
	return []string{compact, strings.ToLower(compact), raw}
}

func uniqueMatches(ctx context.Context, expression *regexp.Regexp, views []string) []string {
	var seen map[string]struct{}
	var matches []string
	for viewIndex, view := range boundedScanViews(views, detectionScanBudget) {
		if viewIndex%4 == 0 {
			select {
			case <-ctx.Done():
				return matches
			default:
			}
		}
		for _, match := range expression.FindAllString(view, 32) {
			if seen == nil {
				seen = make(map[string]struct{}, 4)
			}
			if _, exists := seen[match]; exists {
				continue
			}
			seen[match] = struct{}{}
			matches = append(matches, match)
			if len(matches) >= 64 {
				return matches
			}
		}
	}
	return matches
}

func compactDetectionView(text string) string {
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
func uniqueDigitMatches(ctx context.Context, expression *regexp.Regexp, views []string) []string {
	var seen map[string]struct{}
	var matches []string
	for viewIndex, view := range boundedScanViews(views, detectionScanBudget) {
		if viewIndex%4 == 0 {
			select {
			case <-ctx.Done():
				return matches
			default:
			}
		}
		for _, loc := range expression.FindAllStringIndex(view, 48) {
			if loc[0] > 0 {
				if r, _ := utf8.DecodeLastRuneInString(view[:loc[0]]); r >= '0' && r <= '9' {
					continue
				}
			}
			if loc[1] < len(view) {
				if r, _ := utf8.DecodeRuneInString(view[loc[1]:]); r >= '0' && r <= '9' {
					continue
				}
			}
			match := view[loc[0]:loc[1]]
			if seen == nil {
				seen = make(map[string]struct{}, 4)
			}
			if _, exists := seen[match]; exists {
				continue
			}
			seen[match] = struct{}{}
			matches = append(matches, match)
			if len(matches) >= 64 {
				return matches
			}
		}
	}
	return matches
}

func verdict(action contract.Action, flags []string, confidence float64, detail string) contract.Verdict {
	return contract.Verdict{
		Action:     action,
		Flags:      append([]string(nil), flags...),
		Confidence: confidence,
		Detail:     detail,
	}
}
