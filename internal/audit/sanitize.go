package audit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Record is sensitive input. Prompt, Output and Secret are never serialized;
// PrepareRecord converts them to bounded hashes/previews before queueing.
type Record struct {
	OmitPreview     bool
	TS              time.Time
	TraceID         string
	SessionID       string
	Tenant          string
	UserID          string
	Actor           string
	VKeyID          string
	Model           string
	ReqBytes        int
	Prompt          string
	Output          string
	Secret          string
	TokensIn        int
	TokensOut       int
	LatencyMS       float64
	ProxyOverheadMS float64
	Status          int
	PolicyFlags     []string
	Action          string
	Upstream        string
	ErrCode         string
}

// Redactor removes credential-shaped values, configured sensitive values and
// common PII before any text reaches an audit field or runtime log.
type Redactor struct {
	sensitiveValues []string
	patterns        []redactPattern
}

type redactPattern struct {
	re          *regexp.Regexp
	replacement string
}

// RedactorOptions configures testable log filtering.
type RedactorOptions struct {
	SensitiveValues []string
}

func NewRedactor(options RedactorOptions) *Redactor {
	compiled := []redactPattern{
		{
			re:          regexp.MustCompile(`(?i)\b(master[_ -]?kek|session[_ -]?key|secret|api[_ -]?key|access[_ -]?token|password|authorization)\b(\s*[=:]\s*)(?:Bearer\s+[A-Za-z0-9._~+/-]+=*|"[^"]*"|'[^']*'|[^\s,;]+)`),
			replacement: "$1$2[MASKED]",
		},
		{
			re:          regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`),
			replacement: "Bearer [MASKED]",
		},
		{
			re:          regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
			replacement: "[MASKED_PRIVATE_KEY]",
		},
		{
			re:          regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]\b`),
			replacement: "[MASKED_IDCARD]",
		},
		{
			re:          regexp.MustCompile(`\b1[3-9]\d{9}\b`),
			replacement: "[MASKED_PHONE]",
		},
		{
			re:          regexp.MustCompile(`\b\d{16,19}\b`),
			replacement: "[MASKED_BANKCARD]",
		},
		{
			re:          regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
			replacement: "[MASKED_EMAIL]",
		},
	}
	sensitive := make([]string, 0, len(options.SensitiveValues))
	for _, value := range options.SensitiveValues {
		if value != "" {
			sensitive = append(sensitive, value)
		}
	}
	return &Redactor{sensitiveValues: sensitive, patterns: compiled}
}

// Filter is the testable runtime-log filter. It never mutates the input.
func (r *Redactor) Filter(value string) string {
	if r == nil {
		return value
	}
	for _, secret := range r.sensitiveValues {
		value = strings.ReplaceAll(value, secret, "[MASKED]")
	}
	for _, pattern := range r.patterns {
		value = pattern.re.ReplaceAllString(value, pattern.replacement)
	}
	return value
}

// Preview returns a redacted, whitespace-normalized prompt preview of at most
// 80 characters. For non-empty prompts it always removes at least one rune so
// the complete prompt can never be reconstructed from this field.
func (r *Redactor) Preview(prompt string) string {
	redacted := r.Filter(prompt)
	redacted = strings.Join(strings.Fields(redacted), " ")
	if redacted == "" {
		return ""
	}
	runes := []rune(redacted)
	if len(runes) <= 80 {
		return string(runes[:len(runes)-1]) + "…"
	}
	return string(runes[:79]) + "…"
}

// MaskIdentifier keeps only a short non-secret prefix and masks the remainder.
func MaskIdentifier(identifier string) string {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return "****"
	}
	runes := []rune(identifier)
	if len(runes) <= 8 {
		return string(runes) + "****"
	}
	return string(runes[:8]) + "****"
}

// PrepareRecord converts raw sensitive input into a schema-safe Entry. It
// returns an error before queueing if the non-sensitive contract is invalid.
func PrepareRecord(record Record, hasher Hasher, redactor *Redactor, userSalt string) (*Entry, error) {
	if hasher == nil {
		return nil, errors.New("audit: hasher is required")
	}
	if redactor == nil {
		redactor = NewRedactor(RedactorOptions{})
	}
	ts := record.TS
	if ts.IsZero() {
		ts = time.Now()
	}
	actor := strings.TrimSpace(record.Actor)
	userInput := strings.TrimSpace(record.UserID)
	if actor != "" {
		userInput = actor
	}
	userDigest, err := hexDigest(hasher, []byte(userInput+"|"+userSalt))
	if err != nil {
		return nil, fmt.Errorf("audit: hash user: %w", err)
	}
	promptDigest, err := hexDigest(hasher, []byte(record.Prompt))
	if err != nil {
		return nil, fmt.Errorf("audit: hash prompt: %w", err)
	}
	flags := make([]string, 0, len(record.PolicyFlags))
	seen := make(map[string]struct{}, len(record.PolicyFlags))
	for _, flag := range record.PolicyFlags {
		flag = strings.TrimSpace(redactor.Filter(flag))
		if flag == "" {
			continue
		}
		if _, exists := seen[flag]; exists {
			continue
		}
		seen[flag] = struct{}{}
		flags = append(flags, flag)
	}
	if flags == nil {
		flags = []string{}
	}

	preview := ""
	if !record.OmitPreview {
		preview = redactor.Preview(record.Prompt)
	}
	entry := &Entry{
		SchemaVersion:   1,
		TS:              ts.Format(time.RFC3339Nano),
		TraceID:         strings.TrimSpace(redactor.Filter(record.TraceID)),
		SessionID:       strings.TrimSpace(redactor.Filter(record.SessionID)),
		Tenant:          strings.TrimSpace(redactor.Filter(record.Tenant)),
		UserHash:        userDigest[:16],
		VKeyID:          strings.TrimSpace(record.VKeyID),
		VKeyMask:        MaskIdentifier(record.VKeyID),
		Model:           strings.TrimSpace(redactor.Filter(record.Model)),
		ReqBytes:        record.ReqBytes,
		PromptHash:      promptDigest,
		PromptPreview:   preview,
		TokensIn:        record.TokensIn,
		TokensOut:       record.TokensOut,
		LatencyMS:       record.LatencyMS,
		ProxyOverheadMS: record.ProxyOverheadMS,
		Status:          record.Status,
		PolicyFlags:     flags,
		Action:          strings.TrimSpace(record.Action),
		Upstream:        strings.TrimSpace(redactor.Filter(record.Upstream)),
		ErrCode:         strings.TrimSpace(redactor.Filter(record.ErrCode)),
	}
	if err := entry.ValidateContent(); err != nil {
		return nil, err
	}
	return entry, nil
}

// NewAdminRecord maps an Admin actor to the frozen schema without adding an
// actor field: the actor is retained only as user_hash, and the operation is
// chained through existing model/upstream fields.
func NewAdminRecord(actor, operation string, ts time.Time, traceID string, status int, action, errCode string, flags []string) Record {
	return Record{
		TS:          ts,
		TraceID:     traceID,
		SessionID:   "",
		Tenant:      "admin",
		Actor:       actor,
		VKeyID:      "",
		Model:       operation,
		Status:      status,
		Action:      action,
		Upstream:    "admin-api",
		ErrCode:     errCode,
		PolicyFlags: flags,
	}
}

func previewRuneCount(value string) int {
	return utf8.RuneCountInString(value)
}
