package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

// Entry is the frozen v1.0 audit-log record from 实施文档 §3.1.1.
// Field order is also the canonical order used by the chain payload.
type Entry struct {
	SchemaVersion   int      `json:"schema_version"`
	Seq             uint64   `json:"seq"`
	PrevHash        string   `json:"prev_hash"`
	EntryHash       string   `json:"entry_hash"`
	TS              string   `json:"ts"`
	TraceID         string   `json:"trace_id"`
	SessionID       string   `json:"session_id"`
	Tenant          string   `json:"tenant"`
	UserHash        string   `json:"user_hash"`
	VKeyID          string   `json:"vkey_id"`
	VKeyMask        string   `json:"vkey_mask"`
	Model           string   `json:"model"`
	ReqBytes        int      `json:"req_bytes"`
	PromptHash      string   `json:"prompt_hash"`
	PromptPreview   string   `json:"prompt_preview"`
	TokensIn        int      `json:"tokens_in"`
	TokensOut       int      `json:"tokens_out"`
	LatencyMS       float64  `json:"latency_ms"`
	ProxyOverheadMS float64  `json:"proxy_overhead_ms"`
	Status          int      `json:"status"`
	PolicyFlags     []string `json:"policy_flags"`
	Action          string   `json:"action"`
	Upstream        string   `json:"upstream"`
	ErrCode         string   `json:"err_code"`
}

type hashPayload struct {
	SchemaVersion   int      `json:"schema_version"`
	TS              string   `json:"ts"`
	TraceID         string   `json:"trace_id"`
	SessionID       string   `json:"session_id"`
	Tenant          string   `json:"tenant"`
	UserHash        string   `json:"user_hash"`
	VKeyID          string   `json:"vkey_id"`
	VKeyMask        string   `json:"vkey_mask"`
	Model           string   `json:"model"`
	ReqBytes        int      `json:"req_bytes"`
	PromptHash      string   `json:"prompt_hash"`
	PromptPreview   string   `json:"prompt_preview"`
	TokensIn        int      `json:"tokens_in"`
	TokensOut       int      `json:"tokens_out"`
	LatencyMS       float64  `json:"latency_ms"`
	ProxyOverheadMS float64  `json:"proxy_overhead_ms"`
	Status          int      `json:"status"`
	PolicyFlags     []string `json:"policy_flags"`
	Action          string   `json:"action"`
	Upstream        string   `json:"upstream"`
	ErrCode         string   `json:"err_code"`
}

var (
	hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex16Pattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

	allowedActions = map[string]struct{}{
		"allow":  {},
		"block":  {},
		"mask":   {},
		"review": {},
	}

	schemaFieldNames = []string{
		"schema_version",
		"seq",
		"prev_hash",
		"entry_hash",
		"ts",
		"trace_id",
		"session_id",
		"tenant",
		"user_hash",
		"vkey_id",
		"vkey_mask",
		"model",
		"req_bytes",
		"prompt_hash",
		"prompt_preview",
		"tokens_in",
		"tokens_out",
		"latency_ms",
		"proxy_overhead_ms",
		"status",
		"policy_flags",
		"action",
		"upstream",
		"err_code",
	}
)

// Validate checks all machine-enforceable v1.0 schema rules after chaining.
func (e *Entry) Validate() error {
	if e == nil {
		return errors.New("audit: nil entry")
	}
	if e.Seq == 0 {
		return fmt.Errorf("audit: seq must be positive")
	}
	if !hex64Pattern.MatchString(e.PrevHash) {
		return fmt.Errorf("audit: prev_hash must be 64 lowercase hex characters")
	}
	if !hex64Pattern.MatchString(e.EntryHash) {
		return fmt.Errorf("audit: entry_hash must be 64 lowercase hex characters")
	}
	return e.ValidateContent()
}

// ValidateContent checks schema fields before seq/prev_hash/entry_hash are
// assigned by JSONLStore.Append.
func (e *Entry) ValidateContent() error {
	if e == nil {
		return errors.New("audit: nil entry")
	}
	if e.SchemaVersion != 1 {
		return fmt.Errorf("audit: schema_version must be 1")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.TS); err != nil {
		return fmt.Errorf("audit: ts must be RFC3339: %w", err)
	}
	if !hex16Pattern.MatchString(e.UserHash) {
		return fmt.Errorf("audit: user_hash must be 16 lowercase hex characters")
	}
	if !hex64Pattern.MatchString(e.PromptHash) {
		return fmt.Errorf("audit: prompt_hash must be 64 lowercase hex characters")
	}
	if !utf8.ValidString(e.PromptPreview) {
		return fmt.Errorf("audit: prompt_preview must be valid UTF-8")
	}
	if utf8.RuneCountInString(e.PromptPreview) > 80 {
		return fmt.Errorf("audit: prompt_preview exceeds 80 characters")
	}
	if e.ReqBytes < 0 || e.TokensIn < 0 || e.TokensOut < 0 {
		return fmt.Errorf("audit: byte and token counts must be non-negative")
	}
	if e.LatencyMS < 0 || e.ProxyOverheadMS < 0 {
		return fmt.Errorf("audit: latency values must be non-negative")
	}
	if e.Status < 100 || e.Status > 599 {
		return fmt.Errorf("audit: status must be between 100 and 599")
	}
	if _, ok := allowedActions[e.Action]; !ok {
		return fmt.Errorf("audit: action must be allow, block, mask, or review")
	}
	seenFlags := make(map[string]struct{}, len(e.PolicyFlags))
	for _, flag := range e.PolicyFlags {
		if _, exists := seenFlags[flag]; exists {
			return fmt.Errorf("audit: policy_flags contains duplicate %q", flag)
		}
		seenFlags[flag] = struct{}{}
	}
	return nil
}

// PayloadBytes returns the deterministic non-chain payload used by entry_hash.
func PayloadBytes(e *Entry) ([]byte, error) {
	if e == nil {
		return nil, errors.New("audit: nil entry")
	}
	payload := hashPayload{
		SchemaVersion:   e.SchemaVersion,
		TS:              e.TS,
		TraceID:         e.TraceID,
		SessionID:       e.SessionID,
		Tenant:          e.Tenant,
		UserHash:        e.UserHash,
		VKeyID:          e.VKeyID,
		VKeyMask:        e.VKeyMask,
		Model:           e.Model,
		ReqBytes:        e.ReqBytes,
		PromptHash:      e.PromptHash,
		PromptPreview:   e.PromptPreview,
		TokensIn:        e.TokensIn,
		TokensOut:       e.TokensOut,
		LatencyMS:       e.LatencyMS,
		ProxyOverheadMS: e.ProxyOverheadMS,
		Status:          e.Status,
		PolicyFlags:     e.PolicyFlags,
		Action:          e.Action,
		Upstream:        e.Upstream,
		ErrCode:         e.ErrCode,
	}
	if payload.PolicyFlags == nil {
		payload.PolicyFlags = []string{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, fmt.Errorf("audit: encode hash payload: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ComputeEntryHash implements SM3(seq|prev_hash|payload).
func ComputeEntryHash(hasher Hasher, seq uint64, prevHash string, e *Entry) (string, error) {
	payload, err := PayloadBytes(e)
	if err != nil {
		return "", err
	}
	preimage := make([]byte, 0, len(payload)+len(prevHash)+32)
	preimage = strconv.AppendUint(preimage, seq, 10)
	preimage = append(preimage, '|')
	preimage = append(preimage, prevHash...)
	preimage = append(preimage, '|')
	preimage = append(preimage, payload...)
	return hexDigest(hasher, preimage)
}

// DecodeEntryStrict rejects unknown, missing, duplicate or trailing JSON values.
func DecodeEntryStrict(data []byte) (*Entry, error) {
	fields, err := decodeTopLevelFields(data)
	if err != nil {
		return nil, err
	}
	if len(fields) != len(schemaFieldNames) {
		return nil, fmt.Errorf("audit: entry has %d top-level fields, want %d", len(fields), len(schemaFieldNames))
	}
	for _, name := range schemaFieldNames {
		if _, ok := fields[name]; !ok {
			return nil, fmt.Errorf("audit: entry is missing field %q", name)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var entry Entry
	if err := dec.Decode(&entry); err != nil {
		return nil, fmt.Errorf("audit: decode entry: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("audit: trailing JSON value after entry")
		}
		return nil, fmt.Errorf("audit: trailing JSON after entry: %w", err)
	}
	if err := entry.Validate(); err != nil {
		return nil, err
	}
	return &entry, nil
}

func decodeTopLevelFields(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("audit: decode JSON token: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("audit: entry must be a JSON object")
	}
	fields := make(map[string]json.RawMessage, len(schemaFieldNames))
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("audit: decode field name: %w", err)
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("audit: entry field name must be a string")
		}
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("audit: duplicate field %q", key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("audit: decode field %q: %w", key, err)
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("audit: close JSON object: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("audit: trailing JSON value after entry")
		}
		return nil, fmt.Errorf("audit: trailing JSON after entry: %w", err)
	}
	return fields, nil
}

func marshalEntry(e *Entry) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, fmt.Errorf("audit: encode entry: %w", err)
	}
	return buf.Bytes(), nil
}
