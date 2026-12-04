package audit

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ChainIssue identifies one offline verification failure.
type ChainIssue struct {
	Line     int    `json:"line"`
	Code     string `json:"code"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Message  string `json:"message"`
}

// ChainReport is the machine-readable result returned by auditverify.
type ChainReport struct {
	OK       bool         `json:"ok"`
	Entries  int          `json:"entries"`
	LastHash string       `json:"last_hash"`
	Issues   []ChainIssue `json:"issues"`
}

const (
	IssueMalformedJSON = "MALFORMED_JSON"
	IssueSchema        = "SCHEMA_MISMATCH"
	IssueSequence      = "SEQUENCE_MISMATCH"
	IssuePrevHash      = "PREV_HASH_MISMATCH"
	IssueEntryHash     = "ENTRY_HASH_MISMATCH"
	IssueBlankLine     = "BLANK_LINE"
)

// VerifyChain validates schema fields, contiguous seq and every SM3 chain link.
func VerifyChain(reader io.Reader, hasher Hasher) ChainReport {
	report := ChainReport{OK: true, LastHash: GenesisHash}
	if hasher == nil {
		report.OK = false
		report.Issues = append(report.Issues, ChainIssue{Line: 0, Code: IssueEntryHash, Message: "hasher is required"})
		return report
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	expectedSeq := uint64(1)
	expectedPrev := GenesisHash
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{Line: lineNo, Code: IssueBlankLine, Message: "blank JSONL line"})
			continue
		}
		entry, err := DecodeEntryStrict([]byte(raw))
		if err != nil {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{
				Line:    lineNo,
				Code:    IssueSchema,
				Message: err.Error(),
			})
			continue
		}
		if entry.Seq != expectedSeq {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{
				Line:     lineNo,
				Code:     IssueSequence,
				Expected: fmt.Sprintf("%d", expectedSeq),
				Actual:   fmt.Sprintf("%d", entry.Seq),
				Message:  "sequence is not contiguous",
			})
		}
		if entry.PrevHash != expectedPrev {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{
				Line:     lineNo,
				Code:     IssuePrevHash,
				Expected: expectedPrev,
				Actual:   entry.PrevHash,
				Message:  "prev_hash does not match previous entry",
			})
		}
		computed, hashErr := ComputeEntryHash(hasher, entry.Seq, entry.PrevHash, entry)
		if hashErr != nil {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{Line: lineNo, Code: IssueEntryHash, Message: hashErr.Error()})
		} else if computed != entry.EntryHash {
			report.OK = false
			report.Issues = append(report.Issues, ChainIssue{
				Line:     lineNo,
				Code:     IssueEntryHash,
				Expected: computed,
				Actual:   entry.EntryHash,
				Message:  "entry_hash does not match seq|prev_hash|payload",
			})
		}
		expectedSeq = entry.Seq + 1
		expectedPrev = entry.EntryHash
		report.Entries = int(entry.Seq)
		report.LastHash = entry.EntryHash
	}
	if err := scanner.Err(); err != nil {
		report.OK = false
		report.Issues = append(report.Issues, ChainIssue{Line: lineNo + 1, Code: IssueMalformedJSON, Message: err.Error()})
	}
	return report
}

// JSONLStore owns one append-only chain file. All writes are serialized so
// concurrent enqueues receive unique contiguous sequence numbers.
type JSONLStore struct {
	path     string
	file     *os.File
	hasher   Hasher
	tipSeq   uint64
	tipHash  string
	repaired bool
}

// OpenJSONLStore opens or creates a chain, verifies all complete existing
// lines, and repairs only a trailing partial line left by a crash.
func OpenJSONLStore(path string, hasher Hasher) (*JSONLStore, error) {
	if path == "" {
		return nil, errors.New("audit: JSONL path is required")
	}
	if hasher == nil {
		return nil, errors.New("audit: hasher is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create audit directory: %w", err)
	}
	repaired, err := repairTrailingPartialLine(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open JSONL store: %w", err)
	}
	store := &JSONLStore{path: path, file: file, hasher: hasher, tipHash: GenesisHash, repaired: repaired}
	if err := store.loadTip(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return store, nil
}

func (s *JSONLStore) loadTip() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("audit: read existing chain: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	report := VerifyChain(strings.NewReader(string(data)), s.hasher)
	if !report.OK {
		first := report.Issues[0]
		return fmt.Errorf("audit: existing chain is invalid at line %d (%s): %s", first.Line, first.Code, first.Message)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	last, err := DecodeEntryStrict([]byte(lines[len(lines)-1]))
	if err != nil {
		return fmt.Errorf("audit: decode chain tip: %w", err)
	}
	s.tipSeq = last.Seq
	s.tipHash = last.EntryHash
	return nil
}

// Append assigns seq and entry_hash, then durably appends one JSONL batch.
func (s *JSONLStore) Append(entries []*Entry) error {
	if len(entries) == 0 {
		return nil
	}
	if s == nil || s.file == nil {
		return errors.New("audit: JSONL store is closed")
	}
	nextSeq := s.tipSeq
	prevHash := s.tipHash
	lines := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return errors.New("audit: cannot append nil entry")
		}
		chained := *entry
		chained.SchemaVersion = 1
		chained.Seq = nextSeq + 1
		chained.PrevHash = prevHash
		hash, err := ComputeEntryHash(s.hasher, chained.Seq, chained.PrevHash, &chained)
		if err != nil {
			return err
		}
		chained.EntryHash = hash
		if err := chained.Validate(); err != nil {
			return err
		}
		line, err := marshalEntry(&chained)
		if err != nil {
			return err
		}
		lines = append(lines, line)
		nextSeq = chained.Seq
		prevHash = chained.EntryHash
	}
	var payload []byte
	for _, line := range lines {
		payload = append(payload, line...)
	}
	n, err := s.file.Write(payload)
	if err != nil {
		return fmt.Errorf("audit: append JSONL: %w", err)
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("audit: sync JSONL: %w", err)
	}
	s.tipSeq = nextSeq
	s.tipHash = prevHash
	return nil
}

// Tip returns the current persisted sequence and hash.
func (s *JSONLStore) Tip() (uint64, string) {
	if s == nil {
		return 0, GenesisHash
	}
	return s.tipSeq, s.tipHash
}

// Repaired reports whether a trailing partial line was removed on open.
func (s *JSONLStore) Repaired() bool {
	return s != nil && s.repaired
}

// Close flushes and closes the JSONL file.
func (s *JSONLStore) Close() error {
	if s == nil || s.file == nil {
		return nil
	}
	err := s.file.Sync()
	closeErr := s.file.Close()
	s.file = nil
	if err != nil {
		return fmt.Errorf("audit: sync JSONL on close: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("audit: close JSONL: %w", closeErr)
	}
	return nil
}

func repairTrailingPartialLine(path string) (bool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, fmt.Errorf("audit: open JSONL for repair: %w", err)
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("audit: stat JSONL: %w", err)
	}
	size := stat.Size()
	if size == 0 {
		return false, nil
	}
	last := make([]byte, 1)
	if _, err := file.ReadAt(last, size-1); err != nil {
		return false, fmt.Errorf("audit: inspect JSONL tail: %w", err)
	}
	if last[0] == '\n' {
		return false, nil
	}
	cut := size - 1
	for cut > 0 {
		b := make([]byte, 1)
		if _, err := file.ReadAt(b, cut-1); err != nil {
			return false, fmt.Errorf("audit: scan JSONL tail: %w", err)
		}
		if b[0] == '\n' {
			break
		}
		cut--
	}
	if err := file.Truncate(cut); err != nil {
		return false, fmt.Errorf("audit: repair JSONL tail: %w", err)
	}
	return true, nil
}
