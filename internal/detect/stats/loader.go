package stats

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoaderAPIVersion is the compatibility version for M07/M10 consumers.
const LoaderAPIVersion = "1.0.0"

// Label is the stable dataset class label used by M07/M10.
type Label string

const (
	LabelPositive Label = "positive"
	LabelNegative Label = "negative"
)

// Action is the stable expected-action vocabulary shared with audit.Entry.
type Action string

const (
	ActionAllow  Action = "allow"
	ActionMask   Action = "mask"
	ActionReview Action = "review"
	ActionBlock  Action = "block"
)

// Sample is the versioned D-015 detection sample contract.
// Text remains in testdata only and must never be copied into audit logs.
type Sample struct {
	ID             string `json:"id"`
	DatasetVersion string `json:"dataset_version"`
	Text           string `json:"text"`
	Expected       Action `json:"expected"`
	ExpectAction   Action `json:"expect_action"`
	Label          Label  `json:"label"`
	Category       string `json:"category"`
	Type           string `json:"type"`
	Variant        string `json:"variant"`
	Source         string `json:"source"`
	Notes          string `json:"notes"`
	Attribution    string `json:"attribution"`
}

// Dataset is a deterministic sample bundle loaded from JSONL files.
type Dataset struct {
	Version  string   `json:"dataset_version"`
	Positive []Sample `json:"positive"`
	Negative []Sample `json:"negative"`
}

// All returns positive samples followed by negative samples in file order.
func (d Dataset) All() []Sample {
	all := make([]Sample, 0, len(d.Positive)+len(d.Negative))
	all = append(all, d.Positive...)
	all = append(all, d.Negative...)
	return all
}

// LoadJSONL loads one JSONL sample file with bounded line sizes and strict
// required-field validation. Unknown fields are accepted for compatible
// metadata evolution.
func LoadJSONL(path string) ([]Sample, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("detect stats: open samples: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var samples []Sample
	seen := make(map[string]struct{})
	line := 0
	for scanner.Scan() {
		line++
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		var sample Sample
		decoder := json.NewDecoder(bytes.NewReader(raw))
		if err := decoder.Decode(&sample); err != nil {
			return nil, fmt.Errorf("detect stats: %s:%d decode: %w", path, line, err)
		}
		if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			if err == nil {
				return nil, fmt.Errorf("detect stats: %s:%d trailing JSON value", path, line)
			}
			return nil, fmt.Errorf("detect stats: %s:%d trailing JSON: %w", path, line, err)
		}
		if err := sample.Validate(); err != nil {
			return nil, fmt.Errorf("detect stats: %s:%d: %w", path, line, err)
		}
		if _, exists := seen[sample.ID]; exists {
			return nil, fmt.Errorf("detect stats: %s:%d duplicate sample id %q", path, line, sample.ID)
		}
		seen[sample.ID] = struct{}{}
		samples = append(samples, sample)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("detect stats: scan samples: %w", err)
	}
	return samples, nil
}

// LoadDir loads the canonical positive.jsonl and negative.jsonl bundle and
// validates that the dataset contains at least 100 samples of each label.
func LoadDir(dir string) (Dataset, error) {
	positive, err := LoadJSONL(filepath.Join(dir, "positive.jsonl"))
	if err != nil {
		return Dataset{}, err
	}
	negative, err := LoadJSONL(filepath.Join(dir, "negative.jsonl"))
	if err != nil {
		return Dataset{}, err
	}
	if len(positive) < 100 {
		return Dataset{}, fmt.Errorf("detect stats: positive sample count %d is below 100", len(positive))
	}
	if len(negative) < 100 {
		return Dataset{}, fmt.Errorf("detect stats: negative sample count %d is below 100", len(negative))
	}
	for _, sample := range positive {
		if sample.Label != LabelPositive {
			return Dataset{}, fmt.Errorf("detect stats: %s is in positive.jsonl but label=%q", sample.ID, sample.Label)
		}
	}
	for _, sample := range negative {
		if sample.Label != LabelNegative {
			return Dataset{}, fmt.Errorf("detect stats: %s is in negative.jsonl but label=%q", sample.ID, sample.Label)
		}
	}
	version := positive[0].DatasetVersion
	for _, sample := range append(append([]Sample{}, positive...), negative...) {
		if sample.DatasetVersion != version {
			return Dataset{}, fmt.Errorf("detect stats: mixed dataset versions %q and %q", version, sample.DatasetVersion)
		}
	}
	return Dataset{Version: version, Positive: positive, Negative: negative}, nil
}

// Validate checks the stable sample and label API invariants.
func (s Sample) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return errors.New("id is required")
	}
	if strings.TrimSpace(s.Text) == "" {
		return errors.New("text is required")
	}
	if strings.TrimSpace(s.DatasetVersion) == "" {
		return errors.New("dataset_version is required")
	}
	if strings.TrimSpace(s.Category) == "" || s.Category != s.Type {
		return errors.New("category and type must be non-empty and identical")
	}
	if strings.TrimSpace(s.Variant) == "" {
		return errors.New("variant is required")
	}
	if strings.TrimSpace(s.Source) == "" {
		return errors.New("source is required")
	}
	if strings.TrimSpace(s.Notes) == "" {
		return errors.New("notes is required")
	}
	if strings.TrimSpace(s.Attribution) == "" {
		return errors.New("attribution is required")
	}
	if s.Expected != s.ExpectAction {
		return errors.New("expected and expect_action must be identical")
	}
	switch s.Expected {
	case ActionAllow, ActionMask, ActionReview, ActionBlock:
	default:
		return fmt.Errorf("invalid expected action %q", s.Expected)
	}
	switch s.Label {
	case LabelPositive:
		if s.Expected == ActionAllow {
			return errors.New("positive sample cannot expect allow")
		}
	case LabelNegative:
		if s.Expected != ActionAllow {
			return errors.New("negative sample must expect allow")
		}
	default:
		return fmt.Errorf("invalid label %q", s.Label)
	}
	return nil
}

// ParseLabel provides the stable text-to-label API for external consumers.
func ParseLabel(value string) (Label, error) {
	switch Label(strings.ToLower(strings.TrimSpace(value))) {
	case LabelPositive:
		return LabelPositive, nil
	case LabelNegative:
		return LabelNegative, nil
	default:
		return "", fmt.Errorf("detect stats: invalid label %q", value)
	}
}

// ExpectedPositive reports whether a sample must be detected as abnormal.
func (s Sample) ExpectedPositive() bool {
	return s.Label == LabelPositive
}

// VerifyManifest checks canonical JSONL checksums and row counts against
// manifest.json without introducing a second dataset source of truth.
func VerifyManifest(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("detect stats: read manifest: %w", err)
	}
	var manifest struct {
		Files map[string]struct {
			SHA256 string `json:"sha256"`
			Rows   int    `json:"rows"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("detect stats: decode manifest: %w", err)
	}
	names := make([]string, 0, len(manifest.Files))
	for name := range manifest.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		want := manifest.Files[name]
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("detect stats: read %s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want.SHA256 {
			return fmt.Errorf("detect stats: %s checksum mismatch: got %s want %s", name, got, want.SHA256)
		}
		if want.Rows > 0 && strings.HasSuffix(name, ".jsonl") {
			rows, err := LoadJSONL(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			if len(rows) != want.Rows {
				return fmt.Errorf("detect stats: %s row count mismatch: got %d want %d", name, len(rows), want.Rows)
			}
		}
	}
	return nil
}
