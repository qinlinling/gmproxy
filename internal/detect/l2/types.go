package l2

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Input is a safe, ephemeral audit-queue copy. Text is inspected in memory and
// is never included in Result, FuseEvent, Detail or logs.
type Input struct {
	Text          string
	TraceID       string
	SessionID     string
	Tenant        string
	VKeyID        string
	VKeyMask      string
	Model         string
	ExistingFlags []string
	Action        string
}

// Result is the stable L2 output contract consumed by M06/M07/M09/M10.
type Result struct {
	TraceID    string
	SessionID  string
	VKeyID     string
	InputHash  string
	Flags      []string
	Action     string
	Confidence float64
	Detail     string
	DetectedAt time.Time
}

// FuseEvent asks the policy/admin side to isolate a virtual key. It contains
// identifiers and reasons only, never prompt text or secrets.
type FuseEvent struct {
	EventID    string
	TraceID    string
	SessionID  string
	VKeyID     string
	ReasonFlag string
	Confidence float64
	CreatedAt  time.Time
}

// Config mirrors the frozen detection.l2_async policy without changing schema.
type Config struct {
	EntropyCheck      bool
	EntropyThreshold  float64
	AutoFuseOnInject  bool
	MinFuseConfidence float64
	QueueSize         int
	Workers           int
}

// DefaultConfig uses 实施文档 §3.1.3 defaults and can be disabled by policy.
func DefaultConfig() Config {
	return Config{
		EntropyCheck:      true,
		EntropyThreshold:  4.5,
		AutoFuseOnInject:  true,
		MinFuseConfidence: 0.85,
		QueueSize:         8192,
		Workers:           2,
	}
}

func normalizeConfig(config Config) Config {
	def := DefaultConfig()
	if config.EntropyThreshold <= 0 {
		config.EntropyThreshold = def.EntropyThreshold
	}
	if config.MinFuseConfidence <= 0 {
		config.MinFuseConfidence = def.MinFuseConfidence
	}
	if config.QueueSize <= 0 {
		config.QueueSize = def.QueueSize
	}
	if config.Workers <= 0 {
		config.Workers = def.Workers
	}
	return config
}

func hashInput(text, traceID string) string {
	sum := sha256.Sum256([]byte(traceID + "\x00" + text))
	return hex.EncodeToString(sum[:])
}

func appendUnique(dst []string, values ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, value := range dst {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		dst = append(dst, value)
	}
	return dst
}
