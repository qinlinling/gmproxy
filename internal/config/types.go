package config

// Policy is the frozen v1.0 policy shape from 实施文档 §3.1.3. Do not add
// product fields without a schema decision and a versioned migration.
type Policy struct {
	Version   int         `json:"version"`
	Upstreams []Upstream  `json:"upstreams"`
	Detection Detection   `json:"detection"`
	Masking   Masking     `json:"masking"`
	Audit     AuditPolicy `json:"audit"`
	Session   Session     `json:"session"`
	RateLimit RateLimit   `json:"ratelimit"`
}

type Upstream struct {
	Name      string   `json:"name"`
	Endpoint  string   `json:"endpoint"`
	Models    []string `json:"models"`
	TimeoutMS int      `json:"timeout_ms"`
}

type Detection struct {
	L1Sync  L1Sync  `json:"l1_sync"`
	L2Async L2Async `json:"l2_async"`
}

type L1Sync struct {
	PIIPatterns     []string `json:"pii_patterns"`
	PromptInjection bool     `json:"prompt_injection"`
	MaxInputBytes   int      `json:"max_input_bytes"`
	RegexTimeoutMS  int      `json:"regex_timeout_ms"`
}

type L2Async struct {
	EntropyCheck     bool    `json:"entropy_check"`
	EntropyThreshold float64 `json:"entropy_threshold"`
	AutoFuseOnInject bool    `json:"auto_fuse_on_inject"`
}

type Masking struct {
	PromptPreviewLen int  `json:"prompt_preview_len"`
	StoreVault       bool `json:"store_vault"`
}

type AuditPolicy struct {
	QueueSize       int    `json:"queue_size"`
	BatchSize       int    `json:"batch_size"`
	FlushIntervalMS int    `json:"flush_interval_ms"`
	Overflow        string `json:"overflow"`
}

type Session struct {
	TTLMinutes      int `json:"ttl_minutes"`
	ReplayWindowSec int `json:"replay_window_sec"`
	NonceCacheMax   int `json:"nonce_cache_max"`
}

type RateLimit struct {
	DefaultQPS int `json:"default_qps"`
	Burst      int `json:"burst"`
}

// VersionedPolicy is an immutable snapshot. Consumers call Snapshot and retain
// the returned value; a replacement is published only after validation and
// persistence succeed.
type VersionedPolicy struct {
	Version int
	Policy  Policy
	RawYAML []byte
}
