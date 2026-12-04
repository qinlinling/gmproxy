package ratelimit

import "time"

// Policy is the per-key token bucket and daily token quota configuration.
// Burst is supplied by policy configuration because it is intentionally not a
// Virtual Key schema v1.0 product field.
type Policy struct {
	QPS         float64
	Burst       int
	DailyTokens int64
}

// Decision is the stable result consumed by the gateway's 429 response mapper.
// Code is always RATE_LIMITED for denials; Reason identifies the exact cause.
type Decision struct {
	Allowed         bool          `json:"allowed"`
	Code            string        `json:"code,omitempty"`
	Reason          string        `json:"reason,omitempty"`
	RetryAfter      time.Duration `json:"retry_after"`
	RemainingBucket float64       `json:"remaining_bucket"`
	RemainingDaily  int64         `json:"remaining_daily"`
}

const (
	CodeRateLimited          = "RATE_LIMITED"
	ReasonQPSExceeded        = "RATE_LIMITED_QPS"
	ReasonDailyQuotaExceeded = "RATE_LIMITED_DAILY_TOKEN_QUOTA"
)

type bucket struct {
	tokens    float64
	last      time.Time
	day       string
	usedDaily int64
}
