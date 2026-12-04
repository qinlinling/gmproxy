package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Limiter implements a per-key token bucket plus a UTC natural-day token
// quota. The implementation is deterministic under its injected clock and
// safe for concurrent gateway requests.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{buckets: make(map[string]*bucket), now: now}
}

// Allow consumes one bucket token for a request and requestTokens from the
// natural-day quota. requestTokens <= 0 is treated as one token.
func (l *Limiter) Allow(key string, policy Policy, requestTokens int64) Decision {
	if requestTokens <= 0 {
		requestTokens = 1
	}
	if policy.QPS <= 0 || policy.Burst <= 0 || policy.DailyTokens <= 0 {
		return Decision{
			Allowed:    false,
			Code:       CodeRateLimited,
			Reason:     ReasonQPSExceeded,
			RetryAfter: time.Second,
		}
	}
	if requestTokens > policy.DailyTokens {
		return Decision{
			Allowed:    false,
			Code:       CodeRateLimited,
			Reason:     ReasonDailyQuotaExceeded,
			RetryAfter: nextDayDuration(l.now()),
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	day := now.UTC().Format("2006-01-02")
	state, ok := l.buckets[key]
	if !ok || state.day != day {
		state = &bucket{tokens: float64(policy.Burst), last: now, day: day}
		l.buckets[key] = state
	} else {
		elapsed := now.Sub(state.last).Seconds()
		if elapsed > 0 {
			state.tokens = math.Min(float64(policy.Burst), state.tokens+elapsed*policy.QPS)
			state.last = now
		}
	}

	if state.usedDaily+requestTokens > policy.DailyTokens {
		remaining := policy.DailyTokens - state.usedDaily
		if remaining < 0 {
			remaining = 0
		}
		return Decision{
			Allowed:         false,
			Code:            CodeRateLimited,
			Reason:          ReasonDailyQuotaExceeded,
			RetryAfter:      nextDayDuration(now),
			RemainingBucket: state.tokens,
			RemainingDaily:  remaining,
		}
	}
	if state.tokens < 1 {
		retry := time.Duration(math.Ceil((1 - state.tokens) / policy.QPS * float64(time.Second)))
		if retry < time.Millisecond {
			retry = time.Millisecond
		}
		return Decision{
			Allowed:         false,
			Code:            CodeRateLimited,
			Reason:          ReasonQPSExceeded,
			RetryAfter:      retry,
			RemainingBucket: state.tokens,
			RemainingDaily:  policy.DailyTokens - state.usedDaily,
		}
	}
	state.tokens--
	state.usedDaily += requestTokens
	return Decision{
		Allowed:         true,
		RemainingBucket: state.tokens,
		RemainingDaily:  policy.DailyTokens - state.usedDaily,
	}
}

// Reset clears all in-memory buckets. It is intended for deterministic tests
// and admin maintenance; normal daily reset happens automatically by UTC day.
func (l *Limiter) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buckets = make(map[string]*bucket)
}

func nextDayDuration(now time.Time) time.Duration {
	next := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day()+1, 0, 0, 0, 0, time.UTC)
	return next.Sub(now)
}
