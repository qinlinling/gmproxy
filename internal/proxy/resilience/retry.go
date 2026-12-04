package resilience

import (
	"context"
	"errors"
	"net/http"
	"syscall"
	"time"
)

// RetryPolicy retries only requests that are safe to replay. POST requests are
// retried only when the caller supplied an Idempotency-Key.
type RetryPolicy struct {
	MaxAttempts       int
	Backoff           time.Duration
	RetryableStatus   func(status int) bool
	IdempotencyHeader string
}

func (p RetryPolicy) withDefaults() RetryPolicy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = 3
	}
	if p.Backoff < 0 {
		p.Backoff = 0
	}
	if p.RetryableStatus == nil {
		p.RetryableStatus = func(status int) bool {
			return status == http.StatusTooManyRequests ||
				status == http.StatusBadGateway ||
				status == http.StatusServiceUnavailable ||
				status == http.StatusGatewayTimeout
		}
	}
	if p.IdempotencyHeader == "" {
		p.IdempotencyHeader = "Idempotency-Key"
	}
	return p
}

func (p RetryPolicy) safeToReplay(r *http.Request) bool {
	if r == nil {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPut, http.MethodDelete:
		return true
	case http.MethodPost:
		return r.Header.Get(p.IdempotencyHeader) != ""
	default:
		return false
	}
}

func (p RetryPolicy) ShouldRetry(r *http.Request, attempt int, status int, err error) bool {
	p = p.withDefaults()
	if attempt >= p.MaxAttempts || !p.safeToReplay(r) {
		return false
	}
	if err != nil {
		// A refused connection is a deterministic availability failure and must
		// remain visible to callers. Cancellation is always caller-owned.
		return !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, context.Canceled)
	}
	return p.RetryableStatus(status)
}
