package resilience

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBreakerThreeFailuresOpenAndHalfOpen(t *testing.T) {
	now := time.Unix(1760000000, 0)
	breaker := NewBreaker(Config{
		FailureThreshold: 3,
		OpenTimeout:      30 * time.Second,
		Now:              func() time.Time { return now },
	})
	for i := 0; i < 3; i++ {
		release, err := breaker.Acquire()
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		release(false)
	}
	if got := breaker.State(); got != StateOpen {
		t.Fatalf("state = %s, want open", got)
	}
	if _, err := breaker.Acquire(); !errors.Is(err, ErrOpen) {
		t.Fatalf("open acquire err = %v, want ErrOpen", err)
	}

	now = now.Add(31 * time.Second)
	release, err := breaker.Acquire()
	if err != nil {
		t.Fatalf("half-open acquire: %v", err)
	}
	if got := breaker.State(); got != StateHalfOpen {
		t.Fatalf("state = %s, want half-open", got)
	}
	if _, err := breaker.Acquire(); !errors.Is(err, ErrOpen) {
		t.Fatalf("second half-open acquire err = %v, want ErrOpen", err)
	}
	release(true)
	if got := breaker.State(); got != StateClosed {
		t.Fatalf("state = %s, want closed", got)
	}
}

func TestRetryPolicyOnlyReplaysSafeRequests(t *testing.T) {
	policy := RetryPolicy{MaxAttempts: 3}
	post := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	if policy.ShouldRetry(post, 1, http.StatusServiceUnavailable, nil) {
		t.Fatal("POST without idempotency key was retried")
	}
	post.Header.Set("Idempotency-Key", "test-only")
	if !policy.ShouldRetry(post, 1, http.StatusServiceUnavailable, nil) {
		t.Fatal("idempotent POST was not retried")
	}
	get := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	if !policy.ShouldRetry(get, 2, http.StatusBadGateway, nil) {
		t.Fatal("GET was not retried")
	}
	if policy.ShouldRetry(get, 3, http.StatusBadGateway, nil) {
		t.Fatal("attempt limit was not enforced")
	}
}

func TestGroupIsolatesBreakers(t *testing.T) {
	group := NewGroup(Config{FailureThreshold: 1, OpenTimeout: time.Second})
	first := group.For("upstream-a")
	release, err := first.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	release(false)
	if _, err := group.For("upstream-a").Acquire(); !errors.Is(err, ErrOpen) {
		t.Fatalf("first breaker err = %v", err)
	}
	if _, err := group.For("upstream-b").Acquire(); err != nil {
		t.Fatalf("isolated breaker err = %v", err)
	}
}
