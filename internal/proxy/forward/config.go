package forward

import (
	"net"
	"net/http"
	"time"

	"gmproxy/internal/proxy/resilience"
)

const (
	defaultMaxIdleConns        = 256
	defaultMaxIdleConnsPerHost = 256
	copyBufferSize             = 32 << 10
)

// Config controls production defaults. Timeout is per upstream attempt and
// defaults to 30 seconds; RequestTimeout, when set, bounds all retries.
type Config struct {
	HTTPClient      *http.Client
	Timeout         time.Duration
	RequestTimeout  time.Duration
	MaxRequestBytes int64
	Retry           resilience.RetryPolicy
	Breaker         resilience.Config
	TraceHeader     string
	// IdempotencyHeader selects the local retry signal. Only the standard
	// Idempotency-Key header is forwarded upstream.
	IdempotencyHeader string
	UserAgent         string
	// AllowMockHeaders enables the mockllm controls for test deployments.
	AllowMockHeaders bool
}

func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	if c.MaxRequestBytes <= 0 {
		c.MaxRequestBytes = 8 << 20
	}
	if c.Retry.MaxAttempts <= 0 {
		c.Retry.MaxAttempts = 3
	}
	if c.Retry.Backoff < 0 {
		c.Retry.Backoff = 0
	}
	if c.Retry.RetryableStatus == nil {
		c.Retry.RetryableStatus = func(status int) bool {
			return status == http.StatusTooManyRequests ||
				status == http.StatusBadGateway ||
				status == http.StatusServiceUnavailable ||
				status == http.StatusGatewayTimeout
		}
	}
	if c.TraceHeader == "" {
		c.TraceHeader = defaultTraceHeader
	}
	if c.IdempotencyHeader == "" {
		c.IdempotencyHeader = "Idempotency-Key"
	}
	c.Retry.IdempotencyHeader = c.IdempotencyHeader
	if c.UserAgent == "" {
		c.UserAgent = "gmproxy-forward/1"
	}
	return c
}

func defaultHTTPClient(timeout time.Duration) *http.Client {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	// Retain enough upstream connections for concurrent gateway requests.
	// The net/http default of two idle connections per host causes avoidable
	// connect/close churn under sustained load and increases tail latency.
	transport.MaxIdleConns = defaultMaxIdleConns
	transport.MaxIdleConnsPerHost = defaultMaxIdleConnsPerHost
	transport.DisableCompression = true
	transport.ReadBufferSize = copyBufferSize
	transport.WriteBufferSize = copyBufferSize
	transport.ResponseHeaderTimeout = timeout
	return &http.Client{Transport: transport}
}
