package forward

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gmproxy/internal/proxy/resilience"
)

func benchmarkBody(size int) []byte {
	content := strings.Repeat("x", size)
	body := `{"model":"fin-llm","stream":false,"messages":[{"role":"user","content":"` + content + `"}]}`
	return []byte(body)
}

func benchmarkResponse(size int) []byte {
	return []byte(`{"content":"` + strings.Repeat("y", size) + `"}`)
}

func benchmarkForward(b *testing.B, payload int) {
	responseBody := benchmarkResponse(payload)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(responseBody)
	}))
	defer upstream.Close()

	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}}, Config{Timeout: 2 * time.Second})
	proxy := httptest.NewServer(service)
	defer proxy.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
	defer client.CloseIdleConnections()

	body := benchmarkBody(payload)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			resp.Body.Close()
			b.Fatal(err)
		}
		resp.Body.Close()
	}
}

func BenchmarkForward1K(b *testing.B)  { benchmarkForward(b, 1024) }
func BenchmarkForward16K(b *testing.B) { benchmarkForward(b, 16384) }

func TestShortSteadyForwardNoRefusedNoLeaks(t *testing.T) {
	responseBody := benchmarkResponse(1024)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(responseBody)
	}))
	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}}, Config{Timeout: 2 * time.Second})
	proxy := httptest.NewServer(service)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
	var closeOnce sync.Once
	closeServers := func() {
		closeOnce.Do(func() {
			client.CloseIdleConnections()
			service.client.CloseIdleConnections()
			proxy.Close()
			upstream.Close()
		})
	}
	defer closeServers()

	const workers, requests = 32, 1000
	body := benchmarkBody(1024)
	var failures atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < requests/workers; j++ {
				req, err := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", bytes.NewReader(body))
				if err != nil {
					failures.Add(1)
					continue
				}
				resp, err := client.Do(req)
				if err != nil {
					failures.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failures.Add(1)
				}
			}
		}()
	}
	before := runtime.NumGoroutine()
	close(start)
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("short steady failures = %d", failures.Load())
	}
	closeServers()
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	if after := runtime.NumGoroutine(); after > before+20 {
		t.Fatalf("goroutines before=%d after=%d", before, after)
	}
}

func TestConnectionRefusedIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	})}
	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: "http://127.0.0.1:1"}}, Config{
		HTTPClient: client,
		Timeout:    time.Second,
		Retry:      resilience.RetryPolicy{MaxAttempts: 3},
	})
	req := httptest.NewRequest(http.MethodPut, "/v1/chat/completions", bytes.NewReader(benchmarkBody(1)))
	req.Header.Set("Idempotency-Key", "test-only")
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, req)
	if calls.Load() != 1 {
		t.Fatalf("connection refused attempts = %d, want 1", calls.Load())
	}
	if recorder.code != http.StatusBadGateway || !strings.Contains(recorder.body.String(), "UPSTREAM_ERROR") {
		t.Fatalf("status=%d body=%s", recorder.code, recorder.body.String())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStreamCopyDoesNotRetainBuffers(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		for i := 0; i < 20; i++ {
			_, _ = io.WriteString(w, "data: "+strings.Repeat("z", 128)+"\n\n")
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()
	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: upstream.URL}}, Config{Timeout: time.Second})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"fin-llm","stream":true}`)))
	recorder := newTimedRecorder()
	service.ServeHTTP(recorder, req)
	if recorder.code != http.StatusOK || !strings.Contains(recorder.body.String(), "data: [DONE]") {
		t.Fatalf("status=%d body=%q", recorder.code, recorder.body.String())
	}
}

func TestRealMockShortSteady1K16K(t *testing.T) {
	if testing.Short() {
		t.Skip("real mock short steady skipped in short mode")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	binary := filepath.Join(t.TempDir(), "mockllm-stability.exe")
	build := exec.Command("go", "build", "-o", binary, "../../../cmd/mockllm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build M12 mock: %v\n%s", err, output)
	}
	cmd := exec.Command(binary, "-addr", addr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 32}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("M12 mock did not become ready: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "m12-mock", Endpoint: "http://" + addr}}, Config{
		Timeout:          2 * time.Second,
		Retry:            resilience.RetryPolicy{MaxAttempts: 1},
		AllowMockHeaders: true,
	})
	proxy := httptest.NewServer(service)
	defer proxy.Close()

	for _, payload := range []int{1024, 16384} {
		body := benchmarkBody(payload)
		const warmup, requests, workers = 32, 400, 8
		for i := 0; i < warmup; i++ {
			if status := realMockRequest(t, client, proxy.URL, body, payload); status != http.StatusOK {
				t.Fatalf("payload=%d warmup status=%d", payload, status)
			}
		}
		latencies := make([]time.Duration, requests)
		var next atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					index := int(next.Add(1)) - 1
					if index >= requests {
						return
					}
					started := time.Now()
					status := realMockRequest(t, client, proxy.URL, body, payload)
					latencies[index] = time.Since(started)
					if status != http.StatusOK {
						t.Errorf("payload=%d status=%d", payload, status)
					}
				}
			}()
		}
		wg.Wait()
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		p50 := latencies[len(latencies)*50/100]
		p95 := latencies[len(latencies)*95/100]
		t.Logf("MOCK_SHORT_STEADY payload=%d requests=%d concurrency=%d p50=%s p95=%s max=%s", payload, requests, workers, p50, p95, latencies[len(latencies)-1])
	}

	response, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("mock unavailable after steady load: %v", err)
	}
	_ = response.Body.Close()
}

func realMockRequest(t *testing.T, client *http.Client, baseURL string, body []byte, payload int) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Mock-Size", strconv.Itoa(payload))
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("real mock request: %v", err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatalf("real mock response: %v", err)
	}
	return response.StatusCode
}

type trackingReadCloser struct {
	*bytes.Reader
	closed atomic.Int32
}

func (b *trackingReadCloser) Close() error {
	b.closed.Add(1)
	return nil
}

func TestResponseBodiesAreClosed(t *testing.T) {
	var bodies []*trackingReadCloser
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := &trackingReadCloser{Reader: bytes.NewReader([]byte(`{"ok":true}`))}
		bodies = append(bodies, body)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}, "Content-Length": []string{"11"}},
			Body:       body,
		}, nil
	})}
	service := New(StaticResolver{"fin-llm": {Model: "fin-llm", Upstream: "mock", Endpoint: "http://127.0.0.1:1"}}, Config{
		HTTPClient: client,
		Timeout:    time.Second,
		Retry:      resilience.RetryPolicy{MaxAttempts: 1},
	})
	for i := 0; i < 64; i++ {
		request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(benchmarkBody(1)))
		recorder := newTimedRecorder()
		service.ServeHTTP(recorder, request)
		if recorder.code != http.StatusOK {
			t.Fatalf("request %d status=%d body=%s", i, recorder.code, recorder.body.String())
		}
	}
	for i, body := range bodies {
		if body.closed.Load() != 1 {
			t.Fatalf("response body %d close count=%d", i, body.closed.Load())
		}
	}
}
