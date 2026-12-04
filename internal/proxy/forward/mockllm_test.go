package forward

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM12MockHTTPIntegration is a real HTTP integration check against the
// read-only M12 deterministic mock upstream. It is explicitly MOCK evidence,
// not a security or performance acceptance result.
func TestM12MockHTTPIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("M12 mock HTTP integration skipped in short mode")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	binary := filepath.Join(t.TempDir(), "mockllm-test.exe")
	build := exec.Command("go", "build", "-o", binary, "../../../cmd/mockllm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build M12 mock: %v\n%s", err, output)
	}

	cmd := exec.Command(binary, "-addr", addr)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start M12 mock: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	deadline := time.Now().Add(5 * time.Second)
	client := &http.Client{Timeout: 250 * time.Millisecond}
	for {
		response, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("M12 mock did not become ready: %v\n%s", err, stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	service := testService(t, "http://"+addr, Config{Timeout: 2 * time.Second, AllowMockHeaders: true})

	normalBody, _ := json.Marshal(map[string]any{
		"model":    "mock-normal",
		"messages": []any{map[string]string{"role": "user", "content": "test"}},
	})
	normal := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(normalBody))
	normal.Header.Set("X-Mock-Size", "16")
	normalRecorder := newTimedRecorder()
	service.ServeHTTP(normalRecorder, normal)
	if normalRecorder.code != http.StatusOK || !strings.Contains(normalRecorder.body.String(), `"content"`) {
		t.Fatalf("M12 normal status=%d body=%s stderr=%s", normalRecorder.code, normalRecorder.body.String(), stderr.String())
	}

	streamBody, _ := json.Marshal(map[string]any{
		"model":    "mock-sse",
		"stream":   true,
		"messages": []any{map[string]string{"role": "user", "content": "test"}},
	})
	stream := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(streamBody))
	stream.Header.Set("X-Mock-Size", "64")
	stream.Header.Set("X-Mock-Chunks", "3")
	stream.Header.Set("X-Mock-Chunk-Delay-Ms", "5")
	streamRecorder := newTimedRecorder()
	service.ServeHTTP(streamRecorder, stream)
	if streamRecorder.code != http.StatusOK {
		t.Fatalf("M12 stream status=%d body=%s stderr=%s", streamRecorder.code, streamRecorder.body.String(), stderr.String())
	}
	if streamRecorder.header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("M12 stream content-type=%q", streamRecorder.header.Get("Content-Type"))
	}
	if !strings.Contains(streamRecorder.body.String(), "data: [DONE]") {
		t.Fatalf("M12 stream body=%q", streamRecorder.body.String())
	}
	if len(streamRecorder.flushes) < 3 {
		t.Fatalf("M12 stream flushes=%d", len(streamRecorder.flushes))
	}
}
