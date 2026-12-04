package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultContentBytes = 24
	maxContentBytes     = 1 << 20
	maxChunks           = 4096
	maxDelay            = 5 * time.Second
	maxStreamDelay      = 30 * time.Second
	createdUnix         = int64(1760000000)
	alphabet            = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ."
)

type handlerConfig struct {
	defaultDelay      time.Duration
	defaultChunkDelay time.Duration
}

type Option func(*handlerConfig)

func WithDefaultDelay(delay time.Duration) Option {
	return func(c *handlerConfig) { c.defaultDelay = clampDuration(delay, 0, maxDelay) }
}

func WithDefaultChunkDelay(delay time.Duration) Option {
	return func(c *handlerConfig) { c.defaultChunkDelay = clampDuration(delay, 0, maxDelay) }
}

type mockHandler struct {
	logger *slog.Logger
	config handlerConfig
	seq    atomic.Uint64
}

func NewHandler(logger *slog.Logger, options ...Option) http.Handler {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cfg := handlerConfig{}
	for _, option := range options {
		option(&cfg)
	}
	return &mockHandler{logger: logger, config: cfg}
}

type chatRequest struct {
	Model          string          `json:"model"`
	Stream         bool            `json:"stream"`
	Messages       []chatMessage   `json:"messages"`
	MockSize       json.RawMessage `json:"mock_size"`
	MockDelayMS    json.RawMessage `json:"mock_delay_ms"`
	MockChunkDelay json.RawMessage `json:"mock_chunk_delay_ms"`
	MockChunks     json.RawMessage `json:"mock_chunks"`
	MockFailure    json.RawMessage `json:"mock_failure"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type requestSettings struct {
	model        string
	stream       bool
	contentBytes int
	chunks       int
	delay        time.Duration
	chunkDelay   time.Duration
	failure      string
}

func (h *mockHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestID := fmt.Sprintf("mock-%06d", h.seq.Add(1))
	status := http.StatusOK
	mode := "normal"
	contentBytes := 0
	chunks := 0
	failure := "none"

	defer func() {
		h.logger.Info(
			"mock request",
			"request_id", requestID,
			"method", r.Method,
			"route", r.URL.Path,
			"mode", mode,
			"failure", failure,
			"content_bytes", contentBytes,
			"chunks", chunks,
			"status", status,
			"duration_ms", time.Since(started).Milliseconds(),
			"mock_only", true,
		)
	}()

	switch {
	case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "mock": true})
		return
	case r.URL.Path == "/v1/models" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "list",
			"data": []map[string]any{
				{"id": "mock-normal", "object": "model", "created": createdUnix, "owned_by": "mockllm"},
				{"id": "mock-1k", "object": "model", "created": createdUnix, "owned_by": "mockllm"},
				{"id": "mock-16k", "object": "model", "created": createdUnix, "owned_by": "mockllm"},
				{"id": "mock-sse", "object": "model", "created": createdUnix, "owned_by": "mockllm"},
			},
		})
		return
	case r.URL.Path == "/v1/chat/completions" && r.Method == http.MethodPost:
	default:
		status = http.StatusNotFound
		writeOpenAIError(w, status, "not_found", "route not found", "route")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request chatRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&request); err != nil {
		status = http.StatusBadRequest
		writeOpenAIError(w, status, "invalid_request_error", "request body must be valid JSON", "body")
		return
	}

	settings, err := resolveSettings(r, request, h.config)
	if err != nil {
		status = http.StatusBadRequest
		writeOpenAIError(w, status, "invalid_request_error", err.Error(), "mock_settings")
		return
	}
	mode = "normal"
	if settings.stream {
		mode = "sse"
	}
	failure = settings.failure
	contentBytes = settings.contentBytes
	chunks = 1
	if settings.stream {
		chunks = settings.chunks
	}

	if err := sleepContext(r.Context(), settings.delay); err != nil {
		status = http.StatusRequestTimeout
		return
	}

	if status, ok := failureHTTPStatus(settings.failure); ok {
		writeFailure(w, status, settings.failure)
		return
	}

	content := deterministicContent(settings.contentBytes)
	if settings.stream {
		writeSSE(w, r, settings, content, requestID)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":      requestID,
		"object":  "chat.completion",
		"created": createdUnix,
		"model":   settings.model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]string{"role": "assistant", "content": string(content)},
			"finish_reason": "stop",
		}},
		"usage": map[string]int{
			"prompt_tokens":     0,
			"completion_tokens": settings.contentBytes / 4,
			"total_tokens":      settings.contentBytes / 4,
		},
	})
}

func resolveSettings(r *http.Request, body chatRequest, cfg handlerConfig) (requestSettings, error) {
	settings := requestSettings{
		model:      firstNonEmpty(body.Model, modelFromQuery(r), "mock-normal"),
		stream:     body.Stream,
		chunks:     4,
		delay:      cfg.defaultDelay,
		chunkDelay: cfg.defaultChunkDelay,
		failure:    "none",
	}

	switch {
	case strings.EqualFold(settings.model, "mock-1k"):
		settings.contentBytes = 1024
	case strings.EqualFold(settings.model, "mock-16k"):
		settings.contentBytes = 16384
	case strings.EqualFold(settings.model, "mock-sse"):
		settings.contentBytes = 1024
		settings.stream = true
	default:
		settings.contentBytes = defaultContentBytes
	}

	if raw, ok := rawFromBody(body.MockSize); ok {
		size, err := parseSize(raw)
		if err != nil {
			return requestSettings{}, err
		}
		settings.contentBytes = size
	}
	if raw, ok := rawFromBody(body.MockDelayMS); ok {
		delay, err := parseDurationMS(raw)
		if err != nil {
			return requestSettings{}, err
		}
		settings.delay = delay
	}
	if raw, ok := rawFromBody(body.MockChunkDelay); ok {
		delay, err := parseDurationMS(raw)
		if err != nil {
			return requestSettings{}, err
		}
		settings.chunkDelay = delay
	}
	if raw, ok := rawFromBody(body.MockChunks); ok {
		chunks, err := parseChunks(raw)
		if err != nil {
			return requestSettings{}, err
		}
		settings.chunks = chunks
	}
	if raw, ok := rawFromBody(body.MockFailure); ok {
		failure, err := parseFailure(raw)
		if err != nil {
			return requestSettings{}, err
		}
		settings.failure = failure
	}

	if value := firstNonEmpty(r.Header.Get("X-Mock-Size"), r.URL.Query().Get("mock_size")); value != "" {
		size, err := parseSize(value)
		if err != nil {
			return requestSettings{}, err
		}
		settings.contentBytes = size
	}
	if value := firstNonEmpty(r.Header.Get("X-Mock-Delay-Ms"), r.URL.Query().Get("mock_delay_ms")); value != "" {
		delay, err := parseDurationMS(value)
		if err != nil {
			return requestSettings{}, err
		}
		settings.delay = delay
	}
	if value := firstNonEmpty(r.Header.Get("X-Mock-Chunk-Delay-Ms"), r.URL.Query().Get("mock_chunk_delay_ms")); value != "" {
		delay, err := parseDurationMS(value)
		if err != nil {
			return requestSettings{}, err
		}
		settings.chunkDelay = delay
	}
	if value := firstNonEmpty(r.Header.Get("X-Mock-Chunks"), r.URL.Query().Get("mock_chunks")); value != "" {
		chunks, err := parseChunks(value)
		if err != nil {
			return requestSettings{}, err
		}
		settings.chunks = chunks
	}
	if value := firstNonEmpty(r.Header.Get("X-Mock-Failure"), r.URL.Query().Get("mock_failure")); value != "" {
		failure, err := parseFailure(value)
		if err != nil {
			return requestSettings{}, err
		}
		settings.failure = failure
	}
	if value := firstNonEmpty(r.Header.Get("X-Mock-Stream"), r.URL.Query().Get("stream")); value != "" {
		stream, err := strconv.ParseBool(value)
		if err != nil {
			return requestSettings{}, fmt.Errorf("stream must be true or false")
		}
		settings.stream = stream
	}

	if len(settings.model) > 128 {
		return requestSettings{}, fmt.Errorf("model must be at most 128 bytes")
	}
	if settings.contentBytes < 1 || settings.contentBytes > maxContentBytes {
		return requestSettings{}, fmt.Errorf("mock_size must be between 1 and %d bytes", maxContentBytes)
	}
	if settings.stream && settings.chunks > settings.contentBytes {
		settings.chunks = settings.contentBytes
	}
	if settings.chunks < 1 || settings.chunks > maxChunks {
		return requestSettings{}, fmt.Errorf("mock_chunks must be between 1 and %d", maxChunks)
	}
	if settings.stream && settings.failure != "none" && settings.failure != "sse_midstream" {
		return requestSettings{}, fmt.Errorf("failure %q is not valid for SSE; use sse_midstream or a non-stream request", settings.failure)
	}
	if !settings.stream && settings.failure == "sse_midstream" {
		return requestSettings{}, fmt.Errorf("failure sse_midstream requires stream=true")
	}
	if total := settings.delay + time.Duration(settings.chunks-1)*settings.chunkDelay; total > maxStreamDelay {
		return requestSettings{}, fmt.Errorf("total simulated stream delay must not exceed %s", maxStreamDelay)
	}
	return settings, nil
}

func writeSSE(w http.ResponseWriter, r *http.Request, settings requestSettings, content []byte, requestID string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeOpenAIError(w, http.StatusInternalServerError, "streaming_unavailable", "streaming is unavailable", "stream")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Mock", "true")
	w.Header().Set("X-Mock-Content-Bytes", strconv.Itoa(settings.contentBytes))
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	offset := 0
	base := len(content) / settings.chunks
	remainder := len(content) % settings.chunks
	for i := 0; i < settings.chunks; i++ {
		if i > 0 {
			if err := sleepContext(r.Context(), settings.chunkDelay); err != nil {
				return
			}
		}
		length := base
		if i < remainder {
			length++
		}
		chunk := content[offset : offset+length]
		offset += length
		payload, _ := json.Marshal(map[string]any{
			"id":      requestID,
			"object":  "chat.completion.chunk",
			"created": createdUnix,
			"model":   settings.model,
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]string{"role": "assistant", "content": string(chunk)},
				"finish_reason": nil,
			}},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
		if settings.failure == "sse_midstream" && i == 0 {
			return
		}
	}

	payload, _ := json.Marshal(map[string]any{
		"id":      requestID,
		"object":  "chat.completion.chunk",
		"created": createdUnix,
		"model":   settings.model,
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]string{},
			"finish_reason": "stop",
		}},
	})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	flusher.Flush()
}

func deterministicContent(size int) []byte {
	content := make([]byte, size)
	for i := range content {
		content[i] = alphabet[(i*17+size)%len(alphabet)]
	}
	return content
}

func parseSize(raw string) (int, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	multiplier := 1
	switch {
	case strings.HasSuffix(value, "kb"):
		multiplier = 1024
		value = strings.TrimSuffix(value, "kb")
	case strings.HasSuffix(value, "bytes"):
		value = strings.TrimSuffix(value, "bytes")
	}
	size, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("mock_size must be an integer byte count or use kb suffix")
	}
	size *= multiplier
	if size < 1 || size > maxContentBytes {
		return 0, fmt.Errorf("mock_size must be between 1 and %d bytes", maxContentBytes)
	}
	return size, nil
}

func parseDurationMS(raw string) (time.Duration, error) {
	ms, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("delay values must be integer milliseconds")
	}
	delay := time.Duration(ms) * time.Millisecond
	if delay < 0 || delay > maxDelay {
		return 0, fmt.Errorf("delay must be between 0 and %d milliseconds", maxDelay/time.Millisecond)
	}
	return delay, nil
}

func parseFailure(raw string) (string, error) {
	failure := strings.ToLower(strings.TrimSpace(raw))
	switch failure {
	case "none", "bad_request", "unauthorized", "forbidden", "not_found", "timeout",
		"rate_limit", "internal", "bad_gateway", "unavailable", "malformed_json",
		"sse_midstream":
		return failure, nil
	default:
		return "", fmt.Errorf("mock_failure must be one of none, bad_request, unauthorized, forbidden, not_found, timeout, rate_limit, internal, bad_gateway, unavailable, malformed_json, sse_midstream")
	}
}

func failureHTTPStatus(failure string) (int, bool) {
	switch failure {
	case "bad_request":
		return http.StatusBadRequest, true
	case "unauthorized":
		return http.StatusUnauthorized, true
	case "forbidden":
		return http.StatusForbidden, true
	case "not_found":
		return http.StatusNotFound, true
	case "timeout":
		return http.StatusGatewayTimeout, true
	case "rate_limit":
		return http.StatusTooManyRequests, true
	case "internal":
		return http.StatusInternalServerError, true
	case "bad_gateway":
		return http.StatusBadGateway, true
	case "unavailable":
		return http.StatusServiceUnavailable, true
	case "malformed_json":
		return http.StatusInternalServerError, true
	default:
		return 0, false
	}
}

func writeFailure(w http.ResponseWriter, status int, failure string) {
	if failure == "malformed_json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Mock", "true")
		w.Header().Set("X-Mock-Failure", failure)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"message":"mock malformed response"`)
		return
	}
	w.Header().Set("X-Mock", "true")
	w.Header().Set("X-Mock-Failure", failure)
	writeOpenAIError(w, status, failure, "mock upstream fault: "+failure, "mock_failure")
}

func parseChunks(raw string) (int, error) {
	chunks, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("mock_chunks must be an integer")
	}
	if chunks < 1 || chunks > maxChunks {
		return 0, fmt.Errorf("mock_chunks must be between 1 and %d", maxChunks)
	}
	return chunks, nil
}

func rawFromBody(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return string(raw), true
	}
	switch typed := value.(type) {
	case string:
		return typed, true
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(typed), true
	default:
		return string(raw), true
	}
}

func modelFromQuery(r *http.Request) string {
	return r.URL.Query().Get("model")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func clampDuration(value, minimum, maximum time.Duration) time.Duration {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func sleepContext(ctx interface{ Done() <-chan struct{} }, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("request canceled")
	case <-timer.C:
		return nil
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeOpenAIError(w http.ResponseWriter, status int, code, message, parameter string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"message":   message,
			"type":      "invalid_request_error",
			"parameter": parameter,
			"code":      code,
		},
	})
}
