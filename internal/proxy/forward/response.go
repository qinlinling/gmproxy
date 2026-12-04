package forward

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"gmproxy/internal/proxy/sse"
)

var (
	copyBufferPools = [...]sync.Pool{
		{New: func() any {
			buffer := make([]byte, 1<<10)
			return &buffer
		}},
		{New: func() any {
			buffer := make([]byte, 16<<10)
			return &buffer
		}},
		{New: func() any {
			buffer := make([]byte, copyBufferSize)
			return &buffer
		}},
	}
)

func acquireCopyBuffer(contentLength int64) *[]byte {
	switch {
	case contentLength >= 0 && contentLength <= 1<<10:
		return copyBufferPools[0].Get().(*[]byte)
	case contentLength >= 0 && contentLength <= 16<<10:
		return copyBufferPools[1].Get().(*[]byte)
	default:
		return copyBufferPools[2].Get().(*[]byte)
	}
}

func releaseCopyBuffer(buffer *[]byte) {
	switch cap(*buffer) {
	case 1 << 10:
		copyBufferPools[0].Put(buffer)
	case 16 << 10:
		copyBufferPools[1].Put(buffer)
	case copyBufferSize:
		copyBufferPools[2].Put(buffer)
	}
}

func copyResponse(w http.ResponseWriter, response *http.Response, traceID string) (int64, error) {
	copyAllowedHeaders(w.Header(), response.Header, func(name string) bool {
		switch name {
		case "Content-Type", "Content-Encoding", "Content-Length", "Content-Range", "Retry-After":
			return true
		default:
			return false
		}
	})
	w.Header().Set("X-Trace-Id", traceID)
	w.WriteHeader(response.StatusCode)
	bufferPtr := acquireCopyBuffer(response.ContentLength)
	defer releaseCopyBuffer(bufferPtr)
	return io.CopyBuffer(w, response.Body, *bufferPtr)
}

func (s *Service) copyStream(w http.ResponseWriter, r *http.Request, response *http.Response, cancelAttempt context.CancelFunc, traceID string, outcome *Outcome) {
	sse.PrepareHeaders(w.Header())
	w.Header().Set("X-Trace-Id", traceID)
	w.WriteHeader(response.StatusCode)

	var chunks uint64
	var code, message string
	hookCtx := context.WithoutCancel(r.Context())
	writer, err := sse.NewWriter(w)
	if err == nil {
		reader := sse.NewReader(response.Body)
		for {
			event, final, readErr := reader.Next()
			if readErr != nil {
				err = readErr
				if errors.Is(err, io.EOF) {
					err = ErrUpstreamClosed
				}
				code, message = "UPSTREAM_STREAM_CLOSED", "upstream stream closed before completion"
				if errors.Is(err, context.DeadlineExceeded) {
					code, message = "UPSTREAM_TIMEOUT", "upstream stream timed out"
				} else if errors.Is(err, sse.ErrEventTooLarge) {
					code, message = "UPSTREAM_PROTOCOL_ERROR", "upstream stream event exceeded the size limit"
				}
				break
			}
			chunk := event
			if s.hooks.Stream != nil {
				info := StreamChunkInfo{TraceID: traceID, Index: chunks, ReceivedAt: time.Now(), Final: final}
				chunk, err = s.hooks.Stream.OnStreamChunk(hookCtx, event, info)
				if err != nil {
					code, message = "HOOK_ERROR", "stream hook rejected the event"
					break
				}
			}
			if err = writer.WriteChunk(chunk); err != nil {
				break
			}
			if len(chunk) > 0 {
				chunks++
				outcome.Bytes += int64(len(chunk))
			}
			if final {
				// Give an upstream that closes after [DONE] a bounded chance to
				// return its connection to the pool.
				timer := time.AfterFunc(50*time.Millisecond, cancelAttempt)
				_, _ = io.CopyN(io.Discard, response.Body, copyBufferSize)
				timer.Stop()
				break
			}
		}
	}

	if clientDisconnected(err, r.Context()) {
		err = ErrClientDisconnected
	}
	outcome.Err = err
	if s.hooks.Stream != nil {
		if hookErr := s.hooks.Stream.AfterStream(hookCtx, StreamOutcome{Outcome: *outcome, Chunks: chunks}); hookErr != nil && err == nil {
			outcome.Err = hookErr
		}
	}
	if writer != nil && code != "" && !errors.Is(err, ErrClientDisconnected) {
		_ = writer.WriteError(traceID, code, message)
	}
}
func copyAllowedHeaders(dst, src http.Header, allowed func(string) bool) {
	connection := make(map[string]struct{})
	for key, values := range src {
		if !strings.EqualFold(key, "Connection") {
			continue
		}
		for _, value := range values {
			for _, token := range strings.Split(value, ",") {
				connection[http.CanonicalHeaderKey(strings.TrimSpace(token))] = struct{}{}
			}
		}
	}
	valueCount := 0
	for key, values := range src {
		name := http.CanonicalHeaderKey(key)
		if _, hop := connection[name]; !hop && allowed(name) {
			valueCount += len(values)
		}
	}
	flat := make([]string, valueCount)
	offset := 0
	for key, values := range src {
		name := http.CanonicalHeaderKey(key)
		if _, hop := connection[name]; hop || !allowed(name) {
			continue
		}
		end := offset + len(values)
		copy(flat[offset:end], values)
		if existing := dst[name]; len(existing) > 0 {
			dst[name] = append(existing, flat[offset:end:end]...)
		} else {
			dst[name] = flat[offset:end:end]
		}
		offset = end
	}
}

type errorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		TraceID string `json:"trace_id"`
	} `json:"error"`
}

func writeJSONError(w http.ResponseWriter, status int, code, message, traceID string) {
	if w == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Trace-Id", traceID)
	w.WriteHeader(status)
	var envelope errorEnvelope
	envelope.Error.Code = code
	envelope.Error.Message = message
	envelope.Error.TraceID = traceID
	_ = json.NewEncoder(w).Encode(envelope)
}

func writeJSONErrorFrom(w http.ResponseWriter, err error, traceID string) {
	mapped := mapError(err)
	if mapped == nil {
		writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "internal proxy error", traceID)
		return
	}
	writeJSONError(w, mapped.Status, mapped.Code, mapped.Message, traceID)
}
