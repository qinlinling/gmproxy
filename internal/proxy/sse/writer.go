package sse

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Flusher is the subset of http.Flusher used by the streaming writer.
type Flusher interface {
	Flush()
}

var ErrNoFlusher = errors.New("sse: response writer does not support flushing")

// Writer writes the supplied SSE bytes and flushes them immediately.
type Writer struct {
	writer  http.ResponseWriter
	flusher Flusher
}

func NewWriter(w http.ResponseWriter) (*Writer, error) {
	if w == nil {
		return nil, errors.New("sse: nil response writer")
	}
	flusher, ok := w.(Flusher)
	if !ok {
		return nil, ErrNoFlusher
	}
	return &Writer{writer: w, flusher: flusher}, nil
}

func (w *Writer) WriteChunk(chunk []byte) error {
	if w == nil || w.writer == nil {
		return errors.New("sse: closed writer")
	}
	if len(chunk) == 0 {
		return nil
	}
	n, err := w.writer.Write(chunk)
	if err != nil {
		return err
	}
	if n != len(chunk) {
		return io.ErrShortWrite
	}
	w.flusher.Flush()
	return nil
}

func (w *Writer) WriteEvent(event, data string) error {
	var builder strings.Builder
	lineCount := strings.Count(data, "\n") + 1
	size := len(data) + 7*lineCount + 1
	if event != "" {
		size += len(event) + 8
	}
	builder.Grow(size)
	if event != "" {
		builder.WriteString("event: ")
		builder.WriteString(event)
		builder.WriteByte('\n')
	}
	for {
		line := data
		end := strings.IndexByte(line, '\n')
		if end >= 0 {
			line = line[:end]
			data = data[end+1:]
		} else {
			data = ""
		}
		builder.WriteString("data: ")
		builder.WriteString(line)
		builder.WriteByte('\n')
		if end < 0 {
			break
		}
	}
	builder.WriteByte('\n')
	return w.WriteChunk([]byte(builder.String()))
}

func (w *Writer) WriteDone() error {
	return w.WriteChunk([]byte("data: [DONE]\n\n"))
}

// ErrorBody is the stable JSON payload carried by an SSE error event. Messages
// are deliberately generic so upstream details and prompts are not leaked.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	TraceID string `json:"trace_id"`
}

func (w *Writer) WriteError(traceID, code, message string) error {
	payload, err := json.Marshal(ErrorBody{Error: ErrorDetail{
		Code:    code,
		Message: message,
		TraceID: traceID,
	}})
	if err != nil {
		return err
	}
	return w.WriteEvent("error", string(payload))
}

func PrepareHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

func IsContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
}

func Errorf(traceID, code, format string, args ...any) ErrorBody {
	return ErrorBody{Error: ErrorDetail{
		Code:    code,
		Message: fmt.Sprintf(format, args...),
		TraceID: traceID,
	}}
}
