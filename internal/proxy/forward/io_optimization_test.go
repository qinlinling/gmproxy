package forward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func deterministicResponse(size int) []byte {
	body := make([]byte, size)
	for i := range body {
		body[i] = byte('a' + i%23)
	}
	return body
}

func isolatedResponse(body []byte) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusPartialContent,
		ContentLength: int64(len(body)),
		Header: http.Header{
			"Content-Type":      {"application/octet-stream"},
			"Retry-After":       {"response-" + strconv.Itoa(len(body))},
			"Content-Encoding":  {"first", "second"},
			"Transfer-Encoding": {"chunked"},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}
}

func TestCopyResponseExactBodiesAndHeaderIsolation(t *testing.T) {
	for _, size := range []int{1024, 16384} {
		t.Run(fmt.Sprintf("%d", size), func(t *testing.T) {
			body := deterministicResponse(size)
			response := isolatedResponse(body)
			recorder := httptest.NewRecorder()

			written, err := copyResponse(recorder, response, "trace-isolation")
			if err != nil {
				t.Fatalf("copyResponse: %v", err)
			}
			if written != int64(size) {
				t.Fatalf("written = %d, want %d", written, size)
			}
			if !bytes.Equal(recorder.Body.Bytes(), body) {
				t.Fatalf("body mismatch: got %d bytes, want %d exact bytes", recorder.Body.Len(), size)
			}
			if recorder.Code != http.StatusPartialContent {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusPartialContent)
			}
			if got := recorder.Header().Get("X-Trace-Id"); got != "trace-isolation" {
				t.Fatalf("trace header = %q", got)
			}
			if got := recorder.Header().Values("Content-Encoding"); len(got) != 2 || got[0] != "first" || got[1] != "second" {
				t.Fatalf("multi-value header = %#v", got)
			}
			if _, ok := recorder.Header()["Transfer-Encoding"]; ok {
				t.Fatal("transfer framing leaked into downstream header")
			}

			response.Header["Content-Encoding"][0] = "upstream-mutated"
			recorder.Header()["Content-Encoding"][0] = "downstream-mutated"
			if got := recorder.Header().Values("Content-Encoding"); got[0] != "downstream-mutated" || got[1] != "second" {
				t.Fatalf("downstream header aliases upstream values: %#v", got)
			}
			if got := response.Header.Values("Content-Encoding"); got[0] != "upstream-mutated" || got[1] != "second" {
				t.Fatalf("upstream header aliases downstream values: %#v", got)
			}
		})
	}
}

func TestForwardableRequestHeaderIsolation(t *testing.T) {
	source := http.Header{
		"Content-Type": {"application/json"},
		"X-Trace-Id":   {"trace-request"},
		"Accept":       {"one", "two"},
		"X-Session-Id": {"must-not-forward"},
		"Connection":   {"keep-alive"},
	}
	target, err := url.Parse("http://upstream.test/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	original := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	original.Header = source
	forwarded, err := buildUpstreamRequest(original.Context(), original, target, nil, Config{}.withDefaults(), "")
	if err != nil {
		t.Fatal(err)
	}
	got := forwarded.Header
	if values := got.Values("X-Session-Id"); len(values) != 0 {
		t.Fatalf("connection-scoped header forwarded: %#v", values)
	}
	if values := got.Values("Accept"); len(values) != 2 || values[0] != "one" || values[1] != "two" {
		t.Fatalf("multi-value request header = %#v", values)
	}

	source["Accept"][0] = "source-mutated"
	got["Accept"][0] = "forward-mutated"
	if source["Accept"][0] != "source-mutated" || got["Accept"][0] != "forward-mutated" {
		t.Fatalf("request header slices alias: source=%#v forwarded=%#v", source["Accept"], got["Accept"])
	}
}

type discardResponseWriter struct {
	header http.Header
	code   int
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardResponseWriter) WriteHeader(code int)        { w.code = code }

type resettableBody struct {
	body   []byte
	offset int
}

func (b *resettableBody) Reset(body []byte) {
	b.body = body
	b.offset = 0
}

func (b *resettableBody) Read(p []byte) (int, error) {
	if b.offset >= len(b.body) {
		return 0, io.EOF
	}
	n := copy(p, b.body[b.offset:])
	b.offset += n
	return n, nil
}

func (b *resettableBody) Close() error { return nil }

func benchmarkCopyResponse(b *testing.B, size int) {
	body := deterministicResponse(size)
	source := http.Header{
		"Content-Type":     {"application/json"},
		"Retry-After":      {"benchmark"},
		"Content-Encoding": {"first", "second"},
	}
	reader := &resettableBody{}
	response := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: int64(size),
		Header:        source,
		Body:          reader,
	}
	writer := &discardResponseWriter{header: make(http.Header, len(source)+1)}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader.Reset(body)
		clear(writer.header)
		if _, err := copyResponse(writer, response, "trace-benchmark"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCopyResponse1K(b *testing.B)  { benchmarkCopyResponse(b, 1024) }
func BenchmarkCopyResponse16K(b *testing.B) { benchmarkCopyResponse(b, 16384) }
func BenchmarkCopyResponse1KParallel(b *testing.B) {
	benchmarkCopyResponseParallel(b, 1024)
}
func BenchmarkCopyResponse16KParallel(b *testing.B) {
	benchmarkCopyResponseParallel(b, 16384)
}

func benchmarkCopyResponseParallel(b *testing.B, size int) {
	body := deterministicResponse(size)
	source := http.Header{
		"Content-Type":     {"application/json"},
		"Retry-After":      {"benchmark"},
		"Content-Encoding": {"first", "second"},
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		reader := &resettableBody{}
		response := &http.Response{
			StatusCode:    http.StatusOK,
			ContentLength: int64(size),
			Header:        source,
			Body:          reader,
		}
		writer := &discardResponseWriter{header: make(http.Header, len(source)+1)}
		for pb.Next() {
			reader.Reset(body)
			clear(writer.header)
			if _, err := copyResponse(writer, response, "trace-benchmark"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestConcurrentCopyResponseHeaderIsolation(t *testing.T) {
	const workers = 64
	const iterations = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			size := 1024
			if worker%2 == 0 {
				size = 16384
			}
			body := deterministicResponse(size)
			for i := 0; i < iterations; i++ {
				response := isolatedResponse(body)
				recorder := httptest.NewRecorder()
				response.Header.Set("Retry-After", fmt.Sprintf("worker-%d-%d", worker, i))
				if _, err := copyResponse(recorder, response, fmt.Sprintf("trace-%d-%d", worker, i)); err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(recorder.Body.Bytes(), body) {
					errs <- fmt.Errorf("worker %d iteration %d body mismatch", worker, i)
					return
				}
				want := fmt.Sprintf("worker-%d-%d", worker, i)
				if got := recorder.Header().Get("Retry-After"); got != want {
					errs <- fmt.Errorf("worker %d iteration %d header = %q, want %q", worker, i, got, want)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

type chunkReadCloser struct {
	chunks [][]byte
	offset int
}

func (r *chunkReadCloser) Read(p []byte) (int, error) {
	if r.offset >= len(r.chunks) {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[r.offset])
	if n != len(r.chunks[r.offset]) {
		return 0, io.ErrShortBuffer
	}
	r.offset++
	return n, nil
}

func (r *chunkReadCloser) Close() error { return nil }

type streamOutcomeHook struct {
	finals  []bool
	outcome StreamOutcome
}

func (h *streamOutcomeHook) OnStreamChunk(_ context.Context, chunk []byte, info StreamChunkInfo) ([]byte, error) {
	h.finals = append(h.finals, info.Final)
	return chunk, nil
}

func (h *streamOutcomeHook) AfterStream(_ context.Context, outcome StreamOutcome) error {
	h.outcome = outcome
	return nil
}

func TestStreamDoneMarkerAcrossReadBoundary(t *testing.T) {
	chunks := [][]byte{
		[]byte("data: first includes data: [DONE]\n\n"),
		[]byte("data: [DO"),
		[]byte("NE]\n\n"),
	}
	var want bytes.Buffer
	for _, chunk := range chunks {
		want.Write(chunk)
	}
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       &chunkReadCloser{chunks: chunks},
	}
	recorder := newTimedRecorder()
	hook := &streamOutcomeHook{}
	service := &Service{hooks: Hooks{Stream: hook}}
	outcome := Outcome{}
	service.copyStream(recorder, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil), response, func() {}, "trace-stream", &outcome)

	if outcome.Err != nil {
		t.Fatalf("stream outcome error = %v", outcome.Err)
	}
	if len(hook.finals) != 2 || hook.finals[0] || !hook.finals[1] || hook.outcome.Err != nil {
		t.Fatalf("stream hook saw final flags %v and error %v", hook.finals, hook.outcome.Err)
	}
	if outcome.Bytes != int64(want.Len()) {
		t.Fatalf("stream bytes = %d, want %d", outcome.Bytes, want.Len())
	}
	if !bytes.Equal(recorder.body.Bytes(), want.Bytes()) {
		t.Fatalf("stream bytes changed: got %q, want %q", recorder.body.Bytes(), want.Bytes())
	}
	if strings.Contains(recorder.body.String(), "event: error") {
		t.Fatalf("completed stream emitted error frame: %q", recorder.body.String())
	}
}

func TestStreamHookObservesIncompleteUpstreamBeforeReturning(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("data: complete\n\ndata: [DONE]\n")),
	}
	hook := &streamOutcomeHook{}
	service := &Service{hooks: Hooks{Stream: hook}}
	outcome := Outcome{}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	service.copyStream(newTimedRecorder(), request, response, func() {}, "trace-stream", &outcome)
	if len(hook.finals) != 1 || hook.finals[0] || !errors.Is(hook.outcome.Err, ErrUpstreamClosed) ||
		!errors.Is(outcome.Err, ErrUpstreamClosed) {
		t.Errorf("incomplete stream final flags %v, hook error %v, outcome error %v", hook.finals, hook.outcome.Err, outcome.Err)
	}
}

type failingStreamWriter struct{ *timedRecorder }

func (w failingStreamWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStreamHookObservesWriteErrorBeforeReturning(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("data: complete\n\n")),
	}
	hook := &streamOutcomeHook{}
	service := &Service{hooks: Hooks{Stream: hook}}
	outcome := Outcome{}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	service.copyStream(failingStreamWriter{newTimedRecorder()}, request, response, func() {}, "trace-stream", &outcome)
	if hook.outcome.Chunks != 0 || !errors.Is(hook.outcome.Err, io.ErrClosedPipe) || !errors.Is(outcome.Err, io.ErrClosedPipe) {
		t.Errorf("failed stream chunks %d, hook error %v, outcome error %v", hook.outcome.Chunks, hook.outcome.Err, outcome.Err)
	}
}
