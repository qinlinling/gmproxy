package sse

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriterFlushesEachChunk(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer, err := NewWriter(recorder)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteChunk([]byte("data: one\n\n")); err != nil {
		t.Fatal(err)
	}
	if !recorder.Flushed {
		t.Fatal("first chunk was not flushed")
	}
	if err := writer.WriteChunk([]byte("data: two\n\n")); err != nil {
		t.Fatal(err)
	}
	if got := recorder.Body.String(); got != "data: one\n\ndata: two\n\n" {
		t.Fatalf("body = %q", got)
	}
}

func TestErrorFrameCarriesTraceID(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer, err := NewWriter(recorder)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteError("trc_test", "UPSTREAM_STREAM_CLOSED", "upstream stream closed before completion"); err != nil {
		t.Fatal(err)
	}
	body := recorder.Body.String()
	for _, want := range []string{"event: error", "trc_test", "UPSTREAM_STREAM_CLOSED"} {
		if !strings.Contains(body, want) {
			t.Fatalf("error frame missing %q: %q", want, body)
		}
	}
	if !recorder.Flushed {
		t.Fatal("error frame was not flushed")
	}
}

func TestPrepareHeadersDisablesBuffering(t *testing.T) {
	headers := make(map[string][]string)
	PrepareHeaders(headers)
	if headers["Content-Type"][0] != "text/event-stream" || headers["X-Accel-Buffering"][0] != "no" {
		t.Fatalf("headers = %v", headers)
	}
}

func TestWriteEventPreservesMultilineData(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{name: "empty", data: "", want: "data: \n\n"},
		{name: "single", data: "one", want: "data: one\n\n"},
		{name: "newline-terminated", data: "one\n", want: "data: one\ndata: \n\n"},
		{name: "blank-line", data: "\n", want: "data: \ndata: \n\n"},
		{name: "multi", data: "one\ntwo", want: "data: one\ndata: two\n\n"},
		{name: "trailing-blank", data: "one\n\n", want: "data: one\ndata: \ndata: \n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writer, err := NewWriter(recorder)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.WriteEvent("", tc.data); err != nil {
				t.Fatal(err)
			}
			if got := recorder.Body.String(); got != tc.want {
				t.Fatalf("body = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsContentType(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{value: "text/event-stream", want: true},
		{value: " Text/Event-Stream ; charset=utf-8", want: true},
		{value: "application/json", want: false},
		{value: "text/event-stream-extra", want: false},
	} {
		if got := IsContentType(tc.value); got != tc.want {
			t.Fatalf("IsContentType(%q) = %t, want %t", tc.value, got, tc.want)
		}
	}
}
