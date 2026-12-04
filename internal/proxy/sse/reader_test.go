package sse

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReaderReassemblesEventsAndRecognizesFinalData(t *testing.T) {
	events := []string{
		"data: example includes data: [DONE]\n\n",
		": data: [DONE]\r\n\r\n",
		"data: [DONE]\ndata: more\n\n",
		"data: [DONE] \r\r",
		"data:[DONE]\r\n\r\n",
	}
	reader := NewReader(iotest.OneByteReader(strings.NewReader(strings.Join(events, "") + "data: [DONE]\n")))
	for i, want := range events {
		got, final, err := reader.Next()
		if err != nil || string(got) != want || final != (i == len(events)-1) {
			t.Fatalf("event %d: got %q, final %t, err %v", i, got, final, err)
		}
	}
	if _, final, err := reader.Next(); !errors.Is(err, io.EOF) || final {
		t.Fatalf("truncated event: final %t, err %v", final, err)
	}
}

func TestReaderBoundsIncompleteEvents(t *testing.T) {
	reader := NewReader(strings.NewReader("data: " + strings.Repeat("a", maxEventBytes)))
	if _, _, err := reader.Next(); !errors.Is(err, ErrEventTooLarge) {
		t.Fatalf("oversize error = %v", err)
	}
}
