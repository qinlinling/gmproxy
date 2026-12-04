package sse

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

const maxEventBytes = 512 << 10

var ErrEventTooLarge = errors.New("sse: upstream event exceeds size limit")

// Reader groups the wire bytes of each event without depending on read boundaries.
type Reader struct {
	reader *bufio.Reader
	event  []byte
	first  bool
}

func NewReader(source io.Reader) *Reader {
	return &Reader{reader: bufio.NewReader(source), first: true}
}

// Next returns one event. Its bytes remain valid until the next call.
func (r *Reader) Next() (event []byte, final bool, err error) {
	r.event = r.event[:0]
	dataLines := 0
	doneData := false
	for {
		lineStart := len(r.event)
		lineEnd, err := r.readLine()
		if err != nil {
			return nil, false, err
		}
		line := r.event[lineStart:lineEnd]
		if r.first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
			r.first = false
		}
		if len(line) == 0 {
			return r.event, dataLines == 1 && doneData, nil
		}
		field, value, _ := bytes.Cut(line, []byte{':'})
		if bytes.Equal(field, []byte("data")) {
			dataLines++
			doneData = bytes.Equal(bytes.TrimPrefix(value, []byte{' '}), []byte("[DONE]"))
		}
	}
}

func (r *Reader) readLine() (int, error) {
	for {
		value, err := r.reader.ReadByte()
		if err != nil {
			return 0, err
		}
		if len(r.event) == maxEventBytes {
			return 0, ErrEventTooLarge
		}
		r.event = append(r.event, value)
		switch value {
		case '\n':
			return len(r.event) - 1, nil
		case '\r':
			lineEnd := len(r.event) - 1
			if next, _ := r.reader.Peek(1); len(next) == 1 && next[0] == '\n' {
				if len(r.event) == maxEventBytes {
					return 0, ErrEventTooLarge
				}
				_, _ = r.reader.Discard(1)
				r.event = append(r.event, '\n')
			}
			return lineEnd, nil
		}
	}
}
