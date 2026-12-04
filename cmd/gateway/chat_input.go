package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"gmproxy/internal/detect/contract"
	"gmproxy/internal/detect/rules/l1"
	"io"
	"strings"
	"unicode/utf8"
)

type chatPayload struct {
	Model               string                    `json:"model"`
	Stream              bool                      `json:"stream,omitempty"`
	Messages            []contract.InspectMessage `json:"messages"`
	Payload             string                    `json:"payload,omitempty"`
	Temperature         *float64                  `json:"temperature,omitempty"`
	TopP                *float64                  `json:"top_p,omitempty"`
	MaxTokens           *int                      `json:"max_tokens,omitempty"`
	MaxCompletionTokens *int                      `json:"max_completion_tokens,omitempty"`
}

func parseChat(raw []byte) (chatPayload, error) {
	var p chatPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !utf8.Valid(raw) || dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || strings.TrimSpace(p.Model) == "" || len(p.Messages) == 0 {
		return p, errors.New("expected a text chat with model and messages")
	}
	for _, m := range p.Messages {
		switch m.Role {
		case "system", "developer", "user", "assistant":
		default:
			return p, errors.New("unsupported message role")
		}
		if m.Content == "" {
			return p, errors.New("text message content is required")
		}
	}
	return p, nil
}
func (p *chatPayload) inspect() *contract.InspectInput {
	return &contract.InspectInput{Messages: p.Messages, Text: p.Payload}
}

// Canonical re-encoding ensures the text inspected here is exactly what the upstream receives.
func (p *chatPayload) prepared(ctx context.Context, det *contract.Registry) ([]byte, contract.Verdict, error) {
	input := p.inspect()
	v := det.Detect(ctx, input)
	if v.Action == contract.ActionMask {
		masked := l1.MaskInput(input, v.Flags)
		p.Messages, p.Payload = masked.Messages, masked.Text
		if after := det.Detect(ctx, p.inspect()); after.Action != contract.ActionAllow {
			v.Action = contract.ActionBlock
		}
	}
	if v.Action != contract.ActionAllow && v.Action != contract.ActionMask {
		return nil, v, nil
	}
	out, err := json.Marshal(p)
	return out, v, err
}
