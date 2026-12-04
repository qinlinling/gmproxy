package contract

import (
	"context"
	"strings"
)

// Action is the policy action selected by L1 or an individual rule.
// The string values match the audit policy action vocabulary in policy v1.0.
type Action string

const (
	ActionAllow  Action = "allow"
	ActionBlock  Action = "block"
	ActionMask   Action = "mask"
	ActionReview Action = "review"
)

// ParseAction parses a policy action without silently accepting unknown values.
func ParseAction(raw string) (Action, error) {
	action := Action(strings.ToLower(strings.TrimSpace(raw)))
	switch action {
	case ActionAllow, ActionBlock, ActionMask, ActionReview:
		return action, nil
	default:
		return ActionAllow, errInvalidAction(raw)
	}
}

// Valid reports whether the action is part of the frozen action vocabulary.
func (a Action) Valid() bool {
	switch a {
	case ActionAllow, ActionBlock, ActionMask, ActionReview:
		return true
	default:
		return false
	}
}

type invalidActionError string

func errInvalidAction(raw string) error { return invalidActionError(raw) }

func (e invalidActionError) Error() string {
	return "invalid detection action: " + string(e)
}

// InspectMessage is the stable subset of a chat message needed by L1.
type InspectMessage struct {
	Role    string `json:"role,omitempty"`
	Content string `json:"content,omitempty"`
}

// InspectInput is the frozen L1 input contract used by M07/M08/M10 and the
// proxy integration. Raw fields may contain sensitive values; implementations
// must never copy them into Verdict.Detail or logs.
type InspectInput struct {
	TraceID       string            `json:"trace_id,omitempty"`
	SessionID     string            `json:"session_id,omitempty"`
	VKeyID        string            `json:"vkey_id,omitempty"`
	Model         string            `json:"model,omitempty"`
	Text          string            `json:"text,omitempty"`
	Prompt        string            `json:"prompt,omitempty"`
	UserMessage   string            `json:"user_message,omitempty"`
	SystemMessage string            `json:"system_message,omitempty"`
	Messages      []InspectMessage  `json:"messages,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`

	// Normalized is populated by the configured InputPreparer. A zero value
	// means the caller supplied an already-normalized Text only.
	Normalized NormalizedInput `json:"normalized,omitempty"`
}

// NormalizedInput is a bounded, deterministic set of views consumed by rules.
// Views contain derived input and therefore inherit the same secrecy rules as
// InspectInput: they are for detection only and must not be audited verbatim.
type NormalizedInput struct {
	OriginalBytes     int      `json:"original_bytes,omitempty"`
	MaxInputBytes     int      `json:"max_input_bytes,omitempty"`
	Truncated         bool     `json:"truncated,omitempty"`
	Unicode           string   `json:"-"`
	CaseFolded        string   `json:"-"`
	CodeFenceStripped string   `json:"-"`
	Reassembled       string   `json:"-"`
	Compact           string   `json:"-"`
	Decoded           []string `json:"-"`
	Views             []string `json:"-"`

	// Cached detection-only derived views. They are omitted from JSON and are
	// populated by normalize so each L1 rule does not rebuild identical views.
	DigitViews  []string `json:"-"`
	FoldedViews []string `json:"-"`
	DigitScan   string   `json:"-"`
	FoldedScan  string   `json:"-"`
	InputScan   string   `json:"-"`
}

// SourceText returns all user-controlled text fields in stable order.
func (in *InspectInput) SourceText() string {
	if in == nil {
		return ""
	}
	var b strings.Builder
	appendPart := func(s string) {
		if s == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s)
	}
	appendPart(in.Text)
	appendPart(in.Prompt)
	appendPart(in.UserMessage)
	appendPart(in.SystemMessage)
	for _, message := range in.Messages {
		appendPart(message.Content)
	}
	return b.String()
}

// Clone returns a deep copy that is safe for a normalizer to populate.
func (in *InspectInput) Clone() *InspectInput {
	if in == nil {
		return &InspectInput{}
	}
	out := *in
	if in.Messages != nil {
		out.Messages = append([]InspectMessage(nil), in.Messages...)
	}
	if in.Metadata != nil {
		out.Metadata = make(map[string]string, len(in.Metadata))
		for key, value := range in.Metadata {
			out.Metadata[key] = value
		}
	}
	if in.Normalized.Decoded != nil {
		out.Normalized.Decoded = append([]string(nil), in.Normalized.Decoded...)
	}
	if in.Normalized.Views != nil {
		out.Normalized.Views = append([]string(nil), in.Normalized.Views...)
	}
	if in.Normalized.DigitViews != nil {
		out.Normalized.DigitViews = append([]string(nil), in.Normalized.DigitViews...)
	}
	if in.Normalized.FoldedViews != nil {
		out.Normalized.FoldedViews = append([]string(nil), in.Normalized.FoldedViews...)
	}
	return &out
}

// Verdict is the frozen output contract shared with M08/M10.
// Detail must be a short non-sensitive diagnostic, never raw prompt/output/key.
type Verdict struct {
	Action     Action   `json:"action"`
	Flags      []string `json:"flags"`
	Confidence float64  `json:"confidence"`
	Detail     string   `json:"detail"`
}

// Rule is implemented by every synchronous L1 detector.
// Detect must honor ctx and must not return raw matched content.
type Rule interface {
	Name() string
	Detect(ctx context.Context, in *InspectInput) Verdict
}

// BoundedRule is an optional marker for built-in rules whose work is already
// bounded by normalization limits and RE2 expressions. The registry can run
// these inline to avoid goroutine scheduling jitter inside the 5ms budget.
type BoundedRule interface {
	Rule
	Bounded()
}

// InputPreparer lets the registry normalize inputs without creating an import
// cycle from contract into the normalize package.
type InputPreparer interface {
	Prepare(ctx context.Context, in *InspectInput) *InspectInput
}

// BoundedInputPreparer is an optional marker for normalizers whose work is
// bounded by explicit input/decode/view limits and can run inline.
type BoundedInputPreparer interface {
	InputPreparer
	Bounded()
}
