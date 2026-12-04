package l2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"gmproxy/internal/audit"
)

// Stats is a non-blocking worker observability snapshot.
type Stats struct {
	SubmittedTotal     uint64
	DroppedSubmitTotal uint64
	ProcessedTotal     uint64
	FailedTotal        uint64
	DroppedResultTotal uint64
	DroppedFuseTotal   uint64
	FuseTotal          uint64
	QueueLength        int
	QueueCapacity      int
}

// DetectorAPI is implemented by *Detector and deterministic test doubles.
type DetectorAPI interface {
	Detect(context.Context, Input) (Result, error)
}

// Worker consumes audit-queue copies asynchronously. Submit never waits for
// detector completion and never waits for downstream result readers.
type Worker struct {
	config     Config
	detector   DetectorAPI
	inputs     chan Input
	results    chan Result
	fuseEvents chan FuseEvent
	now        func() time.Time

	startOnce sync.Once
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.RWMutex
	fusedMu   sync.Mutex
	closed    bool
	fusedKeys map[string]struct{}

	submitted     atomic.Uint64
	droppedSubmit atomic.Uint64
	processed     atomic.Uint64
	failed        atomic.Uint64
	droppedResult atomic.Uint64
	droppedFuse   atomic.Uint64
	fuseTotal     atomic.Uint64
}

// NewWorker constructs the bounded asynchronous L2 side path.
func NewWorker(config Config, detector DetectorAPI) (*Worker, error) {
	if detector == nil {
		return nil, errors.New("l2: detector is required")
	}
	config = normalizeConfig(config)
	return &Worker{
		config:     config,
		detector:   detector,
		inputs:     make(chan Input, config.QueueSize),
		results:    make(chan Result, config.QueueSize),
		fuseEvents: make(chan FuseEvent, config.QueueSize),
		now:        time.Now,
		fusedKeys:  make(map[string]struct{}),
	}, nil
}

// Start launches workers. It is idempotent and safe to call after construction.
func (w *Worker) Start(ctx context.Context) {
	if w == nil {
		return
	}
	w.startOnce.Do(func() {
		for i := 0; i < w.config.Workers; i++ {
			w.wg.Add(1)
			go w.run(ctx)
		}
	})
}

// Submit enqueues a copy without waiting. False means the bounded side path
// dropped the item; this keeps L2 off the request critical path.
func (w *Worker) Submit(input Input) bool {
	if w == nil {
		return false
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.droppedSubmit.Add(1)
		return false
	}
	w.submitted.Add(1)
	select {
	case w.inputs <- cloneInput(input):
		return true
	default:
		w.droppedSubmit.Add(1)
		return false
	}
}

// Consume drains an audit-copy source asynchronously until ctx is cancelled or
// the source closes. It never applies backpressure to the request path.
func (w *Worker) Consume(ctx context.Context, source <-chan Input) {
	if w == nil || source == nil {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case input, ok := <-source:
				if !ok {
					return
				}
				w.Submit(input)
			}
		}
	}()
}

// Results exposes the bounded result stream. Callers must drain it or accept
// dropped results when the configured queue is full.
func (w *Worker) Results() <-chan Result { return w.results }

// FuseEvents exposes policy/admin fuse requests.
func (w *Worker) FuseEvents() <-chan FuseEvent { return w.fuseEvents }

// Stats returns concurrency-safe counters.
func (w *Worker) Stats() Stats {
	return Stats{
		SubmittedTotal:     w.submitted.Load(),
		DroppedSubmitTotal: w.droppedSubmit.Load(),
		ProcessedTotal:     w.processed.Load(),
		FailedTotal:        w.failed.Load(),
		DroppedResultTotal: w.droppedResult.Load(),
		DroppedFuseTotal:   w.droppedFuse.Load(),
		FuseTotal:          w.fuseTotal.Load(),
		QueueLength:        len(w.inputs),
		QueueCapacity:      w.config.QueueSize,
	}
}

// Close stops accepting new items, waits for bounded in-flight work and closes
// output channels exactly once.
func (w *Worker) Close() error {
	if w == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.closed = true
		close(w.inputs)
		w.mu.Unlock()
		w.wg.Wait()
		close(w.results)
		close(w.fuseEvents)
	})
	return nil
}

func (w *Worker) run(ctx context.Context) {
	defer w.wg.Done()
	for input := range w.inputs {
		if err := ctx.Err(); err != nil {
			w.failed.Add(1)
			continue
		}
		result, err := w.detector.Detect(ctx, input)
		if err != nil {
			w.failed.Add(1)
			continue
		}
		w.processed.Add(1)
		select {
		case w.results <- result:
		default:
			w.droppedResult.Add(1)
		}
		w.maybeFuse(result)
	}
}

func (w *Worker) maybeFuse(result Result) {
	if !w.config.AutoFuseOnInject || result.Confidence < w.config.MinFuseConfidence {
		return
	}
	reason := ""
	for _, flag := range result.Flags {
		if flag == FlagPromptInjection {
			reason = flag
			break
		}
	}
	if reason == "" || result.VKeyID == "" {
		return
	}
	key := result.VKeyID
	w.fusedMu.Lock()
	if _, exists := w.fusedKeys[key]; exists {
		w.fusedMu.Unlock()
		return
	}
	w.fusedKeys[key] = struct{}{}
	w.fusedMu.Unlock()
	sum := sha256.Sum256([]byte(result.VKeyID + "\x00" + result.TraceID))
	event := FuseEvent{
		EventID:    "fuse_" + hex.EncodeToString(sum[:8]),
		TraceID:    result.TraceID,
		SessionID:  result.SessionID,
		VKeyID:     result.VKeyID,
		ReasonFlag: reason,
		Confidence: result.Confidence,
		CreatedAt:  w.now().UTC(),
	}
	select {
	case w.fuseEvents <- event:
		w.fuseTotal.Add(1)
	default:
		w.droppedFuse.Add(1)
	}
}

func cloneInput(input Input) Input {
	input.ExistingFlags = append([]string{}, input.ExistingFlags...)
	return input
}

// FromAuditEntry adapts a frozen v1.0 audit copy. Only the redacted preview is
// inspected; no full prompt or output can cross the audit boundary.
func FromAuditEntry(entry *audit.Entry) (Input, error) {
	if entry == nil {
		return Input{}, errors.New("l2: nil audit entry")
	}
	return Input{
		Text:          entry.PromptPreview,
		TraceID:       entry.TraceID,
		SessionID:     entry.SessionID,
		Tenant:        entry.Tenant,
		VKeyID:        entry.VKeyID,
		VKeyMask:      entry.VKeyMask,
		Model:         entry.Model,
		ExistingFlags: append([]string{}, entry.PolicyFlags...),
		Action:        entry.Action,
	}, nil
}

// CloneForL2 documents the safe queue-copy boundary for M06/M01 integration.
// The returned Input is independent of the audit record and Result never
// retains Text.
func CloneForL2(entry *audit.Entry, ephemeralText string) (Input, error) {
	input, err := FromAuditEntry(entry)
	if err != nil {
		return Input{}, err
	}
	if ephemeralText != "" {
		input.Text = ephemeralText
	}
	if input.Text == "" {
		return Input{}, fmt.Errorf("l2: audit copy has no inspectable text")
	}
	return input, nil
}
