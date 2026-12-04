package audit

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	OverflowLocalFallback = "local_fallback"
	ModeBatch             = "batch"
	ModeLocalFallback     = OverflowLocalFallback

	DefaultQueueSize       = 8192
	DefaultBatchSize       = 64
	DefaultFlushIntervalMS = 200
)

// Logger is deliberately tiny so all audit-originated messages can pass
// through the testable Redactor before emission.
type Logger interface {
	Printf(format string, args ...any)
}

// Alert reports queue pressure and fallback transitions without content.
type Alert struct {
	Kind          string
	QueueLength   int
	Capacity      int
	OverflowTotal uint64
	Message       string
}

const (
	AlertHighWatermark = "audit_high_watermark"
	AlertLocalFallback = "audit_local_fallback"
	AlertRecovered     = "audit_recovered"
)

// Stats is a concurrency-safe snapshot for metrics and Admin observability.
type Stats struct {
	QueueLength                 int
	QueueCapacity               int
	Mode                        string
	OverflowTotal               uint64
	WrittenTotal                uint64
	BatchesTotal                uint64
	HighWatermarkAlertsTotal    uint64
	MissedAlertsTotal           uint64
	TipSeq                      uint64
	TipHash                     string
	RepairedTrailingPartialLine bool
}

type entryStore interface {
	Append(entries []*Entry) error
	Close() error
	Tip() (uint64, string)
	Repaired() bool
}

// Config controls the bounded audit pipeline.
type Config struct {
	Path              string
	QueueSize         int
	BatchSize         int
	FlushInterval     time.Duration
	OverflowPolicy    string
	UserSalt          string
	Hasher            Hasher
	Redactor          *Redactor
	Logger            Logger
	AlertBuffer       int
	HighWatermark     float64
	RecoveryWatermark float64
}

type Service struct {
	queue     *boundedQueue
	store     entryStore
	hasher    Hasher
	redactor  *Redactor
	logger    Logger
	alerts    chan Alert
	config    Config
	workers   sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	overflowActive      atomic.Bool
	alertActive         atomic.Bool
	overflowTotal       atomic.Uint64
	writtenTotal        atomic.Uint64
	batchesTotal        atomic.Uint64
	highWatermarkAlerts atomic.Uint64
	missedAlerts        atomic.Uint64
	fatal               atomic.Bool
	fatalMu             sync.RWMutex
	fatalErr            error
}

// NewSM3Hasher is supplied by sm3adapter.go and is the production hash path.
// Tests use explicit MOCK hashers and never claim SM3 validation.

func normalizeConfig(config Config) (Config, error) {
	if strings.TrimSpace(config.Path) == "" {
		return config, errors.New("audit: Path is required")
	}
	if config.Hasher == nil {
		return config, errors.New("audit: Hasher is required")
	}
	if config.UserSalt == "" {
		return config, errors.New("audit: UserSalt is required")
	}
	if config.QueueSize == 0 {
		config.QueueSize = DefaultQueueSize
	}
	if config.BatchSize == 0 {
		config.BatchSize = DefaultBatchSize
	}
	if config.FlushInterval == 0 {
		config.FlushInterval = time.Duration(DefaultFlushIntervalMS) * time.Millisecond
	}
	if config.OverflowPolicy == "" {
		config.OverflowPolicy = OverflowLocalFallback
	}
	if config.AlertBuffer == 0 {
		config.AlertBuffer = 32
	}
	if config.HighWatermark == 0 {
		config.HighWatermark = 0.80
	}
	if config.RecoveryWatermark == 0 {
		config.RecoveryWatermark = 0.50
	}
	if config.QueueSize <= 0 || config.BatchSize <= 0 || config.FlushInterval <= 0 {
		return config, errors.New("audit: queue, batch and flush settings must be positive")
	}
	if config.OverflowPolicy != OverflowLocalFallback {
		return config, fmt.Errorf("audit: unsupported overflow policy %q", config.OverflowPolicy)
	}
	if config.HighWatermark <= 0 || config.HighWatermark >= 1 || config.RecoveryWatermark < 0 || config.RecoveryWatermark >= config.HighWatermark {
		return config, errors.New("audit: invalid watermark thresholds")
	}
	if config.Redactor == nil {
		config.Redactor = NewRedactor(RedactorOptions{})
	}
	if config.Logger == nil {
		config.Logger = log.New(os.Stderr, "audit: ", log.LstdFlags)
	}
	return config, nil
}

// NewService opens the JSONL chain and starts the batch worker.
func NewService(config Config) (*Service, error) {
	config, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	store, err := OpenJSONLStore(config.Path, config.Hasher)
	if err != nil {
		return nil, err
	}
	service := &Service{
		queue:    newBoundedQueue(config.QueueSize),
		store:    store,
		hasher:   config.Hasher,
		redactor: config.Redactor,
		logger:   config.Logger,
		alerts:   make(chan Alert, config.AlertBuffer),
		config:   config,
	}
	service.workers.Add(1)
	go service.worker()
	return service, nil
}

func newServiceWithStore(config Config, store entryStore) (*Service, error) {
	config, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	service := &Service{
		queue:    newBoundedQueue(config.QueueSize),
		store:    store,
		hasher:   config.Hasher,
		redactor: config.Redactor,
		logger:   config.Logger,
		alerts:   make(chan Alert, config.AlertBuffer),
		config:   config,
	}
	service.workers.Add(1)
	go service.worker()
	return service, nil
}

// Enqueue performs bounded redaction/hash preparation and never waits for a
// full queue. Overflow is routed to local_fallback and written without batching.
func (s *Service) Enqueue(record Record) error {
	if s == nil {
		return errors.New("audit: nil service")
	}
	if err := s.fatalError(); err != nil {
		return err
	}
	entry, err := PrepareRecord(record, s.hasher, s.redactor, s.config.UserSalt)
	if err != nil {
		return err
	}
	overflow, err := s.queue.push(entry)
	if err != nil {
		return err
	}
	queueLen := s.queue.len()
	if overflow {
		s.overflowTotal.Add(1)
		s.overflowActive.Store(true)
		s.emitAlert(Alert{
			Kind:          AlertLocalFallback,
			QueueLength:   queueLen,
			Capacity:      s.config.QueueSize,
			OverflowTotal: s.overflowTotal.Load(),
			Message:       "primary audit queue full; switched to local_fallback",
		})
		s.safeLog("mode=local_fallback queue_length=%d capacity=%d overflow_total=%d", queueLen, s.config.QueueSize, s.overflowTotal.Load())
	}
	s.maybeHighWatermark(queueLen)
	return nil
}

func (s *Service) maybeHighWatermark(queueLen int) {
	ratio := float64(queueLen) / float64(s.config.QueueSize)
	if ratio > s.config.HighWatermark && s.alertActive.CompareAndSwap(false, true) {
		s.highWatermarkAlerts.Add(1)
		s.emitAlert(Alert{
			Kind:          AlertHighWatermark,
			QueueLength:   queueLen,
			Capacity:      s.config.QueueSize,
			OverflowTotal: s.overflowTotal.Load(),
			Message:       "audit queue above high watermark",
		})
		s.safeLog("high_watermark queue_length=%d capacity=%d overflow_total=%d", queueLen, s.config.QueueSize, s.overflowTotal.Load())
	}
	if ratio <= s.config.RecoveryWatermark {
		s.alertActive.Store(false)
	}
}

// Alerts exposes non-blocking pressure/fallback events.
func (s *Service) Alerts() <-chan Alert {
	return s.alerts
}

// Stats returns counters matching the observability contract.
func (s *Service) Stats() Stats {
	mode := ModeBatch
	if s.overflowActive.Load() {
		mode = ModeLocalFallback
	}
	tipSeq, tipHash := s.store.Tip()
	return Stats{
		QueueLength:                 s.queue.len(),
		QueueCapacity:               s.config.QueueSize,
		Mode:                        mode,
		OverflowTotal:               s.overflowTotal.Load(),
		WrittenTotal:                s.writtenTotal.Load(),
		BatchesTotal:                s.batchesTotal.Load(),
		HighWatermarkAlertsTotal:    s.highWatermarkAlerts.Load(),
		MissedAlertsTotal:           s.missedAlerts.Load(),
		TipSeq:                      tipSeq,
		TipHash:                     tipHash,
		RepairedTrailingPartialLine: s.store.Repaired(),
	}
}

// Close stops admission, drains the queue and syncs the JSONL chain.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.queue.close()
		s.workers.Wait()
		s.closeErr = s.store.Close()
	})
	if err := s.fatalError(); err != nil {
		return err
	}
	return s.closeErr
}

func (s *Service) worker() {
	defer s.workers.Done()
	batch := make([]*Entry, 0, s.config.BatchSize)
	ticker := time.NewTicker(s.config.FlushInterval)
	defer ticker.Stop()

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := s.store.Append(batch); err != nil {
			return err
		}
		s.writtenTotal.Add(uint64(len(batch)))
		s.batchesTotal.Add(1)
		batch = batch[:0]
		return nil
	}

	for {
		if job, ok := s.queue.popOverflow(); ok {
			if err := flush(); err != nil {
				s.setFatal(err)
				return
			}
			if err := s.store.Append([]*Entry{job.entry}); err != nil {
				s.setFatal(err)
				return
			}
			s.writtenTotal.Add(1)
			s.batchesTotal.Add(1)
			s.maybeRecover()
			continue
		}

		select {
		case job, ok := <-s.queue.ch:
			if !ok {
				if err := flush(); err != nil {
					s.setFatal(err)
					return
				}
				for {
					overflowJob, exists := s.queue.popOverflow()
					if !exists {
						break
					}
					if err := s.store.Append([]*Entry{overflowJob.entry}); err != nil {
						s.setFatal(err)
						return
					}
					s.writtenTotal.Add(1)
					s.batchesTotal.Add(1)
				}
				s.maybeRecover()
				return
			}
			batch = append(batch, job.entry)
			if len(batch) >= s.config.BatchSize {
				if err := flush(); err != nil {
					s.setFatal(err)
					return
				}
			}
		case <-ticker.C:
			if err := flush(); err != nil {
				s.setFatal(err)
				return
			}
		}
	}
}

func (s *Service) maybeRecover() {
	queueLen := s.queue.len()
	ratio := float64(queueLen) / float64(s.config.QueueSize)
	if s.overflowActive.Load() && s.queue.overflowLen() == 0 && ratio <= s.config.RecoveryWatermark {
		if s.overflowActive.CompareAndSwap(true, false) {
			s.emitAlert(Alert{
				Kind:          AlertRecovered,
				QueueLength:   queueLen,
				Capacity:      s.config.QueueSize,
				OverflowTotal: s.overflowTotal.Load(),
				Message:       "audit queue recovered; returned to batch mode",
			})
			s.safeLog("mode=batch queue_length=%d capacity=%d overflow_total=%d", queueLen, s.config.QueueSize, s.overflowTotal.Load())
		}
	}
	if ratio <= s.config.RecoveryWatermark {
		s.alertActive.Store(false)
	}
}

func (s *Service) emitAlert(alert Alert) {
	select {
	case s.alerts <- alert:
	default:
		s.missedAlerts.Add(1)
	}
}

func (s *Service) safeLog(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	s.logger.Printf("%s", s.redactor.Filter(message))
}

func (s *Service) setFatal(err error) {
	s.fatalMu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	s.fatalMu.Unlock()
	s.fatal.Store(true)
	s.queue.close()
}

// Failed reports whether the writer can still append to the audit chain.
func (s *Service) Failed() bool { return s.fatal.Load() }

func (s *Service) fatalError() error {
	if !s.fatal.Load() {
		return nil
	}
	s.fatalMu.RLock()
	defer s.fatalMu.RUnlock()
	return s.fatalErr
}
