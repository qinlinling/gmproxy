package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Manager owns the active policy snapshot and serializes version transitions.
// Update is atomic from a consumer's point of view: the old snapshot remains
// available until the replacement has passed validation and persistence.
type Manager struct {
	path string

	state atomic.Pointer[VersionedPolicy]
	mu    sync.Mutex

	watchMu     sync.Mutex
	lastContent []byte
	onReloadErr func(error)
}

func NewManager(path string) *Manager {
	return &Manager{path: path}
}

func (m *Manager) Path() string { return m.path }

func (m *Manager) Snapshot() VersionedPolicy {
	current := m.state.Load()
	if current == nil {
		return VersionedPolicy{}
	}
	return *current
}

func (m *Manager) CurrentVersion() int {
	return m.Snapshot().Version
}

// Load reads, validates and atomically installs the current file. A failed load
// never clears an already active snapshot.
func (m *Manager) Load() (VersionedPolicy, error) {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return VersionedPolicy{}, fmt.Errorf("read policy %s: %w", m.path, err)
	}
	parsed, err := ParseAndValidate(data)
	if err != nil {
		return VersionedPolicy{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.state.Load()
	if previous != nil && parsed.Version != previous.Version+1 && parsed.Version != previous.Version {
		return VersionedPolicy{}, fmt.Errorf("%w: file version %d after active version %d", ErrPolicyVersionConflict, parsed.Version, previous.Version)
	}
	if previous != nil && parsed.Version < previous.Version {
		return VersionedPolicy{}, fmt.Errorf("%w: file version %d is older than active version %d", ErrPolicyVersionConflict, parsed.Version, previous.Version)
	}
	m.state.Store(&parsed)
	m.lastContent = append([]byte(nil), data...)
	return parsed, nil
}

// Update validates the supplied YAML and applies it only if expectedVersion is
// the active version and the body carries exactly the next version.
func (m *Manager) Update(ctx context.Context, expectedVersion int, data []byte) (VersionedPolicy, error) {
	if err := ctx.Err(); err != nil {
		return VersionedPolicy{}, err
	}
	parsed, err := ParseAndValidate(data)
	if err != nil {
		return VersionedPolicy{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.state.Load()
	if current == nil {
		return VersionedPolicy{}, fmt.Errorf("%w: no active policy", ErrPolicyVersionConflict)
	}
	if current.Version != expectedVersion {
		return VersionedPolicy{}, fmt.Errorf("%w: expected %d, active %d", ErrPolicyVersionConflict, expectedVersion, current.Version)
	}
	if parsed.Version != expectedVersion+1 {
		return VersionedPolicy{}, fmt.Errorf("%w: target version %d must be %d", ErrPolicyVersionConflict, parsed.Version, expectedVersion+1)
	}
	if err := m.persist(data); err != nil {
		return VersionedPolicy{}, err
	}
	m.state.Store(&parsed)
	m.lastContent = append([]byte(nil), data...)
	return parsed, nil
}

func (m *Manager) persist(data []byte) error {
	if m.path == "" {
		return nil
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create policy directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return fmt.Errorf("create policy temp file: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write policy temp file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync policy temp file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close policy temp file: %w", err)
	}
	if err := os.Chmod(tempName, 0o640); err != nil {
		return fmt.Errorf("chmod policy temp file: %w", err)
	}
	if err := os.Rename(tempName, m.path); err != nil {
		return fmt.Errorf("replace policy file: %w", err)
	}
	return nil
}

// Watch polls the file for external edits and applies only valid versions.
// Invalid files are reported through onReloadErr and leave the old snapshot
// active, which is the required rollback behavior.
func (m *Manager) Watch(ctx context.Context, interval time.Duration, onReloadErr func(error)) {
	if interval <= 0 {
		interval = time.Second
	}
	m.watchMu.Lock()
	m.onReloadErr = onReloadErr
	m.watchMu.Unlock()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			data, err := os.ReadFile(m.path)
			if err != nil {
				m.reportReloadErr(err)
				continue
			}
			m.watchMu.Lock()
			unchanged := string(data) == string(m.lastContent)
			m.watchMu.Unlock()
			if unchanged {
				continue
			}
			if _, err := m.Load(); err != nil {
				m.reportReloadErr(err)
				continue
			}
		}
	}
}

func (m *Manager) reportReloadErr(err error) {
	m.watchMu.Lock()
	callback := m.onReloadErr
	m.watchMu.Unlock()
	if callback != nil {
		callback(err)
	}
}

// IsConflict reports whether err represents POLICY_VERSION_CONFLICT.
func IsConflict(err error) bool { return errors.Is(err, ErrPolicyVersionConflict) }
