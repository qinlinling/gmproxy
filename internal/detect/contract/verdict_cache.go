package contract

import (
	"sync"
	"sync/atomic"
)

// Verdict cache bounds. The cache is keyed by the exact source text, so a hit
// is semantically identical to a recomputation for an unchanged rule set.
// Bounds keep worst-case memory small even for large prompts.
const (
	defaultVerdictCacheEntries   = 512
	defaultVerdictCacheKeyBytes  = 8 << 20
	verdictCacheEvictNumerator   = 3
	verdictCacheEvictDenominator = 4
)

// verdictCache is a bounded FIFO cache of full Detect verdicts keyed by the
// exact normalized-source-determining input text. It is invalidated as a whole
// whenever the registry rule set or its action policy changes, so a cached
// verdict can never outlive the configuration that produced it.
//
// Load-dependent outcomes (deadline exceeded, rule panic, normalization
// failure) are never stored: they are not deterministic functions of the input.
type verdictCache struct {
	mu         sync.RWMutex
	generation uint64
	entries    map[string]Verdict
	order      []string
	keyBytes   int

	maxEntries  int
	maxKeyBytes int

	hits   atomic.Uint64
	misses atomic.Uint64
	stores atomic.Uint64
}

func newVerdictCache() *verdictCache {
	return &verdictCache{
		entries:     make(map[string]Verdict),
		maxEntries:  defaultVerdictCacheEntries,
		maxKeyBytes: defaultVerdictCacheKeyBytes,
	}
}

// invalidate drops every entry and advances the generation. Called whenever
// the registry snapshot changes (rule registration, enable/disable, policy
// hot reload).
func (c *verdictCache) invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.generation++
	c.entries = make(map[string]Verdict, len(c.entries))
	c.order = nil
	c.keyBytes = 0
	c.mu.Unlock()
}

// lookup returns a private copy of a cached verdict for the current
// generation. The caller receives owned slices.
func (c *verdictCache) lookup(key string) (Verdict, bool) {
	if c == nil {
		return Verdict{}, false
	}
	c.mu.RLock()
	verdict, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		c.misses.Add(1)
		return Verdict{}, false
	}
	c.hits.Add(1)
	return cloneVerdict(verdict), true
}

// store retains a deterministic verdict for key. Non-deterministic verdicts
// are rejected by the caller before reaching this method.
func (c *verdictCache) store(key string, verdict Verdict) {
	if c == nil {
		return
	}
	if len(key) > c.maxKeyBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		if len(c.entries) >= c.maxEntries || c.keyBytes+len(key) > c.maxKeyBytes {
			c.evictLocked()
		}
		c.entries[key] = cloneVerdict(verdict)
		c.order = append(c.order, key)
		c.keyBytes += len(key)
		c.stores.Add(1)
		return
	}
	// Refresh in place without growing the FIFO order.
	c.entries[key] = cloneVerdict(verdict)
}

// evictLocked drops the oldest quarter of entries. Caller holds the write
// lock. FIFO order keeps this O(evicted).
func (c *verdictCache) evictLocked() {
	if len(c.order) == 0 {
		return
	}
	target := len(c.order) - (len(c.order)*verdictCacheEvictNumerator)/verdictCacheEvictDenominator
	if target <= 0 {
		target = len(c.order) / 2
	}
	if target <= 0 {
		target = 1
	}
	for _, key := range c.order[:target] {
		if _, exists := c.entries[key]; exists {
			delete(c.entries, key)
			c.keyBytes -= len(key)
		}
	}
	remaining := len(c.order) - target
	copy(c.order, c.order[target:])
	for i := remaining; i < len(c.order); i++ {
		c.order[i] = ""
	}
	c.order = c.order[:remaining]
}

func (c *verdictCache) stats() (hits, misses, stores, size uint64) {
	if c == nil {
		return 0, 0, 0, 0
	}
	c.mu.RLock()
	size = uint64(len(c.entries))
	c.mu.RUnlock()
	return c.hits.Load(), c.misses.Load(), c.stores.Load(), size
}

// cloneVerdict returns a deep copy so cached and returned verdicts never
// share mutable slice backing arrays with callers.
func cloneVerdict(in Verdict) Verdict {
	out := in
	if in.Flags != nil {
		out.Flags = append([]string(nil), in.Flags...)
	}
	return out
}

// cacheableVerdict reports whether a verdict is a deterministic function of
// the input and rule set. Load-dependent and infrastructure failures are
// excluded.
func cacheableVerdict(v Verdict) bool {
	for _, flag := range v.Flags {
		switch flag {
		case FlagDetectTimeout, FlagDetectPanic, FlagNormalizationErr, FlagInvalidInput, FlagInvalidVerdict:
			return false
		}
	}
	return true
}
