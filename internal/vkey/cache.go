package vkey

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultCacheTTL = 500 * time.Millisecond
	minCacheTTL     = 100 * time.Millisecond
	maxCacheTTL     = time.Second
)

type cacheEntry struct {
	record     Record
	salt       []byte
	secretHash [32]byte
	expiresAt  time.Time
}

type cache struct {
	mu            sync.RWMutex
	ttl           time.Duration
	entries       map[string]cacheEntry
	versions      map[string]uint64
	hits          atomic.Uint64
	misses        atomic.Uint64
	invalidations atomic.Uint64
}

func newCache(ttl time.Duration) *cache {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	if ttl < minCacheTTL {
		ttl = minCacheTTL
	}
	if ttl > maxCacheTTL {
		ttl = maxCacheTTL
	}
	return &cache{
		ttl:      ttl,
		entries:  make(map[string]cacheEntry),
		versions: make(map[string]uint64),
	}
}

func (c *cache) get(id string, now time.Time) (cacheEntry, bool) {
	c.mu.RLock()
	entry, ok := c.entries[id]
	c.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		c.hits.Add(1)
		return entry, true
	}
	c.misses.Add(1)
	c.mu.Lock()
	if current, exists := c.entries[id]; exists && !now.Before(current.expiresAt) {
		delete(c.entries, id)
	}
	c.mu.Unlock()
	return cacheEntry{}, false
}

// generation identifies the invalidation epoch for one key. A cache fill is
// accepted only when no invalidation occurred while the durable record was
// being read.
func (c *cache) generation(id string) uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.versions[id]
}

func (c *cache) setIfGeneration(entry cacheEntry, generation uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.versions[entry.record.VKeyID] != generation {
		return false
	}
	c.entries[entry.record.VKeyID] = entry
	return true
}

func (c *cache) delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
	c.versions[id]++
	c.invalidations.Add(1)
}

func (c *cache) stats() (hits, misses, invalidations uint64, size int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hits.Load(), c.misses.Load(), c.invalidations.Load(), len(c.entries)
}
