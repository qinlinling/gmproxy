package vkey

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Options controls service-local behavior. CacheTTL is clamped to 100ms..1s so hot paths remain cacheable while invalidation remains authoritative.
type Options struct {
	CacheTTL        time.Duration
	Now             func() time.Time
	InvalidationBus InvalidationBus
}

type CacheStats struct {
	Hits          uint64        `json:"hits"`
	Misses        uint64        `json:"misses"`
	Invalidations uint64        `json:"invalidations"`
	Size          int           `json:"size"`
	TTL           time.Duration `json:"ttl"`
}

// Service is the stable service API consumed by M09 Admin and M01 gateway.
// It intentionally exposes no HTTP concerns.
type Service struct {
	store  Store
	hasher SecretHasher
	cache  *cache
	bus    InvalidationBus
	now    func() time.Time

	mu          sync.RWMutex
	unsubscribe func()
}

func NewService(store Store, hasher SecretHasher, opts Options) (*Service, error) {
	if store == nil {
		return nil, newError(CodeValidationFailed, "store is required", nil)
	}
	if hasher == nil {
		return nil, newError(CodeValidationFailed, "secret hasher is required", nil)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	bus := opts.InvalidationBus
	if bus == nil {
		bus = NewLocalBus()
	}
	s := &Service{
		store:  store,
		hasher: hasher,
		cache:  newCache(opts.CacheTTL),
		bus:    bus,
		now:    now,
	}
	unsubscribe, err := bus.Subscribe(func(event InvalidationEvent) {
		s.cache.delete(event.VKeyID)
	})
	if err != nil {
		return nil, err
	}
	s.unsubscribe = unsubscribe
	return s, nil
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	if s.unsubscribe != nil {
		s.unsubscribe()
		s.unsubscribe = nil
	}
	return s.store.Close()
}

// Issue creates an active key and returns its plaintext secret exactly once.
func (s *Service) Issue(ctx context.Context, in IssueInput) (IssueResult, error) {
	if err := validateIssue(in); err != nil {
		return IssueResult{}, err
	}
	id := strings.TrimSpace(in.VKeyID)
	if id == "" {
		generated, err := generateVKeyID()
		if err != nil {
			return IssueResult{}, err
		}
		id = generated
	}
	if err := validateVKeyID(id); err != nil {
		return IssueResult{}, err
	}
	secret, err := generateSecret()
	if err != nil {
		return IssueResult{}, err
	}
	rawSalt, encodedSalt, err := generateSalt()
	if err != nil {
		return IssueResult{}, err
	}
	now := s.now().UTC().Truncate(time.Nanosecond)
	record := Record{
		VKeyID:         id,
		SecretHash:     encodeHash(s.hasher.HashSecret([]byte(secret), rawSalt)),
		Salt:           encodedSalt,
		Scope:          normalizeScope(in.Scope),
		State:          StateActive,
		RateLimitQPS:   in.RateLimitQPS,
		QuotaTokensDay: in.QuotaTokensDay,
		IPWhitelist:    cloneStrings(in.IPWhitelist),
		CreatedAt:      now,
		UpdatedAt:      now,
		RevokedAt:      nil,
		Labels:         cloneLabels(in.Labels),
	}
	s.mu.Lock()
	err = s.store.Create(ctx, record)
	s.mu.Unlock()
	if err != nil {
		return IssueResult{}, err
	}
	s.cache.delete(record.VKeyID)
	return IssueResult{Record: cloneRecord(record), Secret: secret}, nil
}

func (s *Service) Get(ctx context.Context, vkeyID string) (Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, err := s.store.Get(ctx, strings.TrimSpace(vkeyID))
	if err != nil {
		if err == ErrStoreNotFound {
			return Record{}, newError(CodeNotFound, "virtual key not found", err)
		}
		return Record{}, err
	}
	return cloneRecord(record), nil
}

func (s *Service) List(ctx context.Context, filter ListFilter) ([]Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	records, err := s.store.List(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]Record, len(records))
	for i := range records {
		out[i] = cloneRecord(records[i])
	}
	return out, nil
}

func (s *Service) Disable(ctx context.Context, vkeyID string) (Record, error) {
	return s.transition(ctx, vkeyID, []State{StateActive}, StateDisabled)
}

func (s *Service) Enable(ctx context.Context, vkeyID string) (Record, error) {
	return s.transition(ctx, vkeyID, []State{StateDisabled}, StateActive)
}

// Revoke is irreversible. It synchronously removes the cache entry and
// publishes an invalidation event before returning success.
func (s *Service) Revoke(ctx context.Context, vkeyID string) (Record, error) {
	return s.transition(ctx, vkeyID, []State{StateActive, StateDisabled}, StateRevoked)
}

func (s *Service) transition(ctx context.Context, vkeyID string, from []State, to State) (Record, error) {
	id := strings.TrimSpace(vkeyID)
	if id == "" {
		return Record{}, newError(CodeInvalidStateRequest, "vkey_id is required", nil)
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.store.Get(ctx, id)
	if err != nil {
		if err == ErrStoreNotFound {
			return Record{}, newError(CodeNotFound, "virtual key not found", err)
		}
		return Record{}, err
	}
	record, err := s.store.Transition(ctx, id, from, to, now)
	if err != nil {
		if err == ErrStoreNotFound {
			return Record{}, newError(CodeNotFound, "virtual key not found", err)
		}
		if code := ErrorCode(err); code == CodeStateConflict && old.State == StateRevoked {
			return Record{}, newError(CodeRevokeImmutable, "revoked key cannot be changed", err)
		}
		return Record{}, err
	}
	s.cache.delete(id)
	event := InvalidationEvent{VKeyID: id, From: old.State, To: record.State, InvalidatedAt: now}
	if err := s.bus.Publish(ctx, event); err != nil {
		return cloneRecord(record), newError(CodeInvalidationFailed, "publish invalidation event", err)
	}
	return cloneRecord(record), nil
}

// AuthorizationRequest is the data-plane input after session/AEAD processing.
type AuthorizationRequest struct {
	VKeyID   string
	Secret   string
	App      string
	User     string
	Model    string
	ClientIP string
}

// AuthorizationDecision is deliberately explicit so M09 can map a denial to
// 403 without guessing which scope or state rule failed.
type AuthorizationDecision struct {
	Allowed  bool    `json:"allowed"`
	Code     string  `json:"code,omitempty"`
	Record   *Record `json:"record,omitempty"`
	CacheHit bool    `json:"cache_hit"`
}

func (s *Service) Authorize(ctx context.Context, req AuthorizationRequest) (AuthorizationDecision, error) {
	id := strings.TrimSpace(req.VKeyID)
	if id == "" || req.Secret == "" {
		return AuthorizationDecision{Allowed: false, Code: CodeAuthFailed}, nil
	}
	if syncer, ok := s.bus.(interface{ Sync(context.Context) error }); ok {
		if err := syncer.Sync(ctx); err != nil {
			return AuthorizationDecision{}, err
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	entry, cacheHit := s.cache.get(id, now)
	var (
		record     Record
		salt       []byte
		secretHash [32]byte
	)
	if cacheHit {
		record, salt, secretHash = entry.record, entry.salt, entry.secretHash
	} else {
		var err error
		generation := s.cache.generation(id)
		record, err = s.store.Get(ctx, id)
		if err != nil {
			if err == ErrStoreNotFound {
				return AuthorizationDecision{Allowed: false, Code: CodeAuthFailed}, nil
			}
			return AuthorizationDecision{}, err
		}
		salt, err = decodeSalt(record.Salt)
		if err != nil {
			return AuthorizationDecision{}, err
		}
		secretHash, err = decodeHash(record.SecretHash)
		if err != nil {
			return AuthorizationDecision{Allowed: false, Code: CodeAuthFailed}, nil
		}
		// A transition may have been appended while the durable read was in
		// flight. Reconcile once before filling the cache and fail closed if
		// that key was invalidated, preventing an old active record from
		// being republished into the hot path.
		if syncer, ok := s.bus.(interface{ Sync(context.Context) error }); ok {
			if err := syncer.Sync(ctx); err != nil {
				return AuthorizationDecision{}, err
			}
		}
		if s.cache.generation(id) != generation {
			return AuthorizationDecision{Allowed: false, Code: CodeAuthFailed}, nil
		}
		s.cache.setIfGeneration(cacheEntry{
			record:     cloneRecord(record),
			salt:       append([]byte(nil), salt...),
			secretHash: secretHash,
			expiresAt:  now.Add(s.cache.ttl),
		}, generation)
	}
	expected := s.hasher.HashSecret([]byte(req.Secret), salt)
	if subtle.ConstantTimeCompare(expected[:], secretHash[:]) != 1 {
		return AuthorizationDecision{Allowed: false, Code: CodeAuthFailed, CacheHit: cacheHit}, nil
	}
	result := AuthorizationDecision{Record: ptrRecord(record), CacheHit: cacheHit}
	switch record.State {
	case StateDisabled:
		result.Code = CodeStateDisabled
		return result, nil
	case StateRevoked:
		result.Code = CodeStateRevoked
		return result, nil
	}
	if req.App != record.Scope.App {
		result.Code = CodeScopeAppDenied
		return result, nil
	}
	if !matchUserScope(record.Scope.User, req.User) {
		result.Code = CodeScopeUserDenied
		return result, nil
	}
	if !containsString(record.Scope.Models, req.Model) {
		result.Code = CodeScopeModelDenied
		return result, nil
	}
	if !ipAllowed(record.IPWhitelist, req.ClientIP) {
		result.Code = CodeIPDenied
		return result, nil
	}
	result.Allowed = true
	result.Code = ""
	return result, nil
}

func (s *Service) CacheStats() CacheStats {
	hits, misses, invalidations, size := s.cache.stats()
	return CacheStats{Hits: hits, Misses: misses, Invalidations: invalidations, Size: size, TTL: s.cache.ttl}
}

func ptrRecord(record Record) *Record {
	out := cloneRecord(record)
	return &out
}

func normalizeScope(scope Scope) Scope {
	return Scope{App: strings.TrimSpace(scope.App), User: strings.TrimSpace(scope.User), Models: cloneStrings(scope.Models)}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// matchUserScope supports the documented wildcard form, e.g. u_*. Literal
// matching remains exact and a pattern cannot broaden model authorization.
func matchUserScope(pattern, user string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return pattern == user
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(user, parts[0]) {
		return false
	}
	user = user[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		part := parts[i]
		if part == "" {
			continue
		}
		idx := strings.Index(user, part)
		if idx < 0 {
			return false
		}
		user = user[idx+len(part):]
	}
	return strings.HasSuffix(user, parts[len(parts)-1])
}

func ipAllowed(allowlist []string, clientIP string) bool {
	if len(allowlist) == 0 {
		return true
	}
	addr, ok := parseIP(clientIP)
	if !ok {
		return false
	}
	for _, entry := range allowlist {
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err == nil && prefix.Contains(addr) {
				return true
			}
			continue
		}
		if allowed, err := netip.ParseAddr(entry); err == nil && allowed == addr {
			return true
		}
	}
	return false
}

func parseIP(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func generateVKeyID() (string, error) {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return "", newError(CodeStorage, "generate vkey id", err)
	}
	return "vk_" + hex.EncodeToString(raw), nil
}

func validateVKeyID(id string) error {
	if !strings.HasPrefix(id, "vk_") || len(id) < 7 {
		return newError(CodeValidationFailed, "vkey_id must use vk_ prefix", nil)
	}
	for _, r := range id[3:] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return newError(CodeValidationFailed, "vkey_id must be lowercase hex", nil)
		}
	}
	return nil
}
