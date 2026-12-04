package vkey

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testHasher() SecretHasher {
	hasher, err := NewSecretHasher(func(input []byte) [32]byte { return sha256.Sum256(input) })
	if err != nil {
		panic(err)
	}
	return hasher
}

func testIssueInput() IssueInput {
	return IssueInput{
		VKeyID:         "vk_000000000001",
		Scope:          Scope{App: "finance", User: "u_001", Models: []string{"competition-finance-llm"}},
		RateLimitQPS:   100,
		QuotaTokensDay: 1000,
	}
}

func TestAuthorizeUsesCacheAndRevokeInvalidates(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "vkeys.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, testHasher(), Options{CacheTTL: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	issued, err := service.Issue(context.Background(), testIssueInput())
	if err != nil {
		t.Fatal(err)
	}
	req := AuthorizationRequest{VKeyID: issued.Record.VKeyID, Secret: issued.Secret, App: "finance", User: "u_001", Model: "competition-finance-llm"}
	first, err := service.Authorize(context.Background(), req)
	if err != nil || !first.Allowed || first.CacheHit {
		t.Fatalf("first authorization = %+v, err=%v", first, err)
	}
	second, err := service.Authorize(context.Background(), req)
	if err != nil || !second.Allowed || !second.CacheHit {
		t.Fatalf("cached authorization = %+v, err=%v", second, err)
	}
	if _, err := service.Revoke(context.Background(), issued.Record.VKeyID); err != nil {
		t.Fatal(err)
	}
	revoked, err := service.Authorize(context.Background(), req)
	if err != nil || revoked.Allowed || revoked.Code != CodeStateRevoked || revoked.CacheHit {
		t.Fatalf("revoked authorization = %+v, err=%v", revoked, err)
	}
}

func TestFileInvalidationBusKeepsPartialLineForNextSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalidation.jsonl")
	bus, err := NewFileInvalidationBus(path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	events := make([]InvalidationEvent, 0, 1)
	unsubscribe, err := bus.Subscribe(func(event InvalidationEvent) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unsubscribe()
	partial := `{"vkey_id":"vk_partial","from":"active"`
	if err := os.WriteFile(path, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bus.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	partialCount := len(events)
	mu.Unlock()
	if partialCount != 0 {
		t.Fatalf("partial line dispatched %d events", partialCount)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`,"to":"revoked","invalidated_at":"2026-10-09T00:00:00Z"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bus.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].VKeyID != "vk_partial" {
		t.Fatalf("events = %+v", events)
	}
}

func TestSQLiteAllowsConcurrentReadsDuringTransition(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "vkeys.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	record := Record{
		VKeyID:         "vk_000000000002",
		SecretHash:     strings.Repeat("0", 64),
		Salt:           "AAAAAAAAAAAAAAAAAAAAAA==",
		Scope:          Scope{App: "finance", User: "u_002", Models: []string{"m"}},
		State:          StateActive,
		RateLimitQPS:   1,
		QuotaTokensDay: 1,
		CreatedAt:      now,
		UpdatedAt:      now,
		Labels:         map[string]string{},
	}
	if err := store.Create(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := store.Get(context.Background(), record.VKeyID); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := store.Transition(context.Background(), record.VKeyID, []State{StateActive}, StateRevoked, time.Now().UTC()); err != nil {
			errs <- err
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), record.VKeyID)
	if err != nil || got.State != StateRevoked {
		t.Fatalf("final record = %+v, err=%v", got, err)
	}
}

func TestCrossServiceFileInvalidationRevokesCachedAuthorization(t *testing.T) {
	dir := t.TempDir()
	invalidationPath := filepath.Join(dir, "invalidation.jsonl")
	adminStore, err := OpenSQLite(filepath.Join(dir, "vkeys.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	gatewayStore, err := OpenSQLite(filepath.Join(dir, "vkeys.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	adminBus, err := NewFileInvalidationBus(invalidationPath)
	if err != nil {
		t.Fatal(err)
	}
	gatewayBus, err := NewFileInvalidationBus(invalidationPath)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := NewService(adminStore, testHasher(), Options{InvalidationBus: adminBus})
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewService(gatewayStore, testHasher(), Options{InvalidationBus: gatewayBus})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = gateway.Close()
		_ = admin.Close()
	})
	issued, err := admin.Issue(context.Background(), testIssueInput())
	if err != nil {
		t.Fatal(err)
	}
	req := AuthorizationRequest{VKeyID: issued.Record.VKeyID, Secret: issued.Secret, App: "finance", User: "u_001", Model: "competition-finance-llm"}
	if decision, err := gateway.Authorize(context.Background(), req); err != nil || !decision.Allowed {
		t.Fatalf("initial gateway authorization = %+v, err=%v", decision, err)
	}
	if _, err := admin.Revoke(context.Background(), issued.Record.VKeyID); err != nil {
		t.Fatal(err)
	}
	decision, err := gateway.Authorize(context.Background(), req)
	if err != nil || decision.Allowed || decision.Code != CodeStateRevoked {
		t.Fatalf("post-revoke gateway authorization = %+v, err=%v", decision, err)
	}
}

func TestFileInvalidationBusConcurrentSyncDispatchesEachEventOnce(t *testing.T) {
	// The lock-free Sync fast path must not lose or double-dispatch events
	// when several goroutines sync while another appends: every event reaches
	// the handler exactly once.
	dir := t.TempDir()
	path := filepath.Join(dir, "invalidation.jsonl")
	bus, err := NewFileInvalidationBus(path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := map[string]int{}
	unsubscribe, err := bus.Subscribe(func(event InvalidationEvent) {
		mu.Lock()
		defer mu.Unlock()
		seen[event.VKeyID]++
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unsubscribe()

	stop := make(chan struct{})
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := bus.Sync(context.Background()); err != nil {
					t.Errorf("concurrent sync: %v", err)
					return
				}
			}
		}()
	}

	const total = 60
	for i := 0; i < total; i++ {
		line, err := json.Marshal(InvalidationEvent{
			VKeyID:        fmt.Sprintf("k%03d", i),
			From:          StateActive,
			To:            StateRevoked,
			InvalidatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	workers.Wait()
	if err := bus.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != total {
		t.Fatalf("dispatched %d distinct events, want %d", len(seen), total)
	}
	for id, count := range seen {
		if count != 1 {
			t.Fatalf("event %s dispatched %d times, want exactly once", id, count)
		}
	}
}
