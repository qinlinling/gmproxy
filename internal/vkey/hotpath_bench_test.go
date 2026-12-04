package vkey

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gmproxy/internal/gmcrypto/sm3"
)

func benchmarkAuthorizeCacheHit(b *testing.B, bus InvalidationBus) {
	b.Helper()
	store, err := OpenSQLite(filepath.Join(b.TempDir(), "vkeys.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1760000000, 0)
	options := Options{CacheTTL: time.Second, Now: func() time.Time { return now }}
	if bus != nil {
		options.InvalidationBus = bus
	}
	service, err := NewService(store, testHasher(), options)
	if err != nil {
		b.Fatal(err)
	}
	defer service.Close()
	issued, err := service.Issue(context.Background(), testIssueInput())
	if err != nil {
		b.Fatal(err)
	}
	req := AuthorizationRequest{
		VKeyID:   issued.Record.VKeyID,
		Secret:   issued.Secret,
		App:      "finance",
		User:     "u_001",
		Model:    "competition-finance-llm",
		ClientIP: "127.0.0.1",
	}
	if decision, err := service.Authorize(context.Background(), req); err != nil || !decision.Allowed {
		b.Fatalf("warmup authorization = %+v, err=%v", decision, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		decision, err := service.Authorize(context.Background(), req)
		if err != nil || !decision.Allowed || !decision.CacheHit {
			b.Fatalf("authorization = %+v, err=%v", decision, err)
		}
	}
}

func BenchmarkAuthorizeCacheHitLocalBus(b *testing.B) {
	benchmarkAuthorizeCacheHit(b, nil)
}

func BenchmarkAuthorizeCacheHitFileBus(b *testing.B) {
	path := filepath.Join(b.TempDir(), "invalidation.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	bus, err := NewFileInvalidationBus(path)
	if err != nil {
		b.Fatal(err)
	}
	benchmarkAuthorizeCacheHit(b, bus)
}

// BenchmarkAuthorizeCacheHitFileBusParallel drives the same cache-hit path
// from concurrent goroutines, which is where the per-request invalidation
// Sync serialization shows up (GOMAXPROCS=2 gateway at 500 QPS).
func BenchmarkAuthorizeCacheHitFileBusParallel(b *testing.B) {
	path := filepath.Join(b.TempDir(), "invalidation.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	bus, err := NewFileInvalidationBus(path)
	if err != nil {
		b.Fatal(err)
	}
	b.Helper()
	store, err := OpenSQLite(filepath.Join(b.TempDir(), "vkeys.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	now := time.Unix(1760000000, 0)
	service, err := NewService(store, testHasher(), Options{CacheTTL: time.Second, Now: func() time.Time { return now }, InvalidationBus: bus})
	if err != nil {
		b.Fatal(err)
	}
	defer service.Close()
	issued, err := service.Issue(context.Background(), testIssueInput())
	if err != nil {
		b.Fatal(err)
	}
	req := AuthorizationRequest{
		VKeyID:   issued.Record.VKeyID,
		Secret:   issued.Secret,
		App:      "finance",
		User:     "u_001",
		Model:    "competition-finance-llm",
		ClientIP: "127.0.0.1",
	}
	if decision, err := service.Authorize(context.Background(), req); err != nil || !decision.Allowed {
		b.Fatalf("warmup authorization = %+v, err=%v", decision, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			decision, err := service.Authorize(context.Background(), req)
			if err != nil || !decision.Allowed || !decision.CacheHit {
				b.Fatalf("authorization = %+v, err=%v", decision, err)
			}
		}
	})
}

func BenchmarkSecretHashSM3(b *testing.B) {
	hasher, err := NewSecretHasher(func(input []byte) [32]byte {
		sum, sumErr := sm3.Sum32(input)
		if sumErr != nil {
			panic(sumErr)
		}
		var out [32]byte
		copy(out[:], sum)
		return out
	})
	if err != nil {
		b.Fatal(err)
	}
	secret := []byte("test-only-secret")
	salt := []byte("test-only-salt-01")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = hasher.HashSecret(secret, salt)
	}
}
