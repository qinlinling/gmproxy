package main

import (
	"os"
	"runtime/debug"
	"runtime/metrics"
	"testing"
)

func gomemLimitBytes(t *testing.T) int64 {
	t.Helper()
	samples := []metrics.Sample{{Name: "/gc/gomemlimit:bytes"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindBad {
		t.Fatal("/gc/gomemlimit:bytes metric unavailable")
	}
	return int64(samples[0].Value.Uint64())
}

func TestApplyRuntimeGCDefaultsInstallsDefaultsWhenUnset(t *testing.T) {
	// An empty value counts as unset, matching envOr semantics.
	t.Setenv("GOGC", "")
	os.Unsetenv("GOGC")
	t.Setenv("GOMEMLIMIT", "")
	os.Unsetenv("GOMEMLIMIT")

	previousPercent := debug.SetGCPercent(-1)
	previousLimit := gomemLimitBytes(t)
	t.Cleanup(func() {
		debug.SetGCPercent(previousPercent)
		debug.SetMemoryLimit(previousLimit)
	})

	applyRuntimeGCDefaults()

	if got := debug.SetGCPercent(-1); got != defaultGCPercent {
		t.Fatalf("GC percent = %d, want default %d", got, defaultGCPercent)
	}
	if got := gomemLimitBytes(t); got != defaultGOMEMLIMITBytes {
		t.Fatalf("memory limit = %d bytes, want default %d", got, int64(defaultGOMEMLIMITBytes))
	}
}

func TestApplyRuntimeGCDefaultsRespectsExplicitEnv(t *testing.T) {
	t.Setenv("GOGC", "40")
	t.Setenv("GOMEMLIMIT", "123MiB")

	// Pin a known runtime state first: with both variables set the function
	// must not touch either target, so the pinned values survive.
	previousPercent := debug.SetGCPercent(37)
	previousLimit := gomemLimitBytes(t)
	t.Cleanup(func() {
		debug.SetGCPercent(previousPercent)
		debug.SetMemoryLimit(previousLimit)
	})

	applyRuntimeGCDefaults()

	if got := debug.SetGCPercent(-1); got != 37 {
		t.Fatalf("explicit GOGC=40 must not override the runtime target: got %d, want 37", got)
	}
	if got := gomemLimitBytes(t); got != previousLimit {
		t.Fatalf("explicit GOMEMLIMIT must not override the runtime limit: got %d, want %d", got, previousLimit)
	}
}
