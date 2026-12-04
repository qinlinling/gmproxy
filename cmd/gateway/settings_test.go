package main

import (
	"gmproxy/internal/config"
	"net/http"
	"testing"
)

func TestPolicySwitchKeepsLastUsableVersion(t *testing.T) {
	t.Setenv("GM_PII_ACTION", "block")
	t.Setenv("GM_UPSTREAM_AUTH_FILE", "")
	manager := config.NewManager("../../deploy/config/policy.yaml")
	snapshot, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	policies, err := newPolicies(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	next := snapshot
	next.Version++
	next.Policy.RateLimit.Burst++
	if err := policies.install(next); err != nil {
		t.Fatal(err)
	}
	invalid := next
	invalid.Version++
	invalid.Policy.Detection.L1Sync.PIIPatterns = []string{"undefined-rule"}
	if policies.install(invalid) == nil {
		t.Fatal("invalid detection policy accepted")
	}
	if active := policies.current.Load().config; active.Version != next.Version || active.Policy.RateLimit.Burst != next.Policy.RateLimit.Burst {
		t.Fatal("lost last usable policy")
	}
}

func TestDataTLSConfiguration(t *testing.T) {
	for _, tc := range []struct{ addr, cert, key string }{{"0.0.0.0:0", "", ""}, {"[::]:0", "", ""}, {"127.0.0.1:0", "cert", ""}} {
		if err := serveData(&http.Server{Addr: tc.addr}, tc.cert, tc.key); err == nil {
			t.Fatal("invalid listener configuration was accepted")
		}
	}
}
