package router

import (
	"errors"
	"testing"

	"gmproxy/internal/config"
)

func TestResolveKnownAndUnknownModel(t *testing.T) {
	r := New(config.Policy{Upstreams: []config.Upstream{{Name: "mock", Endpoint: "http://127.0.0.1:9001", Models: []string{"fin-llm-70b"}, TimeoutMS: 30000}}})
	route, err := r.Resolve("fin-llm-70b")
	if err != nil || route.Upstream != "mock" || route.Endpoint != "http://127.0.0.1:9001" {
		t.Fatalf("route=%+v err=%v", route, err)
	}
	if _, err := r.Resolve("missing"); !errors.Is(err, ErrUnknownModel) {
		t.Fatalf("unknown model err=%v", err)
	}
}
