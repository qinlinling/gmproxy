package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"gmproxy/internal/config"
	"gmproxy/internal/detect/contract"
	"gmproxy/internal/detect/rules/l1"
	"gmproxy/internal/proxy/forward"
	"gmproxy/internal/proxy/router"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type principal struct {
	App  string
	User string
}
type upstreamCredential struct {
	Endpoint      string
	Authorization string
}

func readSettings(path string, dst any) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid settings JSON")
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing settings JSON")
	}
	return nil
}

type livePolicy struct {
	config   config.VersionedPolicy
	detector *contract.Registry
}
type policies struct {
	current     atomic.Pointer[livePolicy]
	actions     contract.ActionPolicy
	credentials map[string]upstreamCredential
}

func newPolicies(snapshot config.VersionedPolicy) (*policies, error) {
	p := &policies{actions: contract.DefaultActionPolicy()}
	switch os.Getenv("GM_PII_ACTION") {
	case "", "block":
	case "mask":
		p.actions.PII = contract.ActionMask
	default:
		return nil, errors.New("GM_PII_ACTION must be block or mask")
	}
	if err := readSettings(os.Getenv("GM_UPSTREAM_AUTH_FILE"), &p.credentials); err != nil {
		return nil, err
	}
	for name, c := range p.credentials {
		u, e := url.Parse(c.Endpoint)
		if name == "" || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.TrimSpace(c.Authorization) == "" || strings.ContainsAny(c.Authorization, "\r\n") {
			return nil, errors.New("invalid upstream authorization configuration; HTTPS endpoint required")
		}
	}
	return p, p.install(snapshot)
}
func (p *policies) install(s config.VersionedPolicy) error {
	if old := p.current.Load(); old != nil {
		if s.Version != old.config.Version+1 {
			return errors.New("policy version must advance by one")
		}
		if old.config.Policy.Session != s.Policy.Session || old.config.Policy.Audit != s.Policy.Audit {
			return errors.New("audit and session changes require a gateway restart")
		}
	}
	det, err := l1.NewRegistry(contract.YAMLToggles(s.Policy.Detection.L1Sync), p.actions)
	if err != nil {
		return err
	}
	for _, r := range s.Policy.Upstreams {
		u, err := url.Parse(r.Endpoint)
		if err != nil || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
			return errors.New("remote upstreams require HTTPS; local HTTP requires a loopback IP")
		}
		if c, ok := p.credentials[r.Name]; ok && c.Endpoint != r.Endpoint {
			return errors.New("upstream credential endpoint mismatch")
		}
	}
	p.current.Store(&livePolicy{config: s, detector: det})
	return nil
}
func (p *policies) watch(ctx context.Context, path string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastRejected []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			data, err := os.ReadFile(path)
			if err != nil {
				if lastRejected != nil && len(lastRejected) == 0 {
					continue
				}
				lastRejected = []byte{}
				log.Print("policy file unavailable; retaining active policy")
				continue
			}
			if bytes.Equal(data, p.current.Load().config.RawYAML) || bytes.Equal(data, lastRejected) {
				continue
			}
			next, err := config.ParseAndValidate(data)
			if err == nil {
				err = p.install(next)
			}
			if err != nil {
				lastRejected = data
				log.Print("gateway rejected policy update; retaining active policy")
				continue
			}
			lastRejected = nil
			log.Printf("gateway applied policy version %d", next.Version)
		}
	}
}
func (p *policies) Resolve(model string) (forward.Route, error) {
	return p.resolveAt(p.current.Load(), model)
}

func (p *policies) resolveAt(active *livePolicy, model string) (forward.Route, error) {
	r, err := router.New(active.config.Policy).Resolve(model)
	if err != nil {
		return forward.Route{}, err
	}
	return forward.Route{Model: r.Model, Upstream: r.Upstream, Endpoint: r.Endpoint, Timeout: time.Duration(r.TimeoutMS) * time.Millisecond, Authorization: p.credentials[r.Upstream].Authorization}, nil
}
func serveData(server *http.Server, cert, key string) error {
	if (cert == "") != (key == "") {
		return errors.New("both data TLS certificate and key are required")
	}
	if cert != "" {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		return server.ListenAndServeTLS(cert, key)
	}
	host, _, err := net.SplitHostPort(server.Addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("plain HTTP requires a loopback IP listener")
	}
	return server.ListenAndServe()
}
