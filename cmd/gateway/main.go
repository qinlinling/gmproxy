package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"gmproxy/internal/audit"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"gmproxy/internal/config"
	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm3"
	"gmproxy/internal/gmsession"
	"gmproxy/internal/keys"

	"gmproxy/internal/proxy/forward"

	"gmproxy/internal/vkey"
)

// Leave room below the soft heap limit during steady traffic. The standard
// GOGC and GOMEMLIMIT settings can override these defaults.
const (
	defaultGCPercent       = 75
	defaultGOMEMLIMITBytes = 200 << 20
)

// applyRuntimeGCDefaults installs the defaults above only when the operator
// did not set the variables explicitly (an empty value counts as unset, the
// same convention as envOr), so harness/deploy overrides win.
func applyRuntimeGCDefaults() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(defaultGCPercent)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defaultGOMEMLIMITBytes)
	}
	gogc := os.Getenv("GOGC")
	if gogc == "" {
		gogc = strconv.Itoa(defaultGCPercent)
	}
	limit := os.Getenv("GOMEMLIMIT")
	if limit == "" {
		limit = "200MiB"
	}
	log.Printf("gateway GC config: GOGC=%s GOMEMLIMIT=%s", gogc, limit)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	applyRuntimeGCDefaults()
	stopProfile := startRotatingCPUProfile(os.Getenv("GM_CPU_PROFILE"))
	defer stopProfile()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	manager := config.NewManager(envOr("GM_POLICY", "deploy/config/policy.yaml"))
	if _, err := manager.Load(); err != nil {
		return err
	}
	snapshot := manager.Snapshot()
	policies, err := newPolicies(snapshot)
	if err != nil {
		return err
	}
	var principals map[string]principal
	if err := readSettings(os.Getenv("GM_CLIENT_IDENTITIES_FILE"), &principals); err != nil {
		return err
	}
	masterKEK := os.Getenv("GM_MASTER_KEK")
	if masterKEK == "" {
		return errors.New("GM_MASTER_KEK is required")
	}
	sessionKeys, err := keys.NewMemoryProvider([]byte(masterKEK))
	if err != nil {
		return err
	}
	defer sessionKeys.Close()

	crypto := provider.Default()
	identity, err := gmsession.NewIdentity(crypto)
	if err != nil {
		return err
	}
	defer identity.Close()
	if publicKeyFile := os.Getenv("GM_SERVER_PUBLIC_KEY_FILE"); publicKeyFile != "" {
		if err := os.WriteFile(publicKeyFile, []byte(base64.StdEncoding.EncodeToString(identity.PublicKeyDER)), 0o600); err != nil {
			return err
		}
	}
	clientKeys, err := loadClientKeys(envOr("GM_CLIENT_KEYS_FILE", ""))
	if err != nil {
		return err
	}
	for id, p := range principals {
		if _, ok := clientKeys[id]; !ok || p.App == "" || p.User == "" {
			return errors.New("identity mapping requires a registered client and nonempty app/user")
		}
	}
	sessionServer, err := gmsession.NewServer(gmsession.ServerConfig{
		Crypto:     crypto,
		Identity:   identity,
		Clients:    clientKeys,
		Sessions:   sessionKeys,
		SessionTTL: time.Duration(snapshot.Policy.Session.TTLMinutes) * time.Minute,
	})
	if err != nil {
		return err
	}
	defer sessionServer.Close()

	vkeyStore, err := vkey.OpenSQLite(envOr("GM_VKEY_STORE", "runtime/vkeys.sqlite"))
	if err != nil {
		return err
	}
	defer vkeyStore.Close()
	vkeyHasher, err := vkey.NewSecretHasher(sm3Sum256)
	if err != nil {
		return err
	}
	vkeyBus, err := vkey.NewFileInvalidationBus(envOr("GM_VKEY_INVALIDATION_FILE", "runtime/vkey-invalidation.jsonl"))
	if err != nil {
		return err
	}
	vkeys, err := vkey.NewService(vkeyStore, vkeyHasher, vkey.Options{CacheTTL: 500 * time.Millisecond, InvalidationBus: vkeyBus})
	if err != nil {
		return err
	}
	defer vkeys.Close()

	auditPolicy := snapshot.Policy.Audit
	auditService, err := audit.NewService(audit.Config{Path: filepath.Join(envOr("GM_AUDIT_DIR", "runtime/audit"), "data.jsonl"), UserSalt: os.Getenv("GM_AUDIT_USER_SALT"), Hasher: audit.NewSM3Hasher(), QueueSize: auditPolicy.QueueSize, BatchSize: auditPolicy.BatchSize, FlushInterval: time.Duration(auditPolicy.FlushIntervalMS) * time.Millisecond, OverflowPolicy: auditPolicy.Overflow})
	if err != nil {
		return err
	}
	defer func() {
		if err := auditService.Close(); err != nil {
			log.Print("gateway audit flush failed")
		}
	}()

	// One shared forward Service for the whole gateway: it owns the upstream
	// connection pool and the breaker group. Per-request stream encryptors
	// travel in the request context (forward.WithStreamHook) instead of
	// building a Service - and a cloned http.Transport - per request.
	forwardService := forward.New(policies, forward.Config{Timeout: 30 * time.Second}, forward.Hooks{Forward: forwardAudit{}, Stream: forward.ContextStreamHook()})
	gateway, err := newGateway(sessionServer, forwardService, policies, vkeys, identity.PublicKeyDER, auditService, principals)
	if err != nil {
		return err
	}
	engine := gin.New()
	engine.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) { c.AbortWithStatus(500) }))
	engine.GET("/healthz", func(c *gin.Context) {
		if gateway.auditFailed.Load() || auditService.Failed() {
			c.AbortWithStatus(503)
			return
		}
		c.Header("X-Policy-Version", strconv.Itoa(policies.current.Load().config.Version))
		c.String(http.StatusOK, "ok")
	})
	engine.GET("/gm/server-info", gateway.handleServerInfo)
	engine.POST("/gm/handshake", gateway.handleHandshake)
	engine.POST("/v1/chat/completions", gin.WrapF(gateway.serveChat))

	addr := envOr("GM_DATA_ADDR", "127.0.0.1:8443")
	server := &http.Server{Addr: addr, Handler: engine, ReadHeaderTimeout: 10 * time.Second}
	go policies.watch(ctx, manager.Path())
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	log.Printf("gateway listening on %s", addr)
	err = serveData(server, os.Getenv("GM_DATA_TLS_CERT_FILE"), os.Getenv("GM_DATA_TLS_KEY_FILE"))
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-shutdownDone
	return nil
}

func sm3Sum256(input []byte) [32]byte {
	sum, err := sm3.Sum32(input)
	if err != nil {
		panic(err)
	}
	var out [32]byte
	copy(out[:], sum)
	return out
}

func loadClientKeys(path string) (gmsession.StaticClientKeyResolver, error) {
	result := gmsession.StaticClientKeyResolver{}
	if path == "" {
		return result, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	for id, encoded := range raw {
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, err
		}
		result[id] = der
	}
	return result, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// startRotatingCPUProfile writes CPU profiles in fixed-length segments so a
// hard process kill (TerminateProcess on Windows never runs deferred stops)
// still leaves analyzable data behind. It returns a stop function that
// finalizes the current segment.
func startRotatingCPUProfile(basePath string) func() {
	if basePath == "" {
		return func() {}
	}
	const segment = 20 * time.Second
	segmentIndex := 0
	openSegment := func() *os.File {
		path := basePath
		if segmentIndex > 0 {
			path = fmt.Sprintf("%s.%d", basePath, segmentIndex)
		}
		file, err := os.Create(path)
		if err != nil {
			log.Printf("cpu profile segment create failed: %v", err)
			return nil
		}
		if err := pprof.StartCPUProfile(file); err != nil {
			log.Printf("cpu profile start failed: %v", err)
			file.Close()
			return nil
		}
		return file
	}
	current := openSegment()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(segment)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				pprof.StopCPUProfile()
				if current != nil {
					current.Close()
				}
				segmentIndex++
				current = openSegment()
			}
		}
	}()
	return func() {
		close(done)
		pprof.StopCPUProfile()
		if current != nil {
			current.Close()
		}
	}
}
