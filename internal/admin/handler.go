package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxAdminBodyBytes = 1 << 20

type Config struct {
	Addr   string
	Basic  BasicCredentials
	TLS    TLSMaterial
	VKeys  VKeyService
	Policy PolicyService
	Audit  AuditService
}

type Server struct {
	config      Config
	auth        Authenticator
	tlsMaterial TLSMaterial
	handler     http.Handler
}

func NewServer(config Config) (*Server, error) {
	basicConfigured := strings.TrimSpace(config.Basic.Username) != "" && len(config.Basic.Password) > 0
	if (strings.TrimSpace(config.Basic.Username) != "") != (len(config.Basic.Password) > 0) {
		return nil, errors.New("admin Basic username and password are both required")
	}
	if basicConfigured && len(config.Basic.Password) < 16 {
		return nil, errors.New("admin Basic password must be at least 16 characters")
	}
	if !basicConfigured && !config.TLS.MTLSActive() {
		return nil, errors.New("admin Basic or mTLS credentials are required")
	}
	if config.VKeys == nil || config.Policy == nil || config.Audit == nil {
		return nil, errors.New("admin requires VKeys, Policy and Audit services")
	}
	if config.TLS.Enabled() {
		if err := config.TLS.Validate(); err != nil {
			return nil, err
		}
	}
	server := &Server{
		config:      config,
		auth:        Authenticator{Basic: &config.Basic, MTLS: config.TLS.MTLSActive()},
		tlsMaterial: config.TLS,
	}
	server.handler = http.HandlerFunc(server.serve)
	return server, nil
}

func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) Addr() string { return s.config.Addr }

func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := s.config.Addr
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	if !s.tlsMaterial.Enabled() {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("plain HTTP admin requires a loopback IP listener")
		}
	}
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	if s.tlsMaterial.Enabled() {
		tlsConfig, err := s.tlsMaterial.ServerTLSConfig()
		if err != nil {
			return err
		}
		httpServer.TLSConfig = tlsConfig
	}
	errCh := make(chan error, 1)
	go func() {
		if s.tlsMaterial.Enabled() {
			errCh <- httpServer.ListenAndServeTLS("", "")
		} else {
			errCh <- httpServer.ListenAndServe()
		}
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	traceID := requestTraceID(r)
	w.Header().Set("X-Trace-Id", traceID)
	identity, ok := s.auth.Authenticate(r)
	if !ok {
		s.emitAudit(r.Context(), AdminAuditEvent{
			Timestamp: time.Now().UTC(),
			Actor:     "anonymous",
			Action:    "authenticate",
			Target:    r.Method + " " + r.URL.Path,
			Result:    "denied",
			TraceID:   traceID,
		})
		w.Header().Set("WWW-Authenticate", `Basic realm="gm-admin", charset="UTF-8"`)
		writeError(w, http.StatusUnauthorized, "AUTH_REQUIRED", "admin authentication required", traceID)
		return
	}
	s.route(w, r, identity, traceID)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, identity Identity, traceID string) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case path == "/admin/v1/vkeys":
		switch r.Method {
		case http.MethodPost:
			s.createVKey(w, r, identity, traceID)
		case http.MethodGet:
			s.listVKeys(w, r, identity, traceID)
		default:
			methodNotAllowed(w, traceID)
		}
	case strings.HasPrefix(path, "/admin/v1/vkeys/"):
		segment := strings.TrimPrefix(path, "/admin/v1/vkeys/")
		if strings.Contains(segment, "/") {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "resource not found", traceID)
			return
		}
		if id, action, ok := splitStateAction(segment); ok {
			if r.Method != http.MethodPost {
				methodNotAllowed(w, traceID)
				return
			}
			s.setVKeyState(w, r, identity, traceID, id, action)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, traceID)
			return
		}
		s.getVKey(w, r, identity, traceID, segment)
	case path == "/admin/v1/policy":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, traceID)
			return
		}
		s.updatePolicy(w, r, identity, traceID)
	case path == "/admin/v1/audit":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, traceID)
			return
		}
		s.queryAudit(w, r, identity, traceID)
	default:
		writeError(w, http.StatusNotFound, "NOT_FOUND", "resource not found", traceID)
	}
}

func splitStateAction(segment string) (string, VKeyState, bool) {
	for _, action := range []string{"disable", "revoke", "enable"} {
		suffix := ":" + action
		if strings.HasSuffix(segment, suffix) {
			id := strings.TrimSuffix(segment, suffix)
			if id == "" {
				return "", "", false
			}
			state, ok := parseStateAction(action)
			return id, state, ok
		}
	}
	return "", "", false
}

func (s *Server) createVKey(w http.ResponseWriter, r *http.Request, identity Identity, traceID string) {
	var request CreateVKeyRequest
	if err := decodeJSONBody(w, r, &request); err != nil {
		s.auditOperation(r.Context(), identity, "vkey.create", "vkeys", "invalid", traceID)
		badRequest(w, traceID, err.Error())
		return
	}
	if err := validateCreateRequest(request); err != nil {
		s.auditOperation(r.Context(), identity, "vkey.create", "vkeys", "invalid", traceID)
		badRequest(w, traceID, err.Error())
		return
	}
	record, secret, err := s.config.VKeys.Create(r.Context(), request)
	if err != nil {
		status, _, message := serviceStatus(err)
		s.auditOperation(r.Context(), identity, "vkey.create", "vkeys", "error", traceID)
		writeError(w, status, serviceCode(err), message, traceID)
		return
	}
	if err := s.auditOperation(r.Context(), identity, "vkey.create", record.VKeyID, "success", traceID); err != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	writeJSON(w, http.StatusCreated, CreateVKeyResponse{VKey: record, Secret: secret})
}

func (s *Server) listVKeys(w http.ResponseWriter, r *http.Request, identity Identity, traceID string) {
	records, err := s.config.VKeys.List(r.Context())
	result := "success"
	if err != nil {
		result = "error"
	}
	if auditErr := s.auditOperation(r.Context(), identity, "vkey.list", "vkeys", result, traceID); auditErr != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	if err != nil {
		status, _, message := serviceStatus(err)
		writeError(w, status, serviceCode(err), message, traceID)
		return
	}
	if records == nil {
		records = []VKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": records})
}

func (s *Server) getVKey(w http.ResponseWriter, r *http.Request, identity Identity, traceID, id string) {
	if id == "" {
		badRequest(w, traceID, "vkey id is required")
		return
	}
	record, err := s.config.VKeys.Get(r.Context(), id)
	result := "success"
	if err != nil {
		result = "error"
	}
	if auditErr := s.auditOperation(r.Context(), identity, "vkey.get", id, result, traceID); auditErr != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	if err != nil {
		status, _, message := serviceStatus(err)
		writeError(w, status, serviceCode(err), message, traceID)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) setVKeyState(w http.ResponseWriter, r *http.Request, identity Identity, traceID, id string, state VKeyState) {
	record, err := s.config.VKeys.SetState(r.Context(), id, state)
	result := "success"
	if err != nil {
		result = "error"
	}
	action := "vkey." + string(state)
	if state == VKeyDisabled {
		action = "vkey.disable"
	} else if state == VKeyRevoked {
		action = "vkey.revoke"
	} else {
		action = "vkey.enable"
	}
	if auditErr := s.auditOperation(r.Context(), identity, action, id, result, traceID); auditErr != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	if err != nil {
		status, _, message := serviceStatus(err)
		writeError(w, status, serviceCode(err), message, traceID)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request, identity Identity, traceID string) {
	expected, err := expectedVersion(r)
	if err != nil {
		s.auditOperation(r.Context(), identity, "policy.put", "policy", "invalid", traceID)
		badRequest(w, traceID, err.Error())
		return
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/yaml") && !strings.HasPrefix(contentType, "text/yaml") && !strings.HasPrefix(contentType, "application/x-yaml") {
		s.auditOperation(r.Context(), identity, "policy.put", "policy", "invalid", traceID)
		badRequest(w, traceID, "Content-Type must be application/yaml")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminBodyBytes))
	if err != nil {
		s.auditOperation(r.Context(), identity, "policy.put", "policy", "invalid", traceID)
		badRequest(w, traceID, "policy YAML exceeds the request limit")
		return
	}
	version, updateErr := s.config.Policy.UpdatePolicy(r.Context(), expected, body)
	result := "success"
	if updateErr != nil {
		result = "error"
	}
	if auditErr := s.auditOperation(r.Context(), identity, "policy.put", "policy", result, traceID); auditErr != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	if updateErr != nil {
		if code := serviceCode(updateErr); code == "POLICY_VERSION_CONFLICT" {
			writeError(w, http.StatusConflict, code, "policy version conflict", traceID)
			return
		}
		if code := serviceCode(updateErr); code == "POLICY_INVALID" {
			writeError(w, http.StatusBadRequest, code, "policy YAML is invalid", traceID)
			return
		}
		status, _, message := serviceStatus(updateErr)
		writeError(w, status, serviceCode(updateErr), message, traceID)
		return
	}
	writeJSON(w, http.StatusOK, PolicyResponse{Version: version})
}

func (s *Server) queryAudit(w http.ResponseWriter, r *http.Request, identity Identity, traceID string) {
	query, queryErr := auditQuery(r)
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "jsonl" {
		queryErr = errors.New("format must be json or jsonl")
	}
	action := "audit.query"
	if format == "jsonl" {
		action = "audit.export"
	}
	if queryErr != nil {
		s.auditOperation(r.Context(), identity, action, "audit", "invalid", traceID)
		badRequest(w, traceID, queryErr.Error())
		return
	}

	var (
		items      []json.RawMessage
		exported   bytes.Buffer
		serviceErr error
	)
	switch format {
	case "json":
		items, serviceErr = s.config.Audit.Query(r.Context(), query)
	case "jsonl":
		serviceErr = s.config.Audit.ExportJSONL(r.Context(), query, &exported)
	}
	result := "success"
	if serviceErr != nil {
		result = "error"
	}
	if auditErr := s.auditOperation(r.Context(), identity, action, "audit", result, traceID); auditErr != nil {
		writeError(w, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "audit write failed", traceID)
		return
	}
	if serviceErr != nil {
		status, _, message := serviceStatus(serviceErr)
		writeError(w, status, serviceCode(serviceErr), message, traceID)
		return
	}
	switch format {
	case "json":
		if items == nil {
			items = []json.RawMessage{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case "jsonl":
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit.jsonl"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(exported.Bytes())
	}
}
func (s *Server) auditOperation(ctx context.Context, identity Identity, action, target, result, traceID string) error {
	return s.emitAudit(ctx, AdminAuditEvent{
		Timestamp: time.Now().UTC(),
		Actor:     identity.Actor,
		Action:    action,
		Target:    target,
		Result:    result,
		TraceID:   traceID,
	})
}

func (s *Server) emitAudit(ctx context.Context, event AdminAuditEvent) error {
	if s.config.Audit == nil {
		return ErrServiceUnavailable
	}
	return s.config.Audit.RecordAdmin(ctx, event)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if decoder.More() {
		return errors.New("JSON body must contain one object")
	}
	return nil
}

func validateCreateRequest(request CreateVKeyRequest) error {
	if strings.TrimSpace(request.Scope.App) == "" || strings.TrimSpace(request.Scope.User) == "" {
		return errors.New("scope.app and scope.user are required")
	}
	if len(request.Scope.Models) == 0 {
		return errors.New("scope.models must not be empty")
	}
	for _, model := range request.Scope.Models {
		if strings.TrimSpace(model) == "" {
			return errors.New("scope.models must not contain empty values")
		}
	}
	if request.RateLimitQPS < 1 {
		return errors.New("rate_limit_qps must be >= 1")
	}
	if request.QuotaTokensDay < 1 {
		return errors.New("quota_tokens_day must be >= 1")
	}
	for _, cidr := range request.IPWhitelist {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid ip_whitelist CIDR %q", cidr)
		}
	}
	return nil
}

func expectedVersion(r *http.Request) (int, error) {
	value := strings.TrimSpace(r.Header.Get("X-Expected-Version"))
	if value == "" {
		value = strings.TrimSpace(r.Header.Get("If-Match"))
		value = strings.TrimPrefix(value, "W/")
		value = strings.Trim(value, `"`)
	}
	if value == "" {
		return 0, errors.New("expected version is required in X-Expected-Version or If-Match")
	}
	version, err := strconv.Atoi(value)
	if err != nil || version < 1 {
		return 0, errors.New("expected version must be a positive integer")
	}
	return version, nil
}

func auditQuery(r *http.Request) (AuditQuery, error) {
	values := r.URL.Query()
	query := AuditQuery{TraceID: values.Get("trace_id"), VKeyID: values.Get("vkey_id")}
	var err error
	if value := values.Get("from"); value != "" {
		query.From, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return AuditQuery{}, errors.New("from must be RFC3339")
		}
	}
	if value := values.Get("to"); value != "" {
		query.To, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return AuditQuery{}, errors.New("to must be RFC3339")
		}
	}
	if !query.From.IsZero() && !query.To.IsZero() && query.To.Before(query.From) {
		return AuditQuery{}, errors.New("to must not be before from")
	}
	return query, nil
}

func serviceCode(err error) string {
	if err == nil {
		return ""
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return "NOT_FOUND"
	case errors.Is(err, ErrStateTransition):
		return "INVALID_STATE_TRANSITION"
	case errors.Is(err, ErrInvalidRequest):
		return "INVALID_REQUEST"
	case errors.Is(err, ErrServiceUnavailable):
		return "SERVICE_UNAVAILABLE"
	default:
		return "INTERNAL"
	}
}
