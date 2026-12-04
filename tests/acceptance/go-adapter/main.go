package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gmproxy/internal/detect/stats"
	"gmproxy/internal/gmcrypto/aead"
	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/record"
	"gmproxy/internal/gmcrypto/sm3"
	"gmproxy/internal/gmsession"
	"gmproxy/internal/keys"
	"gmproxy/internal/vkey"
)

type rpcRequest struct {
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *rpcError `json:"error,omitempty"`
}

type adapterState struct {
	identity gmsession.Identity
	pending  map[string]*gmsession.PendingHandshake
	clients  map[string]*gmsession.Client
	sessions map[string]*sessionState
}

type sessionState struct {
	session       gmsession.ClientSession
	codec         *aead.Codec
	allocatedSeqs map[uint64]struct{}
}

type requestContextParams struct {
	SessionID string `json:"session_id"`
	TraceID   string `json:"trace_id"`
	Seq       uint64 `json:"seq"`
	Timestamp int64  `json:"ts"`
	Method    string `json:"method"`
	Path      string `json:"path"`
}

func (p requestContextParams) context() aead.RequestContext {
	return aead.RequestContext{
		SessionID:   p.SessionID,
		TraceID:     p.TraceID,
		Seq:         p.Seq,
		TimestampMS: p.Timestamp,
		Method:      p.Method,
		Path:        p.Path,
	}
}

type predictionParams struct {
	ID         string   `json:"id"`
	Action     string   `json:"action"`
	Flags      []string `json:"flags"`
	Confidence float64  `json:"confidence"`
	Detail     string   `json:"detail"`
	TraceID    string   `json:"trace_id"`
	HTTPStatus int      `json:"http_status"`
}

func main() {
	state, err := newAdapterState()
	if err != nil {
		writeResponse(rpcResponse{Error: &rpcError{Code: "ADAPTER_INIT_FAILED", Message: err.Error()}})
		os.Exit(2)
	}
	defer state.close()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 16<<20)
	writer := bufio.NewWriterSize(os.Stdout, 256*1024)
	encoder := json.NewEncoder(writer)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var request rpcRequest
		if err := json.Unmarshal(line, &request); err != nil {
			_ = encoder.Encode(rpcResponse{Error: &rpcError{Code: "INVALID_REQUEST", Message: "invalid RPC JSON"}})
			_ = writer.Flush()
			continue
		}
		if request.Op == "seal_generated_batch" {
			response, streamErr := state.sealGeneratedBatchStream(request.Params, writer)
			if streamErr != nil {
				_ = writer.Flush()
				os.Exit(3)
			}
			if !response.OK {
				_ = encoder.Encode(response)
			}
			if err := writer.Flush(); err != nil {
				os.Exit(3)
			}
			continue
		}
		response := state.execute(request)
		if request.Op == "seal_generated" && response.OK {
			if result, ok := response.Result.(map[string]any); ok {
				if wire, ok := result["wire_body"].(string); ok {
					if auth, ok := result["x_auth"].(string); ok {
						if _, err := fmt.Fprintf(writer, "SEAL_GENERATED\t%s\t%s\n", auth, wire); err != nil {
							os.Exit(3)
						}
						if err := writer.Flush(); err != nil {
							os.Exit(3)
						}
						continue
					}
				}
			}
		}
		if err := encoder.Encode(response); err != nil {
			os.Exit(3)
		}
		if err := writer.Flush(); err != nil {
			os.Exit(3)
		}
		if request.Op == "shutdown" {
			return
		}
	}
	if err := scanner.Err(); err != nil {
		writeResponse(rpcResponse{Error: &rpcError{Code: "STDIN_FAILED", Message: err.Error()}})
		os.Exit(4)
	}
}

func writeResponse(response rpcResponse) {
	_ = json.NewEncoder(os.Stdout).Encode(response)
}

func newAdapterState() (*adapterState, error) {
	identity, err := gmsession.NewIdentity(provider.Default())
	if err != nil {
		return nil, err
	}
	return &adapterState{
		identity: identity,
		pending:  make(map[string]*gmsession.PendingHandshake),
		clients:  make(map[string]*gmsession.Client),
		sessions: make(map[string]*sessionState),
	}, nil
}

func (s *adapterState) close() {
	for _, pending := range s.pending {
		pending.Close()
	}
	for _, client := range s.clients {
		client.Close()
	}
	for _, session := range s.sessions {
		session.session.Close()
	}
	s.identity.Close()
}

func (s *adapterState) execute(request rpcRequest) rpcResponse {
	var (
		result any
		err    error
	)
	switch request.Op {
	case "ping":
		result = map[string]any{"provider": provider.Default().Name(), "protocol": gmsession.DomainPrefix}
	case "identity":
		result = map[string]any{"client_pub": base64.StdEncoding.EncodeToString(s.identity.PublicKeyDER)}
	case "handshake_start":
		result, err = s.handshakeStart(request.Params)
	case "handshake_finish":
		result, err = s.handshakeFinish(request.Params)
	case "allocate_sequences":
		result, err = s.allocateSequences(request.Params)
	case "seal":
		result, err = s.seal(request.Params)
	case "seal_generated":
		result, err = s.sealGenerated(request.Params)
	case "open":
		result, err = s.open(request.Params)
	case "open_stream":
		result, err = s.openStream(request.Params)
	case "dataset_load":
		result, err = s.datasetLoad(request.Params)
	case "dataset_eval":
		result, err = s.datasetEvaluate(request.Params)
	case "vkey_probe":
		result, err = vkeyProbe(request.Params)
	case "test_session_create":
		result, err = s.testSessionCreate(request.Params)
	case "test_sleep":
		result, err = s.testSleep(request.Params)
	case "test_panic":
		result, err = s.testPanic()
	case "test_exit":
		result, err = s.testExit(request.Params)
	case "shutdown":
		result = map[string]any{"closing": true}
	default:
		err = rpcError{Code: "UNKNOWN_OPERATION", Message: request.Op}
	}
	if err != nil {
		var direct rpcError
		if errors.As(err, &direct) {
			return rpcResponse{Error: &direct}
		}
		return rpcResponse{Error: &rpcError{Code: "ADAPTER_ERROR", Message: err.Error()}}
	}
	return rpcResponse{OK: true, Result: result}
}

func (e rpcError) Error() string { return e.Code + ": " + e.Message }

// testHooksEnabled gates lifecycle fault-injection hooks to this test-only
// adapter. Normal adapter operation never enables these hooks.
func testHooksEnabled() bool {
	return os.Getenv("GM_ADAPTER_TEST_HOOKS") == "1"
}

func (s *adapterState) testSessionCreate(raw json.RawMessage) (any, error) {
	if !testHooksEnabled() {
		return nil, rpcError{Code: "UNKNOWN_OPERATION", Message: "test_session_create"}
	}
	var params struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	id := params.SessionID
	if id == "" {
		var err error
		id, err = randomID("ses_test")
		if err != nil {
			return nil, err
		}
	}
	id = normalizeTestSessionID(id)
	if _, exists := s.sessions[id]; exists {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: "session_id already exists"}
	}
	// Deterministic test-only key material. It is never used by normal RPCs.
	enc := bytes.Repeat([]byte{0x11}, aead.KeyBytes)
	mac := bytes.Repeat([]byte{0x22}, aead.MacKeyBytes)
	sessionKeys, err := keys.NewSessionKeys(enc, mac)
	if err != nil {
		return nil, err
	}
	codec, err := aead.NewCodec(aead.Keys{EncKey: sessionKeys.EncKey(), MacKey: sessionKeys.MACKey()})
	if err != nil {
		sessionKeys.Zeroize()
		return nil, err
	}
	sequences := gmsession.NewSequenceAllocator()
	if err := sequences.Reset(id); err != nil {
		sessionKeys.Zeroize()
		return nil, err
	}
	s.sessions[id] = &sessionState{
		allocatedSeqs: make(map[uint64]struct{}),
		session: gmsession.ClientSession{
			SessionID: id,
			Keys:      sessionKeys,
			ExpiresAt: time.Now().Add(time.Hour),
			Sequences: sequences,
		},
		codec: codec,
	}
	return map[string]any{"session_id": id, "test_only": true}, nil
}

func (s *adapterState) testSleep(raw json.RawMessage) (any, error) {
	if !testHooksEnabled() {
		return nil, rpcError{Code: "UNKNOWN_OPERATION", Message: "test_sleep"}
	}
	var params struct {
		Millis int `json:"millis"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	if params.Millis < 0 || params.Millis > 60_000 {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: "millis must be 0..60000"}
	}
	time.Sleep(time.Duration(params.Millis) * time.Millisecond)
	return map[string]any{"slept_ms": params.Millis}, nil
}

func (s *adapterState) testPanic() (any, error) {
	if !testHooksEnabled() {
		return nil, rpcError{Code: "UNKNOWN_OPERATION", Message: "test_panic"}
	}
	panic("M10 deterministic adapter panic hook")
}

func (s *adapterState) testExit(raw json.RawMessage) (any, error) {
	if !testHooksEnabled() {
		return nil, rpcError{Code: "UNKNOWN_OPERATION", Message: "test_exit"}
	}
	var params struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	if params.Code < 0 || params.Code > 125 {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: "code must be 0..125"}
	}
	os.Exit(params.Code)
	return nil, nil
}

func (s *adapterState) handshakeStart(raw json.RawMessage) (any, error) {
	var params struct {
		ClientID  string `json:"client_id"`
		ServerPub string `json:"server_pub"`
		KeyMode   string `json:"key_mode"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	if params.ServerPub == "" {
		return nil, rpcError{
			Code:    "SERVER_PUBLIC_KEY_UNAVAILABLE",
			Message: "client-side sm2_pubencrypt requires provisioned server SubjectPublicKeyInfo before ClientHello",
		}
	}
	serverPub, err := base64.StdEncoding.Strict().DecodeString(params.ServerPub)
	if err != nil {
		return nil, rpcError{Code: "INVALID_SERVER_PUBLIC_KEY", Message: "server_pub must be canonical base64 DER"}
	}
	if params.KeyMode == "" {
		params.KeyMode = gmsession.KeyModePubEncrypt
	}
	client, err := gmsession.NewClient(gmsession.ClientConfig{
		ClientID:           params.ClientID,
		Crypto:             provider.Default(),
		Identity:           s.identity,
		ServerPublicKeyDER: serverPub,
		KeyMode:            params.KeyMode,
	})
	if err != nil {
		return nil, err
	}
	hello, pending, err := client.CreateHello()
	if err != nil {
		client.Close()
		return nil, err
	}
	id, err := randomID("hsh")
	if err != nil {
		pending.Close()
		client.Close()
		return nil, err
	}
	s.pending[id] = pending
	s.clients[id] = client
	return map[string]any{
		"handshake_id":       id,
		"hello":              hello,
		"key_mode":           hello.KeyMode,
		"key_material_bound": hello.KeyMaterial != "",
	}, nil
}

func (s *adapterState) handshakeFinish(raw json.RawMessage) (any, error) {
	var params struct {
		HandshakeID string                `json:"handshake_id"`
		ServerHello gmsession.ServerHello `json:"server_hello"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	pending := s.pending[params.HandshakeID]
	client := s.clients[params.HandshakeID]
	if pending == nil || client == nil {
		return nil, rpcError{Code: "HANDSHAKE_NOT_FOUND", Message: "unknown handshake_id"}
	}
	session, err := client.CompleteHello(pending, params.ServerHello)
	pending.Close()
	delete(s.pending, params.HandshakeID)
	client.Close()
	delete(s.clients, params.HandshakeID)
	if err != nil {
		return nil, err
	}
	if len(session.Keys.EncKey()) != aead.KeyBytes || len(session.Keys.MACKey()) != aead.MacKeyBytes {
		session.Close()
		return nil, rpcError{
			Code:    "SESSION_KEY_CONTRACT_MISMATCH",
			Message: fmt.Sprintf("D-020 requires enc=%d/mac=%d; gmsession derived enc=%d/mac=%d", aead.KeyBytes, aead.MacKeyBytes, len(session.Keys.EncKey()), len(session.Keys.MACKey())),
		}
	}
	codec, err := aead.NewCodec(aead.Keys{EncKey: session.Keys.EncKey(), MacKey: session.Keys.MACKey()})
	if err != nil {
		session.Close()
		return nil, err
	}
	s.sessions[session.SessionID] = &sessionState{
		session:       session,
		codec:         codec,
		allocatedSeqs: make(map[uint64]struct{}),
	}
	return map[string]any{
		"session_id": session.SessionID,
		"key_mode":   params.ServerHello.KeyMode,
		"expires_at": session.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}, nil
}

func (s *adapterState) allocateSequences(raw json.RawMessage) (any, error) {
	var params struct {
		SessionID string `json:"session_id"`
		Count     int    `json:"count"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return nil, rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}
	}
	if params.Count < 1 || params.Count > 1024 {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: "count must be in 1..1024"}
	}
	sequences, err := session.session.NextBatch(params.Count)
	if err != nil {
		return nil, err
	}
	for _, seq := range sequences {
		session.allocatedSeqs[seq] = struct{}{}
	}
	return map[string]any{"sequences": sequences}, nil
}

func (s *adapterState) seal(raw json.RawMessage) (any, error) {
	var params struct {
		SessionID string               `json:"session_id"`
		Plaintext string               `json:"plaintext"`
		Context   requestContextParams `json:"context"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return nil, rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}
	}
	plaintext, err := base64.StdEncoding.Strict().DecodeString(params.Plaintext)
	if err != nil {
		return nil, rpcError{Code: "INVALID_PLAINTEXT", Message: "plaintext must be canonical base64"}
	}
	seq := params.Context.Seq
	if seq == 0 {
		var err error
		seq, err = session.session.NextSequence(params.Context.Timestamp)
		if err != nil {
			return nil, err
		}
	}
	rc := params.Context.context()
	rc.Seq = seq
	body, auth, err := session.codec.EncodeRequest(rc, plaintext)
	if err != nil {
		return nil, err
	}
	var envelope json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	return map[string]any{"envelope": envelope, "x_auth": auth, "x_seq": seq}, nil
}

func (s *adapterState) sealGenerated(raw json.RawMessage) (any, error) {
	var params struct {
		SessionID string               `json:"session_id"`
		Size      int                  `json:"size"`
		Model     string               `json:"model"`
		Context   requestContextParams `json:"context"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return nil, rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}
	}
	if params.Size <= 0 || params.Model == "" {
		return nil, rpcError{Code: "INVALID_PLAINTEXT", Message: "size and model are required"}
	}
	prefix := `{"model":"` + params.Model + `","stream":false,"mock_size":` + strconv.Itoa(params.Size) +
		`,"messages":[{"role":"user","content":"`
	suffix := `"}]}`
	padding := params.Size - len(prefix) - len(suffix)
	if padding < 1 {
		return nil, rpcError{Code: "INVALID_PLAINTEXT", Message: "payload size is too small"}
	}
	plaintext := make([]byte, 0, params.Size)
	plaintext = append(plaintext, prefix...)
	plaintext = append(plaintext, strings.Repeat("A", padding)...)
	plaintext = append(plaintext, suffix...)
	seq, err := session.session.NextSequence(params.Context.Timestamp)
	if err != nil {
		return nil, err
	}
	rc := params.Context.context()
	rc.Seq = seq
	body, auth, err := session.codec.EncodeRequest(rc, plaintext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"wire_body": string(body), "x_auth": auth, "x_seq": seq, "plaintext_bytes": len(plaintext)}, nil
}

type generatedSealItem struct {
	Size    int                  `json:"size"`
	Model   string               `json:"model"`
	Context requestContextParams `json:"context"`
}

func makeGeneratedPlaintext(size int, model string) ([]byte, error) {
	prefix := `{"model":"` + model + `","stream":false,"mock_size":` + strconv.Itoa(size) +
		`,"messages":[{"role":"user","content":"`
	suffix := `"}]}`
	padding := size - len(prefix) - len(suffix)
	if padding < 1 {
		return nil, rpcError{Code: "INVALID_PLAINTEXT", Message: "payload size is too small"}
	}
	plaintext := make([]byte, 0, size)
	plaintext = append(plaintext, prefix...)
	for i := 0; i < padding; i++ {
		plaintext = append(plaintext, 'A')
	}
	plaintext = append(plaintext, suffix...)
	return plaintext, nil
}

type generatedPlaintextKey struct {
	size  int
	model string
}

func appendBatchHeader(dst []byte, count int) []byte {
	dst = append(dst, "SEAL_GENERATED_BATCH\t"...)
	return strconv.AppendInt(dst, int64(count), 10)
}

func appendBatchItem(dst []byte, index int, seq uint64, auth string, wireBody []byte) []byte {
	dst = append(dst, "SEAL_GENERATED_BATCH_ITEM\t"...)
	dst = strconv.AppendInt(dst, int64(index), 10)
	dst = append(dst, '\t')
	dst = strconv.AppendUint(dst, seq, 10)
	dst = append(dst, '\t')
	dst = append(dst, auth...)
	dst = append(dst, '\t')
	dst = append(dst, wireBody...)
	return append(dst, '\n')
}

func responseFromError(err error) rpcResponse {
	var direct rpcError
	if errors.As(err, &direct) {
		return rpcResponse{Error: &direct}
	}
	return rpcResponse{Error: &rpcError{Code: "ADAPTER_ERROR", Message: err.Error()}}
}

// sealGeneratedBatchStream validates the full request before emitting output,
// then writes one raw item at a time. It retains only reusable plaintext and
// output-line buffers, not per-item result maps or JSON response envelopes.
func (s *adapterState) sealGeneratedBatchStream(raw json.RawMessage, writer *bufio.Writer) (rpcResponse, error) {
	var params struct {
		SessionID string              `json:"session_id"`
		Items     []generatedSealItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return responseFromError(rpcError{Code: "INVALID_REQUEST", Message: err.Error()}), nil
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return responseFromError(rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}), nil
	}
	if len(params.Items) == 0 || len(params.Items) > 1024 {
		return responseFromError(rpcError{Code: "INVALID_REQUEST", Message: "batch size must be 1..1024"}), nil
	}

	seqs := make([]uint64, len(params.Items))
	plaintexts := make([][]byte, len(params.Items))
	seenSeqs := make(map[uint64]struct{}, len(params.Items))
	cache := make(map[generatedPlaintextKey][]byte, len(params.Items))
	for index, item := range params.Items {
		key := generatedPlaintextKey{size: item.Size, model: item.Model}
		plaintext := cache[key]
		if plaintext == nil {
			var err error
			plaintext, err = makeGeneratedPlaintext(item.Size, item.Model)
			if err != nil {
				return responseFromError(err), nil
			}
			cache[key] = plaintext
		}
		seq := item.Context.Seq
		if seq == 0 {
			return responseFromError(rpcError{Code: "SEQUENCE_REQUIRED", Message: "x_seq must be allocated before seal_generated_batch"}), nil
		}
		if _, exists := session.allocatedSeqs[seq]; !exists {
			return responseFromError(rpcError{Code: "SEQUENCE_NOT_ALLOCATED", Message: "x_seq was not allocated for this session"}), nil
		}
		if _, exists := seenSeqs[seq]; exists {
			return responseFromError(rpcError{Code: "SEQUENCE_DUPLICATE", Message: "x_seq is duplicated within the batch"}), nil
		}
		seenSeqs[seq] = struct{}{}
		seqs[index] = seq
		rc := item.Context.context()
		rc.Seq = seq
		if _, err := aead.RequestAAD(rc); err != nil {
			return responseFromError(err), nil
		}
		var bodyHash [32]byte
		if _, err := rc.AuthInput(bodyHash[:]); err != nil {
			return responseFromError(err), nil
		}
		plaintexts[index] = plaintext
	}

	for seq := range seenSeqs {
		delete(session.allocatedSeqs, seq)
	}
	line := make([]byte, 0, 4096)
	line = appendBatchHeader(line, len(params.Items))
	line = append(line, '\n')
	if _, err := writer.Write(line); err != nil {
		return rpcResponse{}, err
	}
	for index, item := range params.Items {
		rc := item.Context.context()
		rc.Seq = seqs[index]
		wireBody, auth, err := session.codec.EncodeRequest(rc, plaintexts[index])
		if err != nil {
			return rpcResponse{}, err
		}
		line = appendBatchItem(line[:0], index, seqs[index], auth, wireBody)
		if _, err := writer.Write(line); err != nil {
			return rpcResponse{}, err
		}
	}
	return rpcResponse{OK: true}, nil
}

func (s *adapterState) open(raw json.RawMessage) (any, error) {
	var params struct {
		SessionID   string               `json:"session_id"`
		Context     requestContextParams `json:"context"`
		Envelope    json.RawMessage      `json:"envelope"`
		XAuth       string               `json:"x_auth"`
		TestDelayMS int                  `json:"test_delay_ms"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	if params.TestDelayMS != 0 {
		if !testHooksEnabled() {
			return nil, rpcError{Code: "INVALID_REQUEST", Message: "test_delay_ms requires test hooks"}
		}
		if params.TestDelayMS < 0 || params.TestDelayMS > 60_000 {
			return nil, rpcError{Code: "INVALID_REQUEST", Message: "test_delay_ms must be 0..60000"}
		}
		time.Sleep(time.Duration(params.TestDelayMS) * time.Millisecond)
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return nil, rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}
	}
	plaintext, err := session.codec.DecodeResponse(params.Context.context(), params.Envelope, params.XAuth)
	if err != nil {
		return nil, err
	}
	return map[string]any{"plaintext": base64.StdEncoding.EncodeToString(plaintext), "plaintext_bytes": len(plaintext)}, nil
}

func (s *adapterState) openStream(raw json.RawMessage) (any, error) {
	var params struct {
		SessionID string `json:"session_id"`
		TraceID   string `json:"trace_id"`
		Body      string `json:"body"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	session := s.sessions[params.SessionID]
	if session == nil {
		return nil, rpcError{Code: "SESSION_NOT_FOUND", Message: "unknown session_id"}
	}
	body, err := base64.StdEncoding.Strict().DecodeString(params.Body)
	if err != nil {
		return nil, rpcError{Code: "INVALID_STREAM_BODY", Message: "body must be canonical base64"}
	}
	decoder, err := record.NewStreamDecoder(session.session.Keys.EncKey(), params.SessionID, params.TraceID, 0)
	if err != nil {
		return nil, err
	}
	reader := json.NewDecoder(bytes.NewReader(body))
	count := 0
	final := false
	plaintextBytes := 0
	sawSSE := false
	for {
		var rec record.Record
		err := reader.Decode(&rec)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		plaintext, err := decoder.DecodeRecord(&rec)
		if err != nil {
			return nil, err
		}
		count++
		plaintextBytes += len(plaintext)
		if bytes.Contains(plaintext, []byte("data:")) {
			sawSSE = true
		}
		final = final || rec.Final
	}
	if count == 0 || !final || !sawSSE {
		return nil, rpcError{
			Code:    "STREAM_CONTRACT_MISMATCH",
			Message: fmt.Sprintf("records=%d final=%t sse=%t", count, final, sawSSE),
		}
	}
	return map[string]any{
		"record_count":    count,
		"final_seen":      final,
		"plaintext_bytes": plaintextBytes,
		"sse_observed":    sawSSE,
	}, nil
}

func (s *adapterState) datasetLoad(raw json.RawMessage) (any, error) {
	var params struct {
		Directory string `json:"directory"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	if err := stats.VerifyManifest(params.Directory); err != nil {
		return nil, err
	}
	dataset, err := stats.LoadDir(params.Directory)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"loader_api_version": stats.LoaderAPIVersion,
		"dataset_version":    dataset.Version,
		"samples":            dataset.All(),
	}, nil
}

func (s *adapterState) datasetEvaluate(raw json.RawMessage) (any, error) {
	var params struct {
		Directory   string             `json:"directory"`
		Predictions []predictionParams `json:"predictions"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	dataset, err := stats.LoadDir(params.Directory)
	if err != nil {
		return nil, err
	}
	predictions := make(map[string]stats.Prediction, len(params.Predictions))
	for _, item := range params.Predictions {
		predictions[item.ID] = stats.Prediction{
			ID:         item.ID,
			Level:      "real-gateway",
			Action:     stats.Action(item.Action),
			Flags:      append([]string(nil), item.Flags...),
			Confidence: item.Confidence,
			Detail:     item.Detail,
		}
	}
	report := stats.Evaluate(dataset.All(), predictions)
	type attribution struct {
		ID          string   `json:"id"`
		Level       string   `json:"level"`
		Category    string   `json:"category"`
		Variant     string   `json:"variant"`
		Expected    string   `json:"expected"`
		Predicted   string   `json:"predicted"`
		Attribution string   `json:"attribution"`
		Flags       []string `json:"flags"`
		TraceID     string   `json:"trace_id,omitempty"`
		HTTPStatus  int      `json:"http_status,omitempty"`
	}
	details := make(map[string]predictionParams, len(params.Predictions))
	for _, item := range params.Predictions {
		details[item.ID] = item
	}
	items := make([]attribution, 0, len(dataset.All()))
	for _, sample := range dataset.All() {
		prediction := details[sample.ID]
		items = append(items, attribution{
			ID:          sample.ID,
			Level:       "real-gateway",
			Category:    sample.Category,
			Variant:     sample.Variant,
			Expected:    string(sample.Expected),
			Predicted:   prediction.Action,
			Attribution: sample.Attribution,
			Flags:       prediction.Flags,
			TraceID:     prediction.TraceID,
			HTTPStatus:  prediction.HTTPStatus,
		})
	}
	return map[string]any{"report": report, "attributions": items}, nil
}

func vkeyProbe(raw json.RawMessage) (any, error) {
	var params struct {
		StorePath string `json:"store_path"`
		VKeyID    string `json:"vkey_id"`
		Secret    string `json:"secret"`
		App       string `json:"app"`
		User      string `json:"user"`
		Model     string `json:"model"`
		ClientIP  string `json:"client_ip"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, rpcError{Code: "INVALID_REQUEST", Message: err.Error()}
	}
	store, err := vkey.OpenSQLite(params.StorePath)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	hasher, err := vkey.NewSecretHasher(func(input []byte) [32]byte {
		sum, sumErr := sm3.Sum32(input)
		if sumErr != nil {
			panic(sumErr)
		}
		var out [32]byte
		copy(out[:], sum)
		return out
	})
	if err != nil {
		return nil, err
	}
	service, err := vkey.NewService(store, hasher, vkey.Options{})
	if err != nil {
		return nil, err
	}
	defer service.Close()
	decision, err := service.Authorize(context.Background(), vkey.AuthorizationRequest{
		VKeyID:   params.VKeyID,
		Secret:   params.Secret,
		App:      params.App,
		User:     params.User,
		Model:    params.Model,
		ClientIP: params.ClientIP,
	})
	if err != nil {
		return nil, err
	}
	state := ""
	models := []string{}
	if decision.Record != nil {
		state = string(decision.Record.State)
		models = decision.Record.Scope.Models
	}
	return map[string]any{
		"allowed":      decision.Allowed,
		"code":         decision.Code,
		"cache_hit":    decision.CacheHit,
		"state":        state,
		"scope_models": models,
	}, nil
}

func normalizeTestSessionID(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "ses_" + hex.EncodeToString(digest[:])[:32]
}

func randomID(prefix string) (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(raw), nil
}
