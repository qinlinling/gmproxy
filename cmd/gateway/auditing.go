package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"gmproxy/internal/audit"
	"gmproxy/internal/proxy/forward"
	"log"
	"net/http"
	"time"
)

type auditKey struct{}
type observedResponse struct {
	http.ResponseWriter
	status int
	record *audit.Record
}

func (w *observedResponse) WriteHeader(n int) {
	if w.status == 0 {
		w.status = n
		w.ResponseWriter.WriteHeader(n)
	}
}
func (w *observedResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}
func (w *observedResponse) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func auditTrace() string {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return "trc_" + hex.EncodeToString(id[:])
}
func (g *gateway) serveChat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := audit.Record{TS: start, TraceID: auditTrace(), Action: "block"}
	w.Header().Set("X-Trace-Id", rec.TraceID)
	rw := &observedResponse{ResponseWriter: w, record: &rec}
	defer func() {
		rec.Status = rw.status
		if rec.Status == 0 {
			rec.Status = 500
		}
		if rec.Status >= 400 && rec.ErrCode == "" {
			rec.ErrCode = http.StatusText(rec.Status)
		}
		rec.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
		if err := g.audit.Enqueue(rec); err != nil {
			g.auditFailed.Store(true)
			log.Print("gateway audit write failed")
		}
	}()
	if g.auditFailed.Load() || g.audit.Failed() {
		writeHTTPError(rw, 503, "AUDIT_UNAVAILABLE", "audit unavailable", rec.TraceID)
		return
	}
	g.handleChat(rw, r.WithContext(context.WithValue(r.Context(), auditKey{}, &rec)))
}

type forwardAudit struct{}

func (forwardAudit) BeforeForward(ctx context.Context, _ *http.Request) (context.Context, error) {
	return ctx, nil
}
func (forwardAudit) AfterForward(ctx context.Context, out forward.Outcome) error {
	if rec, _ := ctx.Value(auditKey{}).(*audit.Record); rec != nil {
		rec.Upstream = out.Upstream
		if out.Err != nil && rec.ErrCode == "" {
			rec.ErrCode = "UPSTREAM_ERROR"
			rec.Action = "block"
		}
	}
	return nil
}
