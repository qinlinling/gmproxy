package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const mockIdleTimeout = 5 * time.Minute

func newMockServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		// Performance diagnostics can leave upstream keep-alive connections
		// idle between phases for longer than one minute. Keep them reusable
		// for the full 600s steady horizon so gateway POSTs do not observe
		// stale pooled connections as 502/503 responses.
		IdleTimeout: mockIdleTimeout,
	}
}

func main() {
	var (
		addr          = flag.String("addr", ":9001", "HTTP listen address")
		logFormat     = flag.String("log-format", "text", "log format: text or json")
		shutdownDelay = flag.Duration("shutdown-timeout", 5*time.Second, "graceful shutdown timeout")
		defaultDelay  = flag.Duration("default-delay", 0, "default simulated upstream delay")
		defaultChunk  = flag.Duration("default-chunk-delay", 0, "default delay between SSE chunks")
	)
	flag.Parse()

	var handler slog.Handler
	if strings.EqualFold(*logFormat, "json") {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	} else {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	logger := slog.New(handler)

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("listen failed", "error", err)
		os.Exit(1)
	}

	mock := NewHandler(logger, WithDefaultDelay(*defaultDelay), WithDefaultChunkDelay(*defaultChunk))
	server := newMockServer(mock)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("mockllm listening", "addr", listener.Addr().String(), "mock_only", true)
		errCh <- server.Serve(listener)
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown requested")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), *shutdownDelay)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown failed", "error", err)
			_ = server.Close()
			os.Exit(1)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped with error", "error", err)
			os.Exit(1)
		}
	}
}

func flagDefaults() string {
	return fmt.Sprintf("mockllm deterministic OpenAI-compatible upstream on %s", "9001")
}
