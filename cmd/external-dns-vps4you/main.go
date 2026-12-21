package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vps4you/external-dns-vps4you/internal/config"
	"github.com/vps4you/external-dns-vps4you/internal/provider"
	"github.com/vps4you/external-dns-vps4you/internal/vps4you"
	"github.com/vps4you/external-dns-vps4you/internal/webhook"
)

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	os.Exit(run())
}

func run() int {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.LoadFromEnv()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		return 1
	}

	if !isLoopbackAddr(cfg.WebhookAddr) {
		logger.Warn("WEBHOOK_ADDR is not bound to a loopback address; the webhook listener is unauthenticated and should stay loopback-only", "addr", cfg.WebhookAddr)
	}

	client, err := vps4you.NewClient(cfg)
	if err != nil {
		logger.Error("failed to initialize VPS4You API client", "error", err)
		return 1
	}

	prov := provider.New(client, cfg, logger)
	wh := webhook.NewServer(prov, logger)

	var draining atomic.Bool
	webhookSrv := &http.Server{
		Addr:              cfg.WebhookAddr,
		Handler:           wh.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	healthzSrv := &http.Server{
		Addr:              cfg.HealthzAddr,
		Handler:           webhook.NewHealthzHandler(&draining),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting webhook listener", "addr", cfg.WebhookAddr, "dry_run", cfg.DryRun)
		if err := webhookSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		logger.Info("starting healthz listener", "addr", cfg.HealthzAddr)
		if err := healthzSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	exitCode := 0
	select {
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
	case err := <-errCh:
		logger.Error("HTTP server error", "error", err)
		exitCode = 1
	}

	draining.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := webhookSrv.Shutdown(ctx); err != nil {
		logger.Error("webhook shutdown error", "error", err)
		exitCode = 1
	}
	if err := healthzSrv.Shutdown(ctx); err != nil {
		logger.Error("healthz shutdown error", "error", err)
		exitCode = 1
	}
	logger.Info("shutdown complete")
	return exitCode
}
