package main

import (
	"context"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"new-api-copilot/internal/balance"
	"new-api-copilot/internal/config"
	"new-api-copilot/internal/db"
	"new-api-copilot/internal/llm"
	"new-api-copilot/internal/monitor"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/risk"
	"new-api-copilot/internal/scheduler"
	"new-api-copilot/internal/server"
	"new-api-copilot/internal/settings"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("database error: %v", err)
	}
	defer store.Close()

	sessionSecret := cfg.SessionSecret
	if sessionSecret == "" {
		sessionSecret, err = store.EnsureSecret("session_signing_secret")
		if err != nil {
			log.Fatalf("session secret error: %v", err)
		}
	}

	sm, err := settings.NewManager(store, cfg)
	if err != nil {
		log.Fatalf("settings error: %v", err)
	}

	apiClient := newapi.NewClient(sm)
	llmClient := llm.NewClient(sm)
	notifier := notify.NewService(store, sm)

	riskSvc := risk.NewService(store, sm, apiClient, llmClient, notifier)
	monitorSvc := monitor.NewService(store, sm, apiClient, llmClient, notifier)
	balanceSvc := balance.NewService(store, sm, apiClient, notifier)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sched := scheduler.New(store, sm, riskSvc, monitorSvc, balanceSvc)
	sched.Start(ctx)

	srv := server.New(cfg, sessionSecret, store, sm, apiClient, riskSvc, monitorSvc, balanceSvc, notifier)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("new-api-copilot listening on %s", cfg.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}
