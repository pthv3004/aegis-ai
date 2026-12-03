package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"aegis-ai/internal/admin"
	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/ratelimit"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

func main() {
	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg.AppDBURL, 2, 25)
	if err != nil {
		log.Fatalf("db pool: %v", err)
	}
	defer pool.Close()

	lim := ratelimit.New(cfg.RedisAddr)
	defer lim.Close()

	tc, err := client.Dial(client.Options{HostPort: cfg.TemporalAddr})
	if err != nil {
		log.Fatalf("temporal dial: %v", err)
	}
	defer tc.Close()

	st := store.New(pool)
	ragSvc := rag.NewService(pool)
	gw := proxy.NewGateway(cfg, st, ragSvc, lim)
	fw := tools.NewFirewall(st, tc, cfg.TemporalTaskQueue)

	w := worker.New(tc, cfg.TemporalTaskQueue, worker.Options{})
	w.RegisterWorkflow(tools.ToolApprovalWorkflow)
	w.RegisterActivity(tools.NewActivities(st))
	if err := w.Start(); err != nil {
		log.Fatalf("temporal worker start: %v", err)
	}
	defer w.Stop()

	h := admin.NewHandler(cfg.AdminToken, st, ragSvc, gw, fw)
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
	}

	go func() {
		log.Printf("AegisAI Control Plane listening on %s (UI: http://localhost%s/)", cfg.HTTPAddr, cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
