package main

import (
	"context"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"go.temporal.io/sdk/client"

	"aegis-ai/internal/admin"
	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pool, err := db.NewPool(ctx, cfg.AppDBURL, 2, 16)
	if err != nil {
		log.Fatalf("control db connect: %v", err)
	}
	defer pool.Close()

	rdb := redis.NewClient(&redis.Options{Addr: cfg.RedisAddr})
	defer rdb.Close()

	var tc client.Client
	if c, err := client.Dial(client.Options{HostPort: cfg.TemporalAddr}); err == nil {
		tc = c
		defer tc.Close()
	} else {
		log.Printf("warning: temporal unavailable (%v), HITL signaling disabled", err)
	}

	st := store.New(pool)
	ragSvc := rag.NewService(pool)
	gw := proxy.NewGateway(cfg, st, ragSvc, nil)
	fw := tools.NewFirewall(st, tc, cfg.TemporalTaskQueue)
	h := admin.NewHandler(cfg.AdminToken, st, ragSvc, gw, fw)

	ext := &admin.ControlExt{H: h, JWTSecret: cfg.JWTSecret, RDB: rdb, RAG: ragSvc}
	mux := http.NewServeMux()
	ext.RegisterRoutes(mux, cfg.AdminToken)

	srv := &http.Server{Addr: cfg.ControlAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("AegisAI Control Plane listening on %s", cfg.ControlAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("control server: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}
