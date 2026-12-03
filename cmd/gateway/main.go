package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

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
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pool, err := db.NewPool(ctx, cfg.AppDBURL, 4, 24)
	if err != nil {
		log.Fatalf("app db connect: %v", err)
	}
	defer pool.Close()

	rdb := redis.NewClient(&redis.Options{Addr: cfg.RedisAddr})
	defer rdb.Close()

	st := store.New(pool)
	lim := ratelimit.New(cfg.RedisAddr)
	ragSvc := rag.NewService(pool)
	gw := proxy.NewGateway(cfg, st, ragSvc, lim)
	gw.SetRedis(rdb)
	gw.StartInvalidationListener(ctx, rdb)

	fw := tools.NewFirewall(st, nil, cfg.TemporalTaskQueue)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", gw.HandleChatCompletions)
	mux.HandleFunc("POST /v1/inspect", gw.HandleInspect)
	mux.HandleFunc("POST /v1/tools/execute", fw.HandleExecuteTool)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","plane":"data"}`))
	})
	mux.HandleFunc("GET /readyz", gw.HandleReadyz)
	mux.HandleFunc("GET /metrics", gw.HandleMetrics)

	addr := cfg.GatewayAddr
	if env := os.Getenv("HTTP_ADDR"); env != "" {
		addr = env
	}
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("AegisAI Data Plane Gateway listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gateway server: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}
