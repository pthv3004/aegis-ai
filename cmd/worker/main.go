package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pool, err := db.NewPool(ctx, cfg.AppDBURL, 2, 12)
	if err != nil {
		log.Fatalf("worker db connect: %v", err)
	}
	defer pool.Close()

	tc, err := client.Dial(client.Options{HostPort: cfg.TemporalAddr})
	if err != nil {
		log.Fatalf("worker temporal dial: %v", err)
	}
	defer tc.Close()

	st := store.New(pool)
	w := worker.New(tc, cfg.TemporalTaskQueue, worker.Options{})
	w.RegisterWorkflow(tools.ToolApprovalWorkflow)
	w.RegisterActivity(tools.NewActivities(st))
	if err := w.Start(); err != nil {
		log.Fatalf("temporal worker start: %v", err)
	}
	defer w.Stop()

	// Subscribe to Redis alert events and fan out to registered alert_webhooks
	rdb := redis.NewClient(&redis.Options{Addr: cfg.RedisAddr})
	defer rdb.Close()
	sub := rdb.Subscribe(ctx, "aegis:alerts")
	defer sub.Close()
	httpClient := &http.Client{Timeout: 5 * time.Second}

	log.Printf("AegisAI Temporal & Alert Worker running on queue %s", cfg.TemporalTaskQueue)
	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var ev struct {
				Event string `json:"event"`
			}
			_ = json.Unmarshal([]byte(msg.Payload), &ev)
			rows, err := pool.Query(ctx, `SELECT url FROM alert_webhooks WHERE enabled = true AND ($1 = ANY(events) OR cardinality(events) = 0)`, ev.Event)
			if err != nil {
				continue
			}
			var urls []string
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					urls = append(urls, u)
				}
			}
			rows.Close()
			for _, u := range urls {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewBufferString(msg.Payload))
				req.Header.Set("Content-Type", "application/json")
				resp, err := httpClient.Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
}
