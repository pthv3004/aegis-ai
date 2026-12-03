package cache

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const InvalidateChannel = "aegis:invalidate"

type InvalidateMsg struct {
	Kind string `json:"kind"` // "key", "policy", "tenant"
	ID   string `json:"id"`
}

type item[T any] struct {
	val       T
	expiresAt time.Time
}

// L1Cache provides sub-millisecond hot-path lookups for keys and policies (Kong pattern),
// with instant cluster-wide invalidation via Redis Pub/Sub.
type L1Cache[T any] struct {
	mu    sync.RWMutex
	items map[string]item[T]
	ttl   time.Duration
}

func NewL1[T any](ttl time.Duration) *L1Cache[T] {
	return &L1Cache[T]{items: make(map[string]item[T]), ttl: ttl}
}

func (c *L1Cache[T]) Get(k string) (T, bool) {
	c.mu.RLock()
	it, ok := c.items[k]
	c.mu.RUnlock()
	if !ok || time.Now().After(it.expiresAt) {
		var zero T
		return zero, false
	}
	return it.val, true
}

func (c *L1Cache[T]) Set(k string, v T) {
	c.mu.Lock()
	c.items[k] = item[T]{val: v, expiresAt: time.Now().Add(c.ttl)}
	c.mu.Unlock()
}

func (c *L1Cache[T]) Delete(k string) {
	c.mu.Lock()
	delete(c.items, k)
	c.mu.Unlock()
}

func (c *L1Cache[T]) Clear() {
	c.mu.Lock()
	c.items = make(map[string]item[T])
	c.mu.Unlock()
}

func PublishInvalidation(ctx context.Context, rdb *redis.Client, kind, id string) {
	if rdb == nil {
		return
	}
	b, _ := json.Marshal(InvalidateMsg{Kind: kind, ID: id})
	_ = rdb.Publish(ctx, InvalidateChannel, string(b)).Err()
}
