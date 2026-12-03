package ratelimit

import (
	"context"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

var slidingWindowLua = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
    return {0, count}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms)
return {1, count + 1}
`)

type localWindow struct {
	timestamps []int64
}

type Limiter struct {
	rdb   *redis.Client
	mu    sync.Mutex
	local map[string]*localWindow
}

func New(addr string) *Limiter {
	return &Limiter{
		rdb:   redis.NewClient(&redis.Options{Addr: addr, DialTimeout: 500 * time.Millisecond, ReadTimeout: 500 * time.Millisecond}),
		local: make(map[string]*localWindow),
	}
}

func (l *Limiter) Close() error { return l.rdb.Close() }

// Allow checks RPM via Redis Lua; if Redis is unreachable, degrades gracefully
// to an in-memory local sliding window (returning degraded=true) instead of failing open.
func (l *Limiter) Allow(ctx context.Context, keyID string, rpmLimit int, reqID string) (allowed bool, degraded bool) {
	if rpmLimit <= 0 {
		return true, false
	}
	res, err := slidingWindowLua.Run(ctx, l.rdb, []string{"aegis:rl:" + keyID}, time.Now().UnixMilli(), 60_000, rpmLimit, reqID).Int64Slice()
	if err == nil && len(res) > 0 {
		return res[0] == 1, false
	}
	return l.allowLocal(keyID, rpmLimit), true
}

func (l *Limiter) allowLocal(keyID string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UnixMilli()
	cutoff := now - 60_000
	w, ok := l.local[keyID]
	if !ok {
		w = &localWindow{}
		l.local[keyID] = w
	}
	kept := w.timestamps[:0]
	for _, ts := range w.timestamps {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	w.timestamps = kept
	if len(w.timestamps) >= limit {
		return false
	}
	w.timestamps = append(w.timestamps, now)
	return true
}
