package tests

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/cache"
	"aegis-ai/internal/db"
	"aegis-ai/internal/ratelimit"
	"aegis-ai/internal/security"
)

func TestPhase1_WORM_AppCannotUpdateOrDeleteAuditLogs(t *testing.T) {
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 1, 2)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	defer pool.Close()

	if _, err := pool.Exec(ctx, `UPDATE audit_logs SET masked_snippet = 'hack'`); err == nil {
		t.Fatalf("SECURITY VIOLATION: aegis_app was able to UPDATE audit_logs")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM audit_logs`); err == nil {
		t.Fatalf("SECURITY VIOLATION: aegis_app was able to DELETE audit_logs")
	}
}

func TestPhase1_HMACKeyRotationAndZeroContent(t *testing.T) {
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	migDSN := os.Getenv("MIGRATOR_DATABASE_URL")
	if migDSN == "" {
		migDSN = "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 1, 2)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	defer pool.Close()
	migPool, err := db.NewPool(ctx, migDSN, 1, 2)
	if err != nil {
		t.Skipf("Migrator DB unavailable: %v", err)
	}
	defer migPool.Close()
	_, _ = migPool.Exec(ctx, `DELETE FROM audit_logs`)
	defer func() { _, _ = migPool.Exec(ctx, `DELETE FROM audit_logs`) }()

	kr := audit.DefaultKeyring()
	kr.ActiveID = "k1"
	tenantID := uuid.NewString()
	if err := audit.Append(ctx, pool, kr, audit.Entry{
		TraceID: uuid.NewString(), TenantID: tenantID, KeyPrefix: "agw_k1", KeyName: "k1",
		Model: "gpt-4o-mini", Action: "BLOCKED", MaskedSnippet: "blocked [REDACTED]", RequestSHA256: "h1",
	}); err != nil {
		t.Fatalf("append k1: %v", err)
	}

	kr.ActiveID = "k2"
	if err := audit.Append(ctx, pool, kr, audit.Entry{
		TraceID: uuid.NewString(), TenantID: tenantID, KeyPrefix: "agw_k2", KeyName: "k2",
		Model: "gpt-4o-mini", Action: "ALLOWED", MaskedSnippet: "clean prompt should be stripped", RequestSHA256: "h2",
	}); err != nil {
		t.Fatalf("append k2: %v", err)
	}

	var storedSnippet string
	if err := pool.QueryRow(ctx, `SELECT masked_snippet FROM audit_logs WHERE action = 'ALLOWED' ORDER BY id DESC LIMIT 1`).Scan(&storedSnippet); err != nil {
		t.Fatalf("query allowed snippet: %v", err)
	}
	if storedSnippet != "" {
		t.Fatalf("SEC-07 VIOLATION: expected empty masked_snippet for ALLOWED, got %q", storedSnippet)
	}

	ok, brokenID, count, err := audit.VerifyChain(ctx, pool, kr)
	if err != nil || !ok || count != 2 {
		t.Fatalf("VerifyChain failed after key rotation: ok=%v broken=%d count=%d err=%v", ok, brokenID, count, err)
	}
}

func TestPhase1_DLP_Base64_NFKC_And_SSEHoldback(t *testing.T) {
	policies := map[string]security.PolicyRule{
		"secret_openai_key": {Action: "BLOCK", Enabled: true},
		"pii_email":         {Action: "REDACT", Enabled: true},
	}

	// 1. Fullwidth NFKC evasion
	fullwidth := "\uff53\uff4b\uff0d\uff50\uff52\uff4f\uff4a\uff0d" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	resNFKC := security.ScanAndSanitize(fullwidth, policies)
	if !resNFKC.Blocked {
		t.Fatalf("expected NFKC fullwidth OpenAI key to be BLOCKED")
	}

	// 2. Base64-encoded OpenAI key evasion
	rawSecret := "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	b64 := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	resB64 := security.ScanAndSanitize("payload: "+b64, policies)
	if !resB64.Blocked {
		t.Fatalf("expected Base64-encoded OpenAI key to be BLOCKED")
	}

	// 3. SSE Holdback StreamInspector splitting secret across chunks
	si := security.NewStreamInspector(policies)
	chunks := []string{"Here is the secret: sk-pro", "j-AbCdEfGhIjKlMnOpQrSt", "UvWxYz123456 and more text."}
	var out strings.Builder
	aborted := false
	for _, ch := range chunks {
		emit, abort, _ := si.Feed(ch)
		out.WriteString(emit)
		if abort {
			aborted = true
			break
		}
	}
	if !aborted {
		emit, abort, _ := si.Flush()
		out.WriteString(emit)
		aborted = abort
	}
	if !aborted {
		t.Fatalf("expected StreamInspector to abort on split secret, got output=%q", out.String())
	}
	if strings.Contains(out.String(), "sk-proj-") {
		t.Fatalf("LEAK: raw secret emitted in SSE output: %q", out.String())
	}
}

func TestPhase1_RateLimitDegradedFallbackAndL1Cache(t *testing.T) {
	lim := ratelimit.New("127.0.0.1:1") // unreachable Redis
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		ok, degraded := lim.Allow(ctx, "vk-test", 3, uuid.NewString())
		if !ok || !degraded {
			t.Fatalf("call %d: expected ok=true, degraded=true, got ok=%v degraded=%v", i, ok, degraded)
		}
	}
	ok, degraded := lim.Allow(ctx, "vk-test", 3, uuid.NewString())
	if ok || !degraded {
		t.Fatalf("4th call should be rate-limited locally: ok=%v degraded=%v", ok, degraded)
	}

	c := cache.NewL1[string](50 * time.Millisecond)
	c.Set("k1", "v1")
	if v, hit := c.Get("k1"); !hit || v != "v1" {
		t.Fatalf("expected L1 hit, got hit=%v v=%q", hit, v)
	}
	time.Sleep(60 * time.Millisecond)
	if _, hit := c.Get("k1"); hit {
		t.Fatalf("expected L1 TTL expiry")
	}
}
