package tests

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/db"
)

func TestFoundation_RLSHardening(t *testing.T) {
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 1, 4)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	defer pool.Close()

	var bypass, super bool
	if err := pool.QueryRow(ctx, `SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = 'aegis_app'`).Scan(&bypass, &super); err != nil {
		t.Fatalf("query pg_roles: %v", err)
	}
	if bypass || super {
		t.Fatalf("SECURITY VIOLATION: aegis_app bypass=%v super=%v", bypass, super)
	}

	var rls, force bool
	if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'document_chunks'`).Scan(&rls, &force); err != nil {
		t.Fatalf("query pg_class: %v", err)
	}
	if !rls || !force {
		t.Fatalf("SECURITY VIOLATION: document_chunks rls=%v force=%v", rls, force)
	}
}

func TestFoundation_TamperEvidentAuditChain(t *testing.T) {
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	migDSN := os.Getenv("MIGRATOR_DATABASE_URL")
	if migDSN == "" {
		migDSN = "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 1, 4)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	defer pool.Close()

	migPool, err := db.NewPool(ctx, migDSN, 1, 2)
	if err != nil {
		t.Skipf("Migrator DB unavailable: %v", err)
	}
	defer migPool.Close()

	if _, err := migPool.Exec(ctx, `DELETE FROM audit_logs`); err != nil {
		t.Fatalf("clean audit_logs: %v", err)
	}

	kr := audit.DefaultKeyring()
	tenantID := uuid.NewString()
	for i := 0; i < 3; i++ {
		if err := audit.Append(ctx, pool, kr, audit.Entry{
			TraceID:       uuid.NewString(),
			TenantID:      tenantID,
			KeyPrefix:     "agw_live_test...",
			KeyName:       "secops-test",
			Model:         "gpt-4o-mini",
			Action:        "BLOCKED",
			Rules:         []string{"secret_openai_key"},
			MaskedSnippet: "msg with [REDACTED_API_KEY]",
			RequestSHA256: "abc123",
		}); err != nil {
			t.Fatalf("audit.Append %d: %v", i, err)
		}
	}

	ok, brokenID, _, err := audit.VerifyChain(ctx, pool, kr)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !ok {
		t.Fatalf("expected valid hash chain, broke at id=%d", brokenID)
	}

	var secondID int64
	if err := pool.QueryRow(ctx, `SELECT id FROM audit_logs ORDER BY id ASC LIMIT 1 OFFSET 1`).Scan(&secondID); err != nil {
		t.Fatalf("select secondID: %v", err)
	}

	// Simulate privileged attacker tampering with row 2 in DB
	if _, err := migPool.Exec(ctx, `UPDATE audit_logs SET masked_snippet = 'tampered' WHERE id = $1`, secondID); err != nil {
		t.Fatalf("tamper update: %v", err)
	}
	ok, brokenID, _, err = audit.VerifyChain(ctx, pool, kr)
	if err != nil {
		t.Fatalf("VerifyChain after tamper: %v", err)
	}
	if ok || brokenID != secondID {
		t.Fatalf("TAMPER NOT DETECTED: ok=%v brokenID=%d (expected ok=false, brokenID=%d)", ok, brokenID, secondID)
	}
	// Clean up tampered row so subsequent tests see a valid chain
	_, _ = migPool.Exec(ctx, `DELETE FROM audit_logs`)
}
