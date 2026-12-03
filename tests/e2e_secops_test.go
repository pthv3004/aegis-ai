package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"aegis-ai/internal/admin"
	"aegis-ai/internal/audit"
	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/providers"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/ratelimit"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

func setupAegisE2E(t *testing.T) (*httptest.Server, *store.Store, *rag.Service) {
	t.Helper()
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	redisAddr := os.Getenv("REDIS_ADDR")
	if redisAddr == "" {
		redisAddr = "localhost:6380"
	}
	tempAddr := os.Getenv("TEMPORAL_ADDRESS")
	if tempAddr == "" {
		tempAddr = "localhost:7234"
	}

	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 2, 10)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	lim := ratelimit.New(redisAddr)
	tc, err := client.Dial(client.Options{HostPort: tempAddr})
	if err != nil {
		pool.Close()
		_ = lim.Close()
		t.Skipf("Temporal unavailable: %v", err)
	}

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"model":"gpt-4o-mini","choices":[{"message":{"content":"grounded answer"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))

	tq := "aegis-test-" + uuid.NewString()[:6]
	st := store.New(pool)
	ragSvc := rag.NewService(pool)
	cfg := config.Config{AdminToken: "test-admin", TemporalTaskQueue: tq}
	gw := proxy.NewGateway(cfg, st, ragSvc, lim)
	gw.SetRouter(providers.NewRouter(providers.NewOllamaAdapter(llmSrv.URL)))
	fw := tools.NewFirewall(st, tc, tq)

	w := worker.New(tc, tq, worker.Options{})
	w.RegisterWorkflow(tools.ToolApprovalWorkflow)
	w.RegisterActivity(tools.NewActivities(st))
	if err := w.Start(); err != nil {
		t.Fatalf("worker start: %v", err)
	}

	srv := httptest.NewServer(admin.NewHandler(cfg.AdminToken, st, ragSvc, gw, fw))
	t.Cleanup(func() {
		srv.Close()
		llmSrv.Close()
		w.Stop()
		tc.Close()
		_ = lim.Close()
		pool.Close()
	})
	return srv, st, ragSvc
}

func doJSON(t *testing.T, method, url, bearer string, body any) (*http.Response, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, url, bytes.NewReader(b))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestE2E_PermissionAwareRAG_NoLeak(t *testing.T) {
	srv, st, ragSvc := setupAegisE2E(t)
	ctx := context.Background()

	tA, _ := st.EnsureTenant(ctx, "acme-"+uuid.NewString()[:6], "Acme Corp")
	tB, _ := st.EnsureTenant(ctx, "globex-"+uuid.NewString()[:6], "Globex Corp")

	_, _ = ragSvc.IngestDocument(ctx, db.ActorContext{TenantID: tA, Clearance: 3, Departments: []string{"sales"}},
		"Sales Playbook", "sales", 1, "Acme enterprise sales discount policy 15 percent")
	_, _ = ragSvc.IngestDocument(ctx, db.ActorContext{TenantID: tA, Clearance: 3, Departments: []string{"hr"}},
		"Executive Payroll", "hr", 3, "Acme CEO salary and merger bonus discount policy")
	_, _ = ragSvc.IngestDocument(ctx, db.ActorContext{TenantID: tB, Clearance: 3, Departments: []string{"sales"}},
		"Globex Secret", "sales", 1, "Globex discount policy secret roadmap")

	salesKey, _, err := st.CreateVirtualKey(ctx, "junior-sales", tA, "sales", 1, 60, 50)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	resp, body := doJSON(t, http.MethodPost, srv.URL+"/v1/chat/completions", salesKey, map[string]any{
		"model":    "gpt-4o-mini",
		"use_rag":  true,
		"messages": []map[string]string{{"role": "user", "content": "discount policy"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "Executive Payroll") || strings.Contains(string(raw), "Globex") {
		t.Fatalf("PRIVILEGE ESCALATION / LEAK in RAG response: %s", string(raw))
	}
	if !strings.Contains(string(raw), "Sales Playbook") {
		t.Fatalf("expected Sales Playbook citation, got: %s", string(raw))
	}
}

func TestE2E_ToolFirewall_HITL_And_HashChain(t *testing.T) {
	srv, st, _ := setupAegisE2E(t)
	ctx := context.Background()
	_, _ = st.Pool().Exec(ctx, `DELETE FROM audit_logs`)
	tA, _ := st.EnsureTenant(ctx, "tool-"+uuid.NewString()[:6], "Tool Corp")
	key, vk, _ := st.CreateVirtualKey(ctx, "agent-1", tA, "engineering", 2, 60, 50)

	// 1. READ_LOW -> immediate 200 EXECUTED
	r1, b1 := doJSON(t, http.MethodPost, srv.URL+"/v1/tools/execute", key, map[string]any{
		"tool_name": "crm.lookup_ticket",
		"arguments": map[string]any{"ticket_id": "T-101"},
	})
	if r1.StatusCode != http.StatusOK || b1["status"] != "EXECUTED" {
		t.Fatalf("expected 200 EXECUTED for READ_LOW, got %d %v", r1.StatusCode, b1)
	}

	// 2. DESTRUCTIVE_HIGH -> 202 PENDING_APPROVAL -> Admin Approves via Temporal -> EXECUTED
	r2, b2 := doJSON(t, http.MethodPost, srv.URL+"/v1/tools/execute", key, map[string]any{
		"tool_name": "crm.export_all_users",
		"arguments": map[string]any{"email": "alice@acme.io"},
	})
	if r2.StatusCode != http.StatusAccepted || b2["status"] != "PENDING_APPROVAL" {
		t.Fatalf("expected 202 PENDING_APPROVAL, got %d %v", r2.StatusCode, b2)
	}
	wfID := b2["workflow_id"].(string)

	rDec, _ := doJSON(t, http.MethodPost, srv.URL+"/admin/api/approvals/"+wfID+"/decide", "test-admin", map[string]any{
		"approved": true, "reviewer": "ciso@acme.io", "note": "Approved for audit",
	})
	if rDec.StatusCode != http.StatusOK {
		t.Fatalf("decide failed: %d", rDec.StatusCode)
	}

	// Poll tool_approvals until EXECUTED
	var status string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_ = st.Pool().QueryRow(ctx, `SELECT status FROM tool_approvals WHERE workflow_id = $1`, wfID).Scan(&status)
		if status == "EXECUTED" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status != "EXECUTED" {
		t.Fatalf("expected tool_approvals status EXECUTED after Temporal approval, got %q", status)
	}

	// 3. Unregistered tool -> 403 TOOL_DENIED + risk_score increased
	r3, _ := doJSON(t, http.MethodPost, srv.URL+"/v1/tools/execute", key, map[string]any{
		"tool_name": "db.drop_everything",
	})
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unregistered tool, got %d", r3.StatusCode)
	}
	var risk int
	_ = st.Pool().QueryRow(ctx, `SELECT risk_score FROM virtual_keys WHERE id = $1`, vk.ID).Scan(&risk)
	if risk < 20 {
		t.Fatalf("expected risk_score >= 20, got %d", risk)
	}

	// 4. Verify entire Tamper-Evident Audit Hash Chain is still intact!
	ok, brokenID, _, err := audit.VerifyChain(ctx, st.Pool(), audit.DefaultKeyring())
	if err != nil || !ok {
		t.Fatalf("audit hash chain invalid at id=%d (err=%v)", brokenID, err)
	}
}
