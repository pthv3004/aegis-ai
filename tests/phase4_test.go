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

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"aegis-ai/internal/admin"
	"aegis-ai/internal/audit"
	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

func setupPhase4Mux(t *testing.T) (*http.ServeMux, *store.Store, func()) {
	t.Helper()
	dsn := os.Getenv("APP_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://aegis_app:dev_app_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	migDSN := os.Getenv("MIGRATOR_DATABASE_URL")
	if migDSN == "" {
		migDSN = "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable"
	}
	redisAddr := os.Getenv("REDIS_ADDR")
	if redisAddr == "" {
		redisAddr = "localhost:6380"
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, 1, 4)
	if err != nil {
		t.Skipf("DB unavailable: %v", err)
	}
	migPool, _ := db.NewPool(ctx, migDSN, 1, 2)
	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})

	cfg := config.Load()
	st := store.New(pool)
	ragSvc := rag.NewService(pool)
	gw := proxy.NewGateway(cfg, st, ragSvc, nil)
	fw := tools.NewFirewall(st, nil, cfg.TemporalTaskQueue)
	h := admin.NewHandler(cfg.AdminToken, st, ragSvc, gw, fw)
	ext := &admin.ControlExt{H: h, JWTSecret: cfg.JWTSecret, RDB: rdb, RAG: ragSvc}

	mux := http.NewServeMux()
	ext.RegisterRoutes(mux, cfg.AdminToken)

	cleanup := func() {
		if migPool != nil {
			_, _ = migPool.Exec(ctx, `DELETE FROM audit_logs; DELETE FROM tool_approvals; DELETE FROM exception_appeals;`)
			migPool.Close()
		}
		_ = rdb.Close()
		pool.Close()
	}
	return mux, st, cleanup
}

func loginRole(t *testing.T, mux *http.ServeMux, email, token string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"email": email, "token": token})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed: code=%d body=%s", email, rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Token
}

func TestPhase4_AdminRBAC_4Roles_And_SoD(t *testing.T) {
	mux, st, cleanup := setupPhase4Mux(t)
	defer cleanup()
	ctx := context.Background()

	auditorJWT := loginRole(t, mux, "auditor@aegis.local", "aegis-auditor-dev")
	secopsJWT := loginRole(t, mux, "secops@aegis.local", "aegis-secops-admin-dev")

	// 1. Auditor CAN read audit logs
	r1 := httptest.NewRequest(http.MethodGet, "/api/audit-logs", nil)
	r1.Header.Set("Authorization", "Bearer "+auditorJWT)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("auditor audit-logs status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// 2. Auditor CANNOT bulk-import keys (403 forbidden_role)
	r2 := httptest.NewRequest(http.MethodPost, "/api/keys/bulk-import", strings.NewReader("name,tenant_id,department,clearance,rpm,budget\n"))
	r2.Header.Set("Authorization", "Bearer "+auditorJWT)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor bulk-import, got %d", rec2.Code)
	}

	// 3. Separation of Duties: secops@aegis.local cannot approve their own request
	tid, _ := st.EnsureTenant(ctx, "sod-tenant", "SoD Corp")
	wfID := "wf-sod-" + uuid.NewString()[:8]
	if err := st.CreateToolApproval(ctx, store.ToolApproval{
		WorkflowID: wfID, TraceID: uuid.NewString(), TenantID: tid,
		ActorKeyPrefix: "agw_sod", ActorName: "secops@aegis.local", ToolName: "send_external_email",
		RiskLevel: "HIGH", ArgumentsMasked: json.RawMessage(`{}`), Status: "PENDING",
	}); err != nil {
		t.Fatalf("CreateToolApproval: %v", err)
	}
	r3 := httptest.NewRequest(http.MethodPost, "/api/approvals/"+wfID+"/decide", strings.NewReader(`{"approve":true}`))
	r3.Header.Set("Authorization", "Bearer "+secopsJWT)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, r3)
	if rec3.Code != http.StatusForbidden || !strings.Contains(rec3.Body.String(), "sod_violation") {
		t.Fatalf("expected 403 sod_violation, got %d %s", rec3.Code, rec3.Body.String())
	}
}

func TestPhase4_BreakGlass_BulkImport_KillSwitch_Chargeback_Appeals(t *testing.T) {
	mux, st, cleanup := setupPhase4Mux(t)
	defer cleanup()
	ctx := context.Background()

	secopsJWT := loginRole(t, mux, "secops@aegis.local", "aegis-secops-admin-dev")
	auditorJWT := loginRole(t, mux, "auditor@aegis.local", "aegis-auditor-dev")

	tid, err := st.EnsureTenant(ctx, "phase4-corp", "Phase 4 Corp")
	if err != nil {
		t.Fatalf("EnsureTenant: %v", err)
	}

	// 1. Bulk CSV Import
	dept := "sales-eu-" + uuid.NewString()[:6]
	csvBody := "name,tenant_id,department,clearance,rpm,budget\n" +
		"u1," + tid + "," + dept + ",1,60,25\n" +
		"u2," + tid + "," + dept + ",2,60,50\n"
	reqImp := httptest.NewRequest(http.MethodPost, "/api/keys/bulk-import", strings.NewReader(csvBody))
	reqImp.Header.Set("Authorization", "Bearer "+secopsJWT)
	recImp := httptest.NewRecorder()
	mux.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusCreated || !strings.Contains(recImp.Body.String(), `"imported":2`) {
		t.Fatalf("bulk-import failed: %d %s", recImp.Code, recImp.Body.String())
	}

	// 2. Dept Kill-Switch
	reqKS := httptest.NewRequest(http.MethodPost, "/api/departments/"+dept+"/kill-switch", nil)
	reqKS.Header.Set("Authorization", "Bearer "+secopsJWT)
	recKS := httptest.NewRecorder()
	mux.ServeHTTP(recKS, reqKS)
	if recKS.Code != http.StatusOK || !strings.Contains(recKS.Body.String(), `"revoked_count":2`) {
		t.Fatalf("kill-switch failed: %d %s", recKS.Code, recKS.Body.String())
	}

	// 3. Break-Glass Unmask + Chargeback CSV
	_ = audit.Append(ctx, st.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID: uuid.NewString(), TenantID: tid, KeyPrefix: "agw_bg", KeyName: "alice",
		Model: "gpt-4o-mini", Action: "BLOCKED", MaskedSnippet: "secret [REDACTED]", RequestSHA256: "bg1",
	})
	var auditID string
	_ = st.Pool().QueryRow(ctx, `SELECT id::text FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&auditID)

	reqBG := httptest.NewRequest(http.MethodPost, "/api/audit/"+auditID+"/unmask", strings.NewReader(`{"reason":"INC-402 security investigation"}`))
	reqBG.Header.Set("Authorization", "Bearer "+auditorJWT)
	recBG := httptest.NewRecorder()
	mux.ServeHTTP(recBG, reqBG)
	if recBG.Code != http.StatusOK || !strings.Contains(recBG.Body.String(), "secret [REDACTED]") {
		t.Fatalf("break-glass failed: %d %s", recBG.Code, recBG.Body.String())
	}

	reqCSV := httptest.NewRequest(http.MethodGet, "/api/finops/chargeback.csv", nil)
	reqCSV.Header.Set("Authorization", "Bearer "+auditorJWT)
	recCSV := httptest.NewRecorder()
	mux.ServeHTTP(recCSV, reqCSV)
	if recCSV.Code != http.StatusOK || !strings.Contains(recCSV.Body.String(), "tenant_id,key_name,model") {
		t.Fatalf("chargeback csv failed: %d %s", recCSV.Code, recCSV.Body.String())
	}

	// 4. End-User Workspace & Appeal Flow
	rawKey, _, _ := st.CreateVirtualKey(ctx, "bob-"+uuid.NewString()[:4], tid, "eng", 1, 60, 10)
	reqMe := httptest.NewRequest(http.MethodGet, "/workspace/api/me", nil)
	reqMe.Header.Set("Authorization", "Bearer "+rawKey)
	recMe := httptest.NewRecorder()
	mux.ServeHTTP(recMe, reqMe)
	if recMe.Code != http.StatusOK {
		t.Fatalf("workspace me failed: %d %s", recMe.Code, recMe.Body.String())
	}

	reqApp := httptest.NewRequest(http.MethodPost, "/workspace/api/appeals", strings.NewReader(`{"reason":"false positive on test key"}`))
	reqApp.Header.Set("Authorization", "Bearer "+rawKey)
	recApp := httptest.NewRecorder()
	mux.ServeHTTP(recApp, reqApp)
	if recApp.Code != http.StatusCreated {
		t.Fatalf("workspace appeal failed: %d %s", recApp.Code, recApp.Body.String())
	}
	var appOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(recApp.Body.Bytes(), &appOut)

	reqDec := httptest.NewRequest(http.MethodPost, "/api/appeals/"+appOut.ID+"/decide", strings.NewReader(`{"approve":true,"reviewer":"secops@aegis.local","note":"verified"}`))
	reqDec.Header.Set("Authorization", "Bearer "+secopsJWT)
	recDec := httptest.NewRecorder()
	mux.ServeHTTP(recDec, reqDec)
	if recDec.Code != http.StatusOK || !strings.Contains(recDec.Body.String(), "APPROVED") {
		t.Fatalf("appeal decide failed: %d %s", recDec.Code, recDec.Body.String())
	}
}
