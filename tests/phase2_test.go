package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/providers"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/store"
)

func TestPhase2_ProviderAdapters_OpenAI_Anthropic_Gemini_Ollama(t *testing.T) {
	ctx := context.Background()

	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"model":"gpt-4o-mini","choices":[{"message":{"content":"from-openai"}}],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}`)
	}))
	defer openAISrv.Close()

	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "ant-key" || r.Header.Get("anthropic-version") != "2023-06-01" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"model":"claude-3-5-sonnet","content":[{"text":"from-anthropic"}],"usage":{"input_tokens":7,"output_tokens":4}}`)
	}))
	defer anthSrv.Close()

	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "gem-key" || !strings.Contains(r.URL.Path, ":generateContent") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"from-gemini"}]}}]}`)
	}))
	defer gemSrv.Close()

	ollSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"model":"llama3","choices":[{"message":{"content":"from-ollama"}}],"usage":{"prompt_tokens":2,"completion_tokens":2,"total_tokens":4}}`)
	}))
	defer ollSrv.Close()

	req := providers.ChatRequest{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: "user", Content: "hi"}}}

	r1, err := providers.NewOpenAIAdapter(openAISrv.URL, "sk-test", "US", false).Chat(ctx, req)
	if err != nil || r1.Content != "from-openai" {
		t.Fatalf("openai adapter failed: resp=%+v err=%v", r1, err)
	}
	r2, err := providers.NewAnthropicAdapter(anthSrv.URL, "ant-key", "EU", true).Chat(ctx, req)
	if err != nil || r2.Content != "from-anthropic" {
		t.Fatalf("anthropic adapter failed: resp=%+v err=%v", r2, err)
	}
	r3, err := providers.NewGeminiAdapter(gemSrv.URL, "gem-key", "US", true).Chat(ctx, req)
	if err != nil || r3.Content != "from-gemini" {
		t.Fatalf("gemini adapter failed: resp=%+v err=%v", r3, err)
	}
	r4, err := providers.NewOllamaAdapter(ollSrv.URL).Chat(ctx, req)
	if err != nil || r4.Content != "from-ollama" {
		t.Fatalf("ollama adapter failed: resp=%+v err=%v", r4, err)
	}
}

func TestPhase2_Residency_ZDR_And_CircuitBreakerFailover(t *testing.T) {
	ctx := context.Background()
	failAnth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failAnth.Close()

	okOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"model":"llama3","choices":[{"message":{"content":"local-zdr-ok"}}]}`)
	}))
	defer okOllama.Close()

	router := providers.NewRouter(
		providers.NewOpenAIAdapter("http://unused", "sk-1", "US", false),       // not ZDR, wrong region
		providers.NewAnthropicAdapter(failAnth.URL, "ant-1", "EU", true),     // EU + ZDR, will fail -> trip CB
		providers.NewOllamaAdapter(okOllama.URL),                             // LOCAL + ZDR fallback
	)

	req := providers.ChatRequest{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: "user", Content: "hello"}}}

	// 1. APAC residency has zero matching providers -> ErrResidencyViolation
	if _, _, err := router.ExecuteChat(ctx, req, providers.ResidencyPolicy{AllowedRegions: []string{"APAC"}, RequireZDR: true}); err != providers.ErrResidencyViolation {
		t.Fatalf("expected ErrResidencyViolation, got %v", err)
	}

	// 2. EU+LOCAL with ZDR skips US OpenAI, hits failing Anthropic, falls back to LOCAL Ollama
	resp, usedFallback, err := router.ExecuteChat(ctx, req, providers.ResidencyPolicy{AllowedRegions: []string{"EU", "LOCAL"}, RequireZDR: true})
	if err != nil || !usedFallback || resp.Provider != "ollama-local" || resp.Content != "local-zdr-ok" {
		t.Fatalf("expected failover to ollama-local, got resp=%+v fb=%v err=%v", resp, usedFallback, err)
	}
}

func TestPhase2_Gateway_SSEStreaming_HoldbackDLP_And_Inspect(t *testing.T) {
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
	migPool, _ := db.NewPool(ctx, migDSN, 1, 2)
	if migPool != nil {
		defer migPool.Close()
		defer func() { _, _ = migPool.Exec(ctx, `DELETE FROM audit_logs`) }()
	}

	st := store.New(pool)
	tenantID, err := st.EnsureTenant(ctx, "phase2-test", "Phase 2 Test Corp")
	if err != nil {
		t.Fatalf("EnsureTenant: %v", err)
	}
	rawKey, _, err := st.CreateVirtualKey(ctx, "gw-test-"+uuid.NewString()[:6], tenantID, "sec", 2, 60, 50.0)
	if err != nil {
		t.Fatalf("CreateVirtualKey: %v", err)
	}

	// Mock SSE upstream that splits an OpenAI secret across 3 chunks
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		chunks := []string{"Here is key: sk-pro", "j-AbCdEfGhIjKlMnOpQrSt", "UvWxYz123456 end."}
		for _, c := range chunks {
			_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", c)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer sseSrv.Close()

	gw := proxy.NewGateway(config.Load(), st, rag.NewService(pool), nil)
	gw.SetRouter(providers.NewRouter(providers.NewOllamaAdapter(sseSrv.URL)))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", gw.HandleChatCompletions)
	mux.HandleFunc("POST /v1/inspect", gw.HandleInspect)
	mux.HandleFunc("GET /readyz", gw.HandleReadyz)
	mux.HandleFunc("GET /metrics", gw.HandleMetrics)

	// 1. Test POST /v1/inspect
	insReq := httptest.NewRequest(http.MethodPost, "/v1/inspect", strings.NewReader(`{"text":"contact alice@acme.com"}`))
	insReq.Header.Set("Authorization", "Bearer "+rawKey)
	insRec := httptest.NewRecorder()
	mux.ServeHTTP(insRec, insReq)
	if insRec.Code != http.StatusOK {
		t.Fatalf("inspect status=%d body=%s", insRec.Code, insRec.Body.String())
	}
	var insBody map[string]any
	_ = json.Unmarshal(insRec.Body.Bytes(), &insBody)
	if insBody["redacted"] != true || strings.Contains(fmt.Sprint(insBody["sanitized_text"]), "alice@acme.com") {
		t.Fatalf("expected redacted email in inspect, got %+v", insBody)
	}

	// 2. Test SSE streaming with split secret -> must terminate with [TERMINATED_DLP] and not leak sk-proj-
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	chatReq.Header.Set("Authorization", "Bearer "+rawKey)
	chatRec := httptest.NewRecorder()
	mux.ServeHTTP(chatRec, chatReq)
	body := chatRec.Body.String()
	if !strings.Contains(body, "[TERMINATED_DLP]") {
		t.Fatalf("expected [TERMINATED_DLP] in stream, got: %s", body)
	}
	if strings.Contains(body, "sk-proj-") {
		t.Fatalf("LEAK in SSE stream: %s", body)
	}

	// 3. Test /readyz and /metrics
	rzRec := httptest.NewRecorder()
	mux.ServeHTTP(rzRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rzRec.Code != http.StatusOK {
		t.Fatalf("readyz status=%d body=%s", rzRec.Code, rzRec.Body.String())
	}
	mRec := httptest.NewRecorder()
	mux.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "aegis_gateway_output_dlp_blocked_total 1") {
		t.Fatalf("metrics unexpected: code=%d body=%s", mRec.Code, mRec.Body.String())
	}
}
