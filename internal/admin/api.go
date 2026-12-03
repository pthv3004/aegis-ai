package admin

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/db"
	"aegis-ai/internal/proxy"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/store"
	"aegis-ai/internal/tools"
)

//go:embed ui.html
var uiHTML []byte

type Handler struct {
	adminToken string
	store      *store.Store
	rag        *rag.Service
	gateway    *proxy.Gateway
	firewall   *tools.Firewall
	mux        *http.ServeMux
}

func NewHandler(adminToken string, st *store.Store, ragSvc *rag.Service, gw *proxy.Gateway, fw *tools.Firewall) *Handler {
	h := &Handler{
		adminToken: adminToken, store: st, rag: ragSvc, gateway: gw, firewall: fw, mux: http.NewServeMux(),
	}
	h.routes()
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

func (h *Handler) routes() {
	h.mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	h.mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(uiHTML)
	})
	h.mux.HandleFunc("POST /v1/chat/completions", h.gateway.HandleChatCompletions)
	h.mux.HandleFunc("POST /v1/tools/execute", h.firewall.HandleExecuteTool)

	// SecOps / CISO Admin RBAC endpoints
	h.mux.HandleFunc("GET /admin/api/overview", h.withAdmin(h.handleOverview))
	h.mux.HandleFunc("GET /admin/api/audit-logs", h.withAdmin(h.handleAuditLogs))
	h.mux.HandleFunc("GET /admin/api/audit-export", h.withAdmin(h.handleAuditExport))
	h.mux.HandleFunc("GET /admin/api/approvals", h.withAdmin(h.handleListApprovals))
	h.mux.HandleFunc("POST /admin/api/approvals/{id}/decide", h.withAdmin(h.handleDecideApproval))
	h.mux.HandleFunc("GET /admin/api/policies", h.withAdmin(h.handleListPolicies))
	h.mux.HandleFunc("PUT /admin/api/policies/{id}", h.withAdmin(h.handleUpdatePolicy))
	h.mux.HandleFunc("GET /admin/api/keys", h.withAdmin(h.handleListKeys))
	h.mux.HandleFunc("POST /admin/api/keys", h.withAdmin(h.handleCreateKey))
	h.mux.HandleFunc("GET /admin/api/tenants", h.withAdmin(h.handleListTenants))
	h.mux.HandleFunc("POST /admin/api/tenants", h.withAdmin(h.handleCreateTenant))
	h.mux.HandleFunc("POST /admin/api/rag/ingest", h.withAdmin(h.handleIngestDoc))
}

func (h *Handler) withAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
		if tok == "" {
			tok = r.Header.Get("X-Admin-Token")
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(h.adminToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	var total, blocked, redacted, cacheHits int64
	var cost float64
	_ = h.store.Pool().QueryRow(r.Context(), `
		SELECT count(*),
		       count(*) FILTER (WHERE action IN ('BLOCKED','TOOL_DENIED','TOOL_REJECTED')),
		       count(*) FILTER (WHERE action = 'REDACTED'),
		       count(*) FILTER (WHERE action = 'CACHE_HIT'),
		       COALESCE(SUM(cost_usd), 0)::float8
		FROM audit_logs
	`).Scan(&total, &blocked, &redacted, &cacheHits, &cost)

	chainOK, brokenID, _, _ := audit.VerifyChain(r.Context(), h.store.Pool(), audit.DefaultKeyring())
	var pending int64
	_ = h.store.Pool().QueryRow(r.Context(), `SELECT count(*) FROM tool_approvals WHERE status = 'PENDING'`).Scan(&pending)

	writeJSON(w, http.StatusOK, map[string]any{
		"total_requests":    total,
		"blocked_threats":   blocked,
		"redacted_pii":      redacted,
		"cache_hits":        cacheHits,
		"pending_approvals": pending,
		"total_cost_usd":    cost,
		"chain_valid":       chainOK,
		"broken_id":         brokenID,
		"circuit_breaker":   h.gateway.PrimaryCB().State(),
	})
}

func (h *Handler) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	rows, err := h.store.Pool().Query(r.Context(), `
		SELECT id, trace_id::text, tenant_id::text, key_prefix, key_name, model, action,
		       rules_triggered, citations, ungrounded_warning, masked_snippet,
		       prev_hash, entry_hash, cost_usd::float8, latency_ms, created_at
		FROM audit_logs ORDER BY id DESC LIMIT 100
	`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id int64
		var traceID, tenantID, kp, kn, model, act, snip, ph, eh string
		var rules, cits []string
		var ungrounded bool
		var cost, lat float64
		var ts any
		if err := rows.Scan(&id, &traceID, &tenantID, &kp, &kn, &model, &act, &rules, &cits, &ungrounded, &snip, &ph, &eh, &cost, &lat, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "trace_id": traceID, "tenant_id": tenantID, "key_prefix": kp, "key_name": kn,
			"model": model, "action": act, "rules_triggered": rules, "citations": cits,
			"ungrounded_warning": ungrounded, "masked_snippet": snip, "entry_hash": eh,
			"cost_usd": cost, "latency_ms": lat, "created_at": ts,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}

func (h *Handler) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	chainOK, brokenID, _, _ := audit.VerifyChain(r.Context(), h.store.Pool(), audit.DefaultKeyring())
	w.Header().Set("Content-Disposition", "attachment; filename=aegis-compliance-audit.json")
	h.handleAuditLogs(w, r)
	_ = chainOK
	_ = brokenID
}

func (h *Handler) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListToolApprovals(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (h *Handler) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	var sig tools.ToolDecisionSignal
	if err := json.NewDecoder(r.Body).Decode(&sig); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if sig.Reviewer == "" {
		sig.Reviewer = "secops-manager"
	}
	if err := h.firewall.Decide(r.Context(), r.PathValue("id"), sig); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "signaled"})
}

func (h *Handler) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	p, _ := h.store.LoadPolicies(r.Context())
	tp, _ := h.store.ListToolPolicies(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"dlp_policies": p, "tool_policies": tp})
}

func (h *Handler) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Enabled bool   `json:"enabled"`
		Pattern string `json:"pattern"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := h.store.UpdatePolicy(r.Context(), r.PathValue("id"), req.Action, req.Enabled, req.Pattern); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := h.store.ListVirtualKeys(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (h *Handler) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string  `json:"name"`
		TenantID   string  `json:"tenant_id"`
		Department string  `json:"department"`
		Clearance  int     `json:"clearance"`
		RPMLimit   int     `json:"rpm_limit"`
		BudgetUSD  float64 `json:"monthly_budget_usd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	raw, vk, err := h.store.CreateVirtualKey(r.Context(), req.Name, req.TenantID, req.Department, req.Clearance, req.RPMLimit, req.BudgetUSD)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"raw_key": raw, "key": vk})
}

func (h *Handler) handleListTenants(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListTenants(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": list})
}

func (h *Handler) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id, err := h.store.EnsureTenant(r.Context(), req.Slug, req.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (h *Handler) handleIngestDoc(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID   string `json:"tenant_id"`
		Title      string `json:"title"`
		Department string `json:"department"`
		Clearance  int    `json:"clearance"`
		Content    string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	docID, err := h.rag.IngestDocument(r.Context(), db.ActorContext{
		TenantID: req.TenantID, Clearance: 3, Departments: []string{req.Department},
	}, req.Title, req.Department, req.Clearance, req.Content)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"document_id": docID})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
