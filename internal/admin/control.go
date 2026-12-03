package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/auth"
	"aegis-ai/internal/cache"
	"aegis-ai/internal/db"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/tools"
)

type ControlExt struct {
	H         *Handler
	JWTSecret string
	RDB       *redis.Client
	RAG       *rag.Service
}

func (c *ControlExt) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	sum := sha256.Sum256([]byte(body.Token))
	hashHex := hex.EncodeToString(sum[:])

	var id, name, role, dept string
	err := c.H.store.Pool().QueryRow(r.Context(), `
		SELECT id::text, name, role, department FROM admin_users
		WHERE email = $1 AND token_hash = $2 AND active = true
	`, body.Email, hashHex).Scan(&id, &name, &role, &dept)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	claims := auth.AdminClaims{Sub: id, Email: body.Email, Name: name, Role: role, Department: dept}
	jwtTok, err := auth.SignToken(c.JWTSecret, claims)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": jwtTok, "user": claims})
}

func (c *ControlExt) HandleDecideApprovalSoD(w http.ResponseWriter, r *http.Request) {
	wfID := r.PathValue("id")
	var body struct {
		Approve  bool   `json:"approve"`
		Reviewer string `json:"reviewer"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if claims, ok := auth.ClaimsFromContext(r.Context()); ok && body.Reviewer == "" {
		body.Reviewer = claims.Email
	}
	var actorName string
	err := c.H.store.Pool().QueryRow(r.Context(), `SELECT actor_name FROM tool_approvals WHERE workflow_id = $1`, wfID).Scan(&actorName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval not found"})
		return
	}
	// Separation of Duties: requester cannot approve their own high-risk tool call
	if strings.EqualFold(strings.TrimSpace(body.Reviewer), strings.TrimSpace(actorName)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sod_violation", "message": "reviewer cannot be the same actor who requested execution"})
		return
	}
	if err := c.H.firewall.Decide(r.Context(), wfID, tools.ToolDecisionSignal{
		Approved: body.Approve, Reviewer: body.Reviewer, Note: body.Note,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workflow_id": wfID, "approved": body.Approve, "reviewer": body.Reviewer})
}

func (c *ControlExt) HandleBreakGlassUnmask(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid audit id"})
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || len(strings.TrimSpace(body.Reason)) < 10 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason must be at least 10 characters"})
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	var tenantID, traceID, keyPrefix, keyName, snippet string
	if err := c.H.store.Pool().QueryRow(r.Context(), `
		SELECT tenant_id::text, trace_id, key_prefix, key_name, masked_snippet FROM audit_logs WHERE id = $1
	`, id).Scan(&tenantID, &traceID, &keyPrefix, &keyName, &snippet); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "audit log not found"})
		return
	}
	_ = audit.Append(r.Context(), c.H.store.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID: traceID, TenantID: tenantID, KeyPrefix: keyPrefix, KeyName: keyName,
		Model: "compliance:break-glass", Action: "BREAK_GLASS_UNMASK",
		MaskedSnippet: fmt.Sprintf("auditor=%s reason=%s target_id=%d", claims.Email, body.Reason, id),
		RequestSHA256: fmt.Sprintf("unmask:%d", id),
	})
	writeJSON(w, http.StatusOK, map[string]any{"audit_id": id, "masked_snippet": snippet, "audited_by": claims.Email})
}

func (c *ControlExt) HandleBulkImportKeys(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rd := csv.NewReader(bytes.NewReader(raw))
	rows, err := rd.ReadAll()
	if err != nil || len(rows) < 2 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CSV must include header + >=1 row"})
		return
	}
	var created []map[string]any
	for _, row := range rows[1:] {
		if len(row) < 6 {
			continue
		}
		clr, _ := strconv.Atoi(strings.TrimSpace(row[3]))
		rpm, _ := strconv.Atoi(strings.TrimSpace(row[4]))
		bud, _ := strconv.ParseFloat(strings.TrimSpace(row[5]), 64)
		rawKey, vk, err := c.H.store.CreateVirtualKey(r.Context(), strings.TrimSpace(row[0]), strings.TrimSpace(row[1]), strings.TrimSpace(row[2]), clr, rpm, bud)
		if err == nil {
			created = append(created, map[string]any{"id": vk.ID, "name": vk.Name, "api_key": rawKey})
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"imported": len(created), "keys": created})
}

func (c *ControlExt) HandleKillSwitchDept(w http.ResponseWriter, r *http.Request) {
	dept := r.PathValue("dept")
	tag, err := c.H.store.Pool().Exec(r.Context(), `UPDATE virtual_keys SET revoked = true WHERE department = $1`, dept)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	cache.PublishInvalidation(r.Context(), c.RDB, "all", dept)
	writeJSON(w, http.StatusOK, map[string]any{"department": dept, "revoked_count": tag.RowsAffected()})
}

func (c *ControlExt) HandleChargebackCSV(w http.ResponseWriter, r *http.Request) {
	rows, err := c.H.store.Pool().Query(r.Context(), `
		SELECT tenant_id::text, key_name, model, COUNT(*), COALESCE(SUM(prompt_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cost_usd),0)::float8
		FROM audit_logs GROUP BY tenant_id, key_name, model ORDER BY SUM(cost_usd) DESC
	`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=aegis-chargeback.csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"tenant_id", "key_name", "model", "requests", "prompt_tokens", "output_tokens", "cost_usd"})
	for rows.Next() {
		var tid, kname, model string
		var cnt, pt, ot int64
		var cost float64
		if rows.Scan(&tid, &kname, &model, &cnt, &pt, &ot, &cost) == nil {
			_ = cw.Write([]string{tid, kname, model, strconv.FormatInt(cnt, 10), strconv.FormatInt(pt, 10), strconv.FormatInt(ot, 10), fmt.Sprintf("%.6f", cost)})
		}
	}
	cw.Flush()
}

func (c *ControlExt) HandleRAGSimulate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID   string `json:"tenant_id"`
		Department string `json:"department"`
		Clearance  int    `json:"clearance"`
		Query      string `json:"query"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	hits, err := c.RAG.Search(r.Context(), db.ActorContext{
		TenantID: body.TenantID, Departments: []string{body.Department}, Clearance: body.Clearance,
	}, body.Query, 5)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func (c *ControlExt) HandleWebhooks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		rows, err := c.H.store.Pool().Query(r.Context(), `SELECT id::text, name, url, events, enabled FROM alert_webhooks ORDER BY created_at DESC`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var id, name, url string
			var events []string
			var enabled bool
			if rows.Scan(&id, &name, &url, &events, &enabled) == nil {
				out = append(out, map[string]any{"id": id, "name": name, "url": url, "events": events, "enabled": enabled})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"webhooks": out})
		return
	}
	var body struct {
		TenantID string   `json:"tenant_id"`
		Name     string   `json:"name"`
		URL      string   `json:"url"`
		Events   []string `json:"events"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if len(body.Events) == 0 {
		body.Events = []string{"CRITICAL_LEAK", "AUTO_QUARANTINE", "TOOL_PENDING", "BUDGET_80"}
	}
	var id string
	err := c.H.store.Pool().QueryRow(r.Context(), `
		INSERT INTO alert_webhooks (tenant_id, name, url, events) VALUES (NULLIF($1,'')::uuid, $2, $3, $4) RETURNING id::text
	`, body.TenantID, body.Name, body.URL, body.Events).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": body.Name, "url": body.URL})
}

func DispatchWebhookEvent(ctx context.Context, rdb *redis.Client, event string, payload any) {
	if rdb == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{"event": event, "payload": payload, "ts": time.Now().UTC()})
	_ = rdb.Publish(ctx, "aegis:alerts", string(b)).Err()
}
