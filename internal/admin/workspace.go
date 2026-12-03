package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/cache"
)

func (c *ControlExt) HandleWorkspaceMe(w http.ResponseWriter, r *http.Request) {
	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	vk, err := c.H.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"virtual_key": vk})
}

func (c *ControlExt) HandleWorkspaceRequests(w http.ResponseWriter, r *http.Request) {
	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	vk, err := c.H.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	rows, err := c.H.store.Pool().Query(r.Context(), `
		SELECT id, trace_id, model, action, rules, masked_snippet, cost_usd::float8, latency_ms::float8, created_at
		FROM audit_logs WHERE key_prefix = $1 ORDER BY id DESC LIMIT 50
	`, vk.KeyPrefix)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id int64
		var traceID, model, action, snippet string
		var rules []string
		var cost, lat float64
		var ts any
		if rows.Scan(&id, &traceID, &model, &action, &rules, &snippet, &cost, &lat, &ts) == nil {
			out = append(out, map[string]any{
				"id": id, "trace_id": traceID, "model": model, "action": action,
				"rules": rules, "masked_snippet": snippet, "cost_usd": cost, "latency_ms": lat, "created_at": ts,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": out})
}

func (c *ControlExt) HandleWorkspaceAppeals(w http.ResponseWriter, r *http.Request) {
	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	vk, err := c.H.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason required"})
		return
	}
	kr := audit.DefaultKeyring()
	pseudo := audit.Pseudonymize(kr.Keys[kr.ActiveID], vk.Name)
	var id string
	err = c.H.store.Pool().QueryRow(r.Context(), `
		INSERT INTO exception_appeals (key_id, tenant_id, actor_pseudonym, reason)
		VALUES ($1, $2, $3, $4) RETURNING id::text
	`, vk.ID, vk.TenantID, pseudo, body.Reason).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "PENDING"})
}

func (c *ControlExt) HandleListAppeals(w http.ResponseWriter, r *http.Request) {
	rows, err := c.H.store.Pool().Query(r.Context(), `
		SELECT id::text, key_id::text, actor_pseudonym, reason, status, reviewer, decision_note, created_at
		FROM exception_appeals ORDER BY created_at DESC LIMIT 50
	`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, kid, pseudo, reason, status, rev, note string
		var ts any
		if rows.Scan(&id, &kid, &pseudo, &reason, &status, &rev, &note, &ts) == nil {
			out = append(out, map[string]any{
				"id": id, "key_id": kid, "actor_pseudonym": pseudo, "reason": reason,
				"status": status, "reviewer": rev, "decision_note": note, "created_at": ts,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"appeals": out})
}

func (c *ControlExt) HandleDecideAppeal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Approve  bool   `json:"approve"`
		Reviewer string `json:"reviewer"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	status := "REJECTED"
	if body.Approve {
		status = "APPROVED"
	}
	var keyID string
	err := c.H.store.Pool().QueryRow(r.Context(), `
		UPDATE exception_appeals SET status = $2, reviewer = $3, decision_note = $4, updated_at = now()
		WHERE id = $1 RETURNING key_id::text
	`, id, status, body.Reviewer, body.Note).Scan(&keyID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "appeal not found"})
		return
	}
	if body.Approve {
		_, _ = c.H.store.Pool().Exec(r.Context(), `UPDATE virtual_keys SET revoked = false, risk_score = 0 WHERE id = $1`, keyID)
		cache.PublishInvalidation(r.Context(), c.RDB, "key", keyID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": status})
}
