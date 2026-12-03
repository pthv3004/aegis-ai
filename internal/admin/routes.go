package admin

import (
	"net/http"

	"aegis-ai/internal/auth"
)

func (c *ControlExt) RegisterRoutes(mux *http.ServeMux, fallbackAdminToken string) {
	sec := auth.RequireRole(c.JWTSecret, fallbackAdminToken)
	secOps := auth.RequireRole(c.JWTSecret, fallbackAdminToken, "secops_manager")
	auditor := auth.RequireRole(c.JWTSecret, fallbackAdminToken, "auditor", "secops_manager")
	finOps := auth.RequireRole(c.JWTSecret, fallbackAdminToken, "dept_manager", "secops_manager", "auditor")
	deptMgr := auth.RequireRole(c.JWTSecret, fallbackAdminToken, "dept_manager", "secops_manager")

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "plane": "control"})
	})
	mux.HandleFunc("POST /api/auth/login", c.HandleLogin)

	// RBAC-protected Control Plane routes
	mux.HandleFunc("GET /api/overview", sec(c.H.handleOverview))
	mux.HandleFunc("GET /api/audit-logs", auditor(c.H.handleAuditLogs))
	mux.HandleFunc("GET /api/audit-export", auditor(c.H.handleAuditExport))
	mux.HandleFunc("POST /api/audit/{id}/unmask", auditor(c.HandleBreakGlassUnmask))

	mux.HandleFunc("GET /api/approvals", secOps(c.H.handleListApprovals))
	mux.HandleFunc("POST /api/approvals/{id}/decide", secOps(c.HandleDecideApprovalSoD))

	mux.HandleFunc("GET /api/policies", secOps(c.H.handleListPolicies))
	mux.HandleFunc("PUT /api/policies/{id}", secOps(c.H.handleUpdatePolicy))

	mux.HandleFunc("GET /api/keys", deptMgr(c.H.handleListKeys))
	mux.HandleFunc("POST /api/keys", deptMgr(c.H.handleCreateKey))
	mux.HandleFunc("POST /api/keys/bulk-import", secOps(c.HandleBulkImportKeys))
	mux.HandleFunc("POST /api/departments/{dept}/kill-switch", secOps(c.HandleKillSwitchDept))

	mux.HandleFunc("GET /api/tenants", sec(c.H.handleListTenants))
	mux.HandleFunc("POST /api/tenants", sec(c.H.handleCreateTenant))

	mux.HandleFunc("POST /api/rag/ingest", secOps(c.H.handleIngestDoc))
	mux.HandleFunc("POST /api/rag/simulate", secOps(c.HandleRAGSimulate))

	mux.HandleFunc("GET /api/finops/chargeback.csv", finOps(c.HandleChargebackCSV))
	mux.HandleFunc("GET /api/webhooks", secOps(c.HandleWebhooks))
	mux.HandleFunc("POST /api/webhooks", secOps(c.HandleWebhooks))

	mux.HandleFunc("GET /api/appeals", secOps(c.HandleListAppeals))
	mux.HandleFunc("POST /api/appeals/{id}/decide", secOps(c.HandleDecideAppeal))

	// End-User Self-Service Portal (/workspace/api/*)
	mux.HandleFunc("GET /workspace/api/me", c.HandleWorkspaceMe)
	mux.HandleFunc("GET /workspace/api/requests", c.HandleWorkspaceRequests)
	mux.HandleFunc("POST /workspace/api/appeals", c.HandleWorkspaceAppeals)
}
