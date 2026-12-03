# AegisAI — Security & Compliance Mapping

| Control Area | Implementation in AegisAI | Compliance Alignment |
| :--- | :--- | :--- |
| **Immutable Audit Trail** | PostgreSQL `REVOKE UPDATE, DELETE ON audit_logs FROM aegis_app` + HMAC-SHA256 hash chain with rotatable `hmac_key_id` | SOC 2 CC7.2, ISO 27001 A.8.15 |
| **Data Minimization (SEC-07)** | `ALLOWED` and `CACHE_HIT` logs strip `masked_snippet`; actor emails are HMAC-pseudonymized; 30-day snippet expiry | GDPR Art. 5(1)(c), HIPAA Minimum Necessary |
| **Multi-Tenant & Clearance Isolation** | Non-superuser `aegis_app` + `FORCE ROW LEVEL SECURITY` scoped by `WithActorTx` (`tenant_id`, `departments`, `clearance`) | SOC 2 CC6.1, ISO 27001 A.8.3 |
| **Separation of Duties (SoD)** | `POST /api/approvals/{id}/decide` rejects `reviewer == actor_name` with `403 sod_violation` | SOC 2 CC6.2, PCI-DSS 6.4 |
| **Break-Glass Accountability** | `POST /api/audit/{id}/unmask` restricted to `auditor`/`super_admin`, requires `reason >= 10 chars`, self-logged to WORM `audit_logs` | ISO 27001 A.8.15, HIPAA §164.312(b) |
| **Data Residency & ZDR** | `providers.Router` filters eligible providers by `AllowedRegions` and `RequireZDR` before circuit-breaker failover | GDPR Chapter V, Enterprise ZDR |
