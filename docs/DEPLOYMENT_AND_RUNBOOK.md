# AegisAI — Deployment & Incident Runbook

## 1. Production Deployment (7-Service Topology)
1. Start infrastructure (`postgres`, `redis`, `temporal`):
   `docker compose up -d`
2. Apply migrations (`001`–`003`) as `aegis_migrator`.
3. Launch decoupled planes (`gateway:8090`, `control:8091`, `worker`, `web:3000`):
   `docker compose -f docker-compose.prod.yml up -d --build`
4. Verify readiness:
   - `GET http://localhost:8090/readyz` -> `{"plane":"data","status":"ready"}`
   - `GET http://localhost:8091/healthz` -> `{"plane":"control","status":"ok"}`
   - `GET http://localhost:8090/metrics` -> Prometheus counters

## 2. Key Environment Variables
- `APP_DATABASE_URL` (least-privilege `aegis_app`, never `aegis_migrator` in runtime services)
- `AEGIS_JWT_SECRET` (rotate via secret manager in production; never keep dev default)
- `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_BASE_URL`

## 3. Incident Runbooks
- **Compromised Department / Leak:** Call `POST /api/departments/{dept}/kill-switch` (revokes all keys in `dept` and broadcasts `aegis:invalidate` via Redis Pub/Sub).
- **Redis Outage (`X-Aegis-RateLimit-Mode: degraded-local`):** Gateway automatically switches to per-node local token buckets (`aegis_gateway_ratelimit_degraded_total` increments). Restore Redis; normal distributed enforcement resumes automatically.
- **Forensic Unmask:** Compliance Auditor calls `POST /api/audit/{id}/unmask` with `reason >= 10 chars`; action is permanently recorded as `BREAK_GLASS_UNMASK` in WORM `audit_logs`.
