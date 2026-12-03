# Master Phased Implementation Plan — AegisAI v2.2 (Production-Grade)

Thực hiện tuần tự **6 Phases** theo [`unified-engineering-workflow.md`](file:///e:/Projects/system-design-lab/_standards/workflows/unified-engineering-workflow.md): mỗi Phase đều có **TDD (`RED → GREEN → REFACTOR`)** và **Verification Gate** trước khi chuyển sang Phase tiếp theo. Tuyệt đối không mock các thành phần lõi (Gateway dùng real provider adapters + Ollama local; RAG dùng real neural embeddings + chunking).

---

## Phase 1: Foundation, WORM Audit & Core Security/Cache Primitives
* **Mục tiêu:** Khóa `SEC-01`..`SEC-07` ở tầng DB và xây dựng các thư viện bảo mật/hiệu năng dùng chung.
* **Deliverables:**
  1. `migrations/003_production_hardening.sql`:
     - `REVOKE UPDATE, DELETE ON audit_logs FROM aegis_app` (`SEC-01` WORM thật).
     - Bảng mới: `admin_users` (4 roles), `providers` (region, is_zdr, endpoint, priority), `exception_appeals`, `alert_webhooks`.
     - Mở rộng cột: `actor_email`, `actor_name`, `actor_pseudonym`, `expires_at`, `suspended` (`virtual_keys`); `severity`, `activity_type`, `provider`, `hmac_key_id`, `snippet_expires_at` (`audit_logs`); `allowed_regions`, `require_zdr` (`tenants`); `department`, `clearance`, `expires_at` (`response_cache`).
  2. `internal/audit`: HMAC-SHA256 + `hmac_key_id` rotation + Zero-Content `ALLOWED` + Buffered Batch Writer + Sync `BLOCKED` write.
  3. `internal/security`: Unicode NFKC + selective Base64/URL decode (`<= 256KB`) + `Severity` + Holdback SSE Output Scanner.
  4. `internal/ratelimit`: Redis Lua Sliding Window + In-Memory Token Bucket Degraded Fallback.
  5. `internal/cache`: L1 In-Memory Key/Policy Cache + Redis Pub/Sub Invalidation.
* **Verification Gate:** TDD tests cho WORM `REVOKE`, HMAC key rotation, Base64/NFKC DLP evasion, Holdback SSE, Redis outage fallback, Redis Pub/Sub invalidation.

## Phase 2: Production AI Gateway (`cmd/gateway` `:8090`) & Real Provider Adapters
* **Mục tiêu:** Xây dựng Data Plane đạt chuẩn hiệu năng và tương thích Production thật (không dùng fake simulator ở lõi).
* **Deliverables:**
  1. `internal/providers`: `ProviderAdapter` interface hỗ trợ **OpenAI, Google Gemini, Anthropic, và Ollama Local**, kèm Residency & ZDR-aware Circuit Breaker.
  2. `cmd/gateway` (`:8090`): Guardrail Hook Chain (`PreHook` → `Cache` → `Upstream` → `PostHook`), `/v1/chat/completions` (JSON + Real SSE Streaming + token counting), `/v1/inspect` (Sidecar API cho Envoy/Corporate Proxy), `/healthz`, `/readyz`, `/metrics` (Prometheus).
* **Verification Gate:** Tests cho Real SSE Holdback Redaction, Residency/ZDR Failover, Clearance-Scoped Cache Isolation, `/v1/inspect`, và benchmark latency overhead (`p95 < 15ms`).

## Phase 3: Production Permission-Aware RAG Engine (`internal/rag`)
* **Mục tiêu:** Xây dựng hệ thống RAG thật từ khâu Chunking → Neural Embedding → Hybrid Search (RLS) → Indirect Injection Guard.
* **Deliverables:**
  1. Real Neural Embedder (`Ollama` / `OpenAI` embeddings) + Sentence/Paragraph Chunker với overlap (chạy ngoài DB transaction).
  2. Permission-Aware Hybrid Search (`FORCE RLS` + `hnsw.iterative_scan = strict_order` + ParadeDB BM25 + RRF).
  3. **Indirect Prompt Injection Guard** quét mọi RAG chunk trước khi ghép vào prompt LLM + `citations` & `ungrounded_warning`.
* **Verification Gate:** Tests chứng minh 0% cross-tenant/cross-clearance leak, 99:1 HNSW recall, và chặn thành công Indirect Prompt Injection giấu trong tài liệu RAG.

## Phase 4: Tool Firewall, Temporal 72h HITL & Control Plane (`cmd/control :8091` + `cmd/worker`)
* **Mục tiêu:** Tách Control Plane & Durable Worker, hoàn thiện mọi API quản trị & nhân viên.
* **Deliverables:**
  1. `cmd/worker`: Temporal `ToolApprovalWorkflow` (72h HITL) + Alert Webhook Dispatcher + Retention TTL Cleaner.
  2. `cmd/control` (`:8091`): Admin JWT RBAC (4 roles + SoD `reviewer != actor`), Break-Glass Unmask (ghi vào Hash Chain), Bulk CSV Import/Offboard, Dept Kill-Switch (Redis Pub/Sub), Chargeback CSV, RAG Simulator, End-User `/workspace/api/*` + Appeal Unblock.
* **Verification Gate:** Integration tests cho `SoD`, `Break-Glass Audit`, `Bulk Import/Offboard`, `Dept Kill-Switch`, `Auto-Quarantine & Appeal`.

## Phase 5: Production Web UI (`web/` — React + TypeScript + Vite + Tailwind) & Prod Packaging
* **Mục tiêu:** Giao diện chuẩn doanh nghiệp tách biệt khỏi Go binary + đóng gói container production hoàn chỉnh.
* **Deliverables:**
  1. `web/` SPA (End-User `/workspace` + 5 màn hình Control Plane) + Nginx reverse-proxy (`/v1/*` → `:8090`, `/admin/api/*` & `/workspace/api/*` → `:8091`).
  2. Multi-stage `Dockerfile` cho `gateway`, `control`, `worker`, `web` + `docker-compose.prod.yml`.
* **Verification Gate:** `tsc` + `npm run build` 0 errors + `browser` subagent test trực tiếp từng màn hình trên trình duyệt thật.

## Phase 6: 4 Core Archify Dataflows & Enterprise Documentation Suite
* **Mục tiêu:** Hoàn thiện đủ tài liệu kiến trúc, vận hành, hướng dẫn sử dụng, giới hạn kỹ thuật và điều khoản pháp lý để bàn giao/bán cho doanh nghiệp.
* **Deliverables:**
  1. **4 sơ đồ Dataflow Archify riêng biệt** (validate 9/9 checks): `flow-gateway-dlp.svg`, `flow-permission-rag.svg`, `flow-tool-hitl.svg`, `flow-audit-privacy.svg` + `docs/dataflow.html`, `docs/system-design.html`, `docs/hoc-tu-dau.md`.
  2. **`docs/USER_GUIDE.md`:** Hướng dẫn sử dụng cho Nhân viên, Developer/IDE, và SecOps Manager.
  3. **`docs/DEPLOYMENT_AND_RUNBOOK.md`:** Cấu hình Egress Firewall chặn Shadow AI, Sidecar `/v1/inspect`, xoay vòng `HMAC_SECRET`, Backup/DR & Degraded Mode Runbook.
  4. **`docs/LIMITATIONS_AND_TRADEOFFS.md`:** Ưu điểm, nhược điểm, giới hạn thực tế của v1.0 & Roadmap v1.1.
  5. **`docs/SECURITY_AND_COMPLIANCE.md`:** Đối chiếu OWASP LLM Top 10, GDPR Art. 5, Shared Responsibility Model, Điều khoản DPA & SLA mẫu.
* **Verification Gate:** `archify validate` 0 errors cho cả 4 flows + full regression test suite.
