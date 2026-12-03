# AegisAI — Production Engineering & Product Specification (v2.2)

## 1. Traffic Interception & Network Enforcement (Cơ chế bắt Request)
Để đảm bảo 100% traffic AI của nhân viên đi qua AegisAI (chống Shadow AI):
1. **Egress Firewall Boundary:** Mạng công ty chặn outbound trực tiếp tới `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `chatgpt.com`; chỉ whitelist IP của `aegis-gateway`.
2. **3 Kênh vào chính thức:**
   * **End-User AI Workspace (`/workspace`):** Giao diện Web nội bộ cho nhân viên phổ thông thay thế ChatGPT.
   * **Drop-in `OPENAI_BASE_URL`:** Cho IDE (Cursor, Continue.dev) & App/Agents nội bộ (kèm 1-click setup snippets trên `/workspace`).
   * **Inspection Sidecar (`POST /v1/inspect`):** Cho doanh nghiệp đã có Envoy / Kong / Corporate Proxy gọi sang quét DLP/Injection trước khi forward.

## 2. Mục tiêu & Tiêu chuẩn Production
Biến `AegisAI` thành một **Enterprise Zero-Trust AI Control Plane** tách lớp rõ ràng (`gateway` Data Plane, `control` Control Plane, `worker` Temporal, `web/` React/TS/Tailwind UI, và 3 Logical DB Pools).

---

## 2. Danh sách Use Cases chuẩn Production (UC-01 → UC-10)

| Mã UC | Tên Use Case | Actor chính | Luồng chính & Điều kiện chấp nhận (Acceptance Criteria) |
|---|---|---|---|
| **UC-01** | **Cấp & Thu hồi Virtual API Key** | Platform Admin / SecOps | Tạo key `agw_live_...` gắn `tenant_id`, `department`, `clearance` (1–3), `rpm_limit`, `monthly_budget_usd`. Raw key chỉ hiện **1 lần** trong Modal; DB chỉ lưu SHA-256 hash. Thu hồi (`Revoke`) có hiệu lực ngay lập tức (`401`). |
| **UC-02** | **LLM Proxy + DLP & Injection Guard** | App / AI Agent | `POST /v1/chat/completions` (JSON & SSE Stream). Xác thực key → Check Budget (`402`) & Redis RPM (`429`) → Quét DLP: Secrets/Luhn Card/Injection trả `403 BLOCKED` (+15 Risk Score); Email/SĐT/CCCD bị `REDACT` & cấm cache → Output Stream Scanner → Ghi Hash-Chained Audit (`0% raw secret`). |
| **UC-03** | **Permission-Aware Hybrid RAG** | Employee / AI Agent | Nạp tài liệu gắn `tenant_id`, `department`, `clearance`. Khi `use_rag: true`, Gateway truyền `ActorContext` vào PostgreSQL `FORCE RLS` (`hnsw.iterative_scan`) → chỉ trả `citations` thuộc đúng tenant & `clearance <= user.clearance`; nếu rỗng thì gắn `ungrounded_warning: true`. |
| **UC-04** | **Tool / MCP Firewall phân cấp rủi ro** | AI Agent | `POST /v1/tools/execute`: Tool `READ_LOW` chạy ngay (`200 EXECUTED`); `WRITE_MEDIUM`/`DESTRUCTIVE_HIGH` che PII trong arguments và treo vào Temporal (`202 PENDING_APPROVAL`); tool chưa đăng ký bị chặn (`403 TOOL_DENIED`, +20 Risk Score). |
| **UC-05** | **Phê duyệt Hành động Agent (HITL 72h)** | SecOps Manager | Xem hàng đợi `PENDING` trên UI, kiểm tra `arguments_masked`, bấm **Approve / Reject** kèm `decision_note` bắt buộc → gửi Temporal Signal đánh thức workflow để thực thi hoặc hủy; quá 72h tự động `TIMED_OUT`. |
| **UC-06** | **Quản lý Policy DLP & Tool Registry** | SecOps Manager | Bật/tắt rule, chuyển `BLOCK`/`REDACT`/`AUDIT_ONLY`, tạo thêm Custom Keyword Rule mới trên UI; thay đổi `risk_level` của từng Tool (`READ_LOW` ↔ `DESTRUCTIVE_HIGH`) áp dụng tức thì. |
| **UC-07** | **Truy vết End-to-End & Điều tra sự cố** | SecOps / CISO | Lọc `audit_logs` theo Action/Tenant/`trace_id`, mở Drawer xem chi tiết `masked_snippet`, `rules_triggered`, `citations`, `entry_hash`, `cost_usd`, `latency_ms`. |
| **UC-08** | **Xác minh Hash Chain & Xuất Kiểm toán** | Compliance Auditor | Bấm **Verify Hash Chain Now** (`POST /admin/api/audit-verify`) kiểm tra toàn bộ chuỗi SHA-256 từ `GENESIS`; phát hiện ngay ID dòng bị sửa lén nếu có; xuất file Compliance JSON (`GET /admin/api/audit-export`). |
| **UC-09** | **Mô phỏng phân quyền RAG (Simulator)** | SecOps Manager | Trên RAG Studio UI, chọn đóng vai một Virtual Key bất kỳ (vd: *Junior Sales C1* vs *HR Director C3*) và gõ câu hỏi thử để xác minh trực quan RLS lọc tài liệu trước khi chạy Production. |
| **UC-10** | **Circuit Breaker & Provider Failover** | System / Reliability | Primary LLM lỗi `429`/`5xx` 3 lần liên tiếp → Circuit Breaker chuyển `OPEN` trong 15s → tự động chuyển hướng sang Fallback Provider (`X-Gateway-Provider: fallback`) để không rớt request. |
| **UC-11** | **Indirect Prompt Injection Guard (RAG)** | System / Security | Quét DLP & Prompt Injection trên **cả các đoạn RAG chunk lấy từ DB** trước khi ghép vào prompt gửi LLM, ngăn chặn tấn công gián tiếp giấu trong tài liệu. |
| **UC-12** | **Admin Audit & Emergency Kill-Switch** | CISO / SecOps Manager | Mọi thao tác của Admin (đổi policy, cấp/khóa key, duyệt tool) đều ghi vào `audit_logs` Hash Chain. Nút **Freeze Department/Tenant** khóa tức thì toàn bộ key của đơn vị gặp sự cố. |
| **UC-13** | **Hồ sơ Nhân viên, Severity & Auto-Quarantine** | CEO / SecOps Manager | Gắn `actor_email`, `actor_name`, `department`, `provider`, `activity_type`, và `severity` (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) cho mọi sự kiện. UI hiển thị hồ sơ từng nhân viên (*dùng AI nào, làm gì, lộ gì, đã chặn chưa*); tự động khóa key (`SUSPENDED`) khi `risk_score >= 50`, kèm quy trình **Appeal / Unblock** có lý do bắt buộc. |
| **UC-14** | **End-User AI Workspace & Bulk Employee Import** | Employee / IT Admin | Nhân viên mở `/workspace` để chat AI & hỏi tài liệu RAG (kèm `citations`), nhận giải thích thân thiện khi bị DLP chặn, và gửi yêu cầu **Appeal** khi bị tạm khóa. IT Admin import hàng loạt nhân viên qua JSON/CSV và khóa tức thì khi nhân viên nghỉ việc. |
| **UC-15** | **Employee Privacy & Works Council Mode** | Employee / DPO | Prompt sạch (`ALLOWED`/`CACHE_HIT`) **không lưu `masked_snippet`** (`""`). Danh tính nhân viên trên Audit Log mặc định **ẩn danh (`actor_pseudonym`)**; muốn xem email thật khi điều tra `CRITICAL` phải dùng **Break-Glass Reveal** (ghi nhận vào Hash Chain) và tự động xóa snippet sau Retention TTL (`30d`). |

---

## 3. Yêu cầu Bảo mật & Tuân thủ Cấp Doanh nghiệp (CISO Audit `SEC-01` → `SEC-06`)

* **`SEC-01` (True WORM Audit + HMAC):** Thu hồi `UPDATE, DELETE` trên `audit_logs` khỏi `aegis_app` (chỉ `SELECT, INSERT`); mỗi `entry_hash` được ký bằng `HMAC-SHA256(server_secret, ...)`.
* **`SEC-02` (Admin RBAC & Separation of Duties):** Tách 4 role (`super_admin`, `secops_manager`, `dept_manager`, `auditor`). Cấm tự duyệt tool (`reviewer != actor_name`).
* **`SEC-03` (Clearance-Scoped Cache + TTL):** `response_cache` bắt buộc key theo `(tenant_id, department, clearance, model, prompt_hash)` + `expires_at` TTL; bypass khi `use_rag=true` hoặc có PII.
* **`SEC-04` (Residency-Pinned Failover):** `tenants` có `allowed_regions`; Circuit Breaker không được failover sang provider ngoài vùng cho phép.
* **`SEC-05` (Normalized DLP + Holdback SSE):** Chuẩn hóa Unicode & giải mã Base64/URL trước khi quét DLP/Injection; SSE dùng holdback buffer trước khi flush.
* **`SEC-06` (Key Expiry, Appeal & Alerting):** `virtual_keys` có `expires_at` & trạng thái `SUSPENDED`; hỗ trợ `POST /admin/api/keys/{id}/appeal` (reset risk score + mở khóa có lý do) và **Alert Webhook** cho sự cố `CRITICAL` / `80%` budget.
* **`SEC-07` (Employee Privacy-by-Design):** `ALLOWED`/`CACHE_HIT` lưu `masked_snippet = ''` (0% nội dung chat sạch); `audit_logs` lưu `actor_pseudonym` mặc định, chỉ mở danh tính thật qua **Break-Glass** có ghi log + Retention TTL (`snippet_expires_at`).

---

## 4. Kiến trúc Tách Lớp, SRE & Degraded Mode
* **3 Go Services độc lập:** `cmd/gateway` (`:8090` Data Plane), `cmd/control` (`:8091` Control Plane + Admin JWT RBAC), `cmd/worker` (Temporal gRPC Worker).
* **3 Logical DB Pools:** `CORE_DB_URL`, `RAG_DB_URL`, `AUDIT_DB_URL` + `hmac_key_id` cho phép xoay vòng secret mà không gãy `VerifyChain()`.
* **Degraded Mode Matrix:** Redis sập → chuyển sang In-Memory Token Bucket cục bộ; Temporal sập → Chat/RAG vẫn chạy bình thường; Primary LLM sập → Residency-pinned Fallback.
* **Observability & Helpdesk:** `/healthz`, `/readyz`, `/metrics` (Prometheus), phân rã latency (`dlp_ms`, `rag_ms`, `llm_ms`), và mã lỗi Self-Service (`KEY_EXPIRED`, `KEY_SUSPENDED_RISK`, `DEPT_FROZEN`, `BUDGET_EXHAUSTED`).

---

## 4. Kiến trúc Frontend Production (`web/` — React + TypeScript + Vite + Tailwind)
Thay thế `ui.html` đơn giản bằng một ứng dụng SPA chuyên nghiệp (build ra `internal/admin/dist/` và embed vào Go binary), gồm **6 Màn hình chức năng**:
* **#1 Command Center (`/`):** KPIs tổng quan, biểu đồ lưu lượng/threats, nút **Verify Hash Chain Now**, cảnh báo `CRITICAL`.
* **#2 People & Org Spend (`/people`):** Danh sách nhân viên & phòng ban (*dùng AI nào, làm gì, lộ gì, severity, risk score, chi phí Chargeback CSV, nút Suspend / Unblock Appeal*).
* **#3 Trace & Audit Explorer (`/audit`):** Lọc theo `severity`, `department`, `actor_email`, `action`; Drawer xem `trace_id`, `citations`, `masked_snippet`, `entry_hash`; Export CSV/JSON.
* **#4 Agent Tool Approvals (`/approvals`):** Hàng đợi Temporal HITL 72h (`Pending` vs `History`), Modal Approve/Reject có `decision_note` bắt buộc.
* **#5 RAG & Security Studio (`/rag`):** Quản lý tài liệu, Ingest theo `department` + `clearance`, và **RAG Permission Simulator**.
* **#6 Governance (`/governance`):** DLP Policies (tạo Custom Rule mới), Tool Registry, Virtual Keys (Expiry + Revoke), Alert Webhooks & Emergency Dept Kill-Switch.

---

## 3. Backend Production Hardening (`internal/`)
* **SSE Streaming + Sliding-Window Output Scanner:** Hỗ trợ `stream: true` trên `/v1/chat/completions`, vừa stream token vừa quét rò rỉ secret cắt ngang chunk.
* **Bổ sung Admin APIs cho Control Plane:**
  * `POST /admin/api/audit-verify`: Chạy `VerifyChain()` trực tiếp và trả chi tiết số dòng đã kiểm chứng.
  * `POST /admin/api/policies`: Thêm Custom DLP Rule mới từ UI.
  * `PUT /admin/api/tools/{name}`: Cập nhật `risk_level` & `enabled` cho Tool Firewall.
  * `GET /admin/api/documents`: Liệt kê metadata tài liệu RAG (`id`, `tenant_id`, `title`, `department`, `clearance`).
  * `POST /admin/api/rag/simulate`: Cho phép SecOps chạy thử Permission-Aware RAG từ UI.
  * `PATCH /admin/api/keys/{id}`: Revoke/Restore Virtual Key.
* **Middleware chuẩn Production:** Request ID/Trace ID propagation, Panic recovery, Security headers (`X-Content-Type-Options`, `X-Frame-Options`).

---

## 4. Bộ 5 Dataflow riêng biệt (Mỗi Workflow/Feature 1 Archify SVG + Interactive Stepper)
Thay vì 1 flow chung, `docs/dataflow.html` và `docs/flows/*.svg` tách thành **5 luồng độc lập** được validate 9/9 checks bằng `archify`:
1. **`flow-1-gateway-dlp.svg`:** LLM Gateway, Redis Lua Rate Limit, DLP/Luhn/Injection, Cache & Circuit Breaker.
2. **`flow-2-permission-rag.svg`:** Permission-Aware Hybrid RAG (Actor Claims → Embedder → `WithActorTx` `set_config` → BM25 + `pgvector` `iterative_scan` + RRF → Citations).
3. **`flow-3-tool-hitl.svg`:** Agent Tool Firewall & Temporal 72h Human-in-the-Loop (`READ_LOW` vs `DESTRUCTIVE_HIGH` → Temporal Sleep → Signal Approve/Reject/Timeout).
4. **`flow-4-audit-chain.svg`:** Tamper-Evident Hash Chain (`pg_advisory_xact_lock` → `prev_hash` → SHA-256 `entry_hash` → `VerifyChain()`).
5. **`flow-5-key-lifecycle.svg`:** Virtual Key Lifecycle, Monthly Budget Charging & Automated Risk Scoring.

---

## 5. Kế hoạch thực thi & Kiểm chứng
1. **Pha A — Backend API Hardening & Streaming:** Bổ sung SSE streaming + 6 Admin CRUD/Verify/Simulate endpoints + viết test TDD cho các endpoint mới.
2. **Pha B — Production UI (`web/` React + TypeScript + Tailwind):** Xây dựng đủ 5 màn hình + build static embed vào Go binary.
3. **Pha C — 5 Archify Dataflows & Docs:** Sinh & validate 5 Archify SVGs + cập nhật `docs/dataflow.html` & `docs/system-design.html`.
4. **Pha D — Verification Gate:** Chạy `go test -v ./...`, kiểm tra UI thực tế trên `http://localhost:8090` bằng `browser` subagent (0 console errors, test bấm duyệt Tool, test RAG Simulator, test Verify Hash Chain).
