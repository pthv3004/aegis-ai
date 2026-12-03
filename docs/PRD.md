# Product Requirements Document (PRD) — AegisAI v2.0

## 1. Bối cảnh Thị trường & Định vị Sản phẩm (Competitive Benchmarking)
Qua khảo sát 3 giải pháp dẫn đầu hiện nay:
* **LiteLLM:** Mạnh về routing 100+ models & Virtual Keys (Python), nhưng thiếu Governance UI hoàn chỉnh, thiếu Permission-Aware RAG và Tool HITL.
* **Portkey:** Mạnh về Guardrails & Prompt Ops, nhưng các tính năng quản trị sâu nằm ở SaaS Control Plane (khó đáp ứng doanh nghiệp yêu cầu air-gapped/on-premise).
* **Kong AI Gateway:** Hiệu năng cao, nhưng AI Guardrails & Token Cost Limits bị khóa sau paywall Enterprise.

**Định vị của AegisAI:** Self-hosted Go Data Plane hiệu năng cao + Control Plane & End-User Workspace hoàn chỉnh chạy on-premise/VPC + Permission-Aware RAG (`FORCE RLS`) + Durable 72h Tool/MCP Firewall (`Temporal`) + Privacy-by-Design (`GDPR / Works Council`).

---

## 2. 8 Nhóm Đối tượng Sử dụng (Stakeholders & Personas)
1. **End-User (Nhân viên Sales, HR, Kế toán, Dev):** Cần dùng AI Workspace (`/workspace`) & IDE/SDK (`OPENAI_BASE_URL`) để làm việc nhanh hơn mà không sợ vô tình làm lộ bí mật công ty.
2. **CISO / SecOps Manager:** Cần chặn Shadow AI, DLP (PII/Secrets/Base64/NFKC), Prompt Injection (Direct & Indirect RAG), kiểm soát Tool Agent, và điều tra sự cố.
3. **DPO / Pháp chế / Công đoàn (Works Council):** Yêu cầu **Zero-Content Logging** cho prompt sạch, ẩn danh nhân viên (`actor_pseudonym`), Break-Glass có kiểm toán, Retention TTL (`30d`), ZDR & Data Residency.
4. **CEO / Trưởng phòng ban:** Cần thấy xu hướng sử dụng AI theo phòng ban, mức độ rủi ro tổng quan, và trạng thái xử lý sự cố (ngôn ngữ phi kỹ thuật).
5. **CFO / FinOps:** Cần giới hạn ngân sách cứng theo phòng ban/key, cảnh báo ngưỡng 80%/100%, và xuất **Department Chargeback CSV**.
6. **Compliance Auditor (SOC2 / ISO 27001 / EU AI Act):** Cần WORM Audit (`REVOKE UPDATE, DELETE`), HMAC Hash Chain (`hmac_key_id`), AI-SPM Asset Inventory, và xuất báo cáo kiểm toán.
7. **IT Admin / IAM (Okta / Entra ID):** Cần **OIDC SSO**, **SCIM 2.0** (Joiner-Mover-Leaver tự động khóa khi nghỉ việc), và Bulk CSV Import.
8. **SRE / Platform Ops:** Cần kiến trúc tách Data Plane khỏi Control Plane/Worker, Degraded Mode khi Redis/Temporal sập, `/healthz`, `/readyz`, `/metrics` (Prometheus).

---

## 3. Yêu cầu Chức năng (Functional Requirements — FR-01 → FR-18)

| Mã | Nhóm | Yêu cầu chi tiết |
|---|---|---|
| **FR-01** | **Traffic Capture** | Hỗ trợ 3 kênh: End-User `/workspace`, Drop-in `OPENAI_BASE_URL` (JSON + SSE), và `POST /v1/inspect` sidecar cho Envoy/Corporate Proxy; tài liệu Egress Firewall chặn `api.openai.com` trực tiếp. |
| **FR-02** | **IAM & Lifecycle** | Virtual Keys (SHA-256 + `expires_at`), Admin JWT RBAC (4 roles: `super_admin`, `secops_manager`, `dept_manager`, `auditor`), **SCIM 2.0 `/scim/v2/Users`** & Bulk CSV Import. |
| **FR-03** | **DLP & Anti-Evasion** | Quét Secrets (`sk-`, `AKIA`, `ghp_`, PEM), Luhn Credit Card, Email, SĐT, CCCD/SSN, Custom Keywords; chuẩn hóa **Unicode NFKC + Base64/URL decode** (giới hạn `256KB`). |
| **FR-04** | **Prompt Injection** | Chặn cả Direct Prompt Injection và **Indirect Prompt Injection** ẩn trong tài liệu RAG. |
| **FR-05** | **SSE Output Guard** | Holdback Buffer quét token đầu ra trên SSE stream trước khi flush; ngắt stream (`TERMINATED_DLP`) nếu phát hiện lộ secret. |
| **FR-06** | **Permission-Aware RAG** | Hybrid Search (`pgvector 0.8` `iterative_scan` + ParadeDB BM25 + RRF) khóa bằng PostgreSQL `FORCE RLS` theo `tenant_id`, `department`, `clearance`; trả kèm `citations` & `ungrounded_warning`. |
| **FR-07** | **Clearance Cache** | `response_cache` key theo `(tenant_id, department, clearance, model, prompt_hash)` + `expires_at` TTL; bypass khi `use_rag=true` hoặc có PII. |
| **FR-08** | **Tool / MCP Firewall** | Phân cấp `READ_LOW` (chạy ngay), `WRITE_MEDIUM` / `DESTRUCTIVE_HIGH` (treo vào Temporal 72h HITL); cấm tự duyệt (`reviewer != actor`, SoD). |
| **FR-09** | **ZDR & Residency** | Tenant cấu hình `allowed_regions` & `require_zdr`; Circuit Breaker chỉ failover sang provider đạt chuẩn vùng & ZDR, nếu không trả `503`. |
| **FR-10** | **Budget & FinOps** | Redis Lua Sliding-Window RPM + **Local In-Memory Fallback** khi Redis chết; Hard USD cap + cảnh báo 80%/100% + Department Chargeback CSV. |
| **FR-11** | **Auto-Quarantine & Appeal** | Cộng `risk_score` theo mức `Severity`; tự động khóa (`SUSPENDED`) khi `risk_score >= 50`; nhân viên gửi **Appeal** trên `/workspace` để SecOps duyệt mở khóa. |
| **FR-12** | **Employee Privacy** | Prompt sạch lưu `masked_snippet = ''`; danh tính ẩn danh `actor_pseudonym`; **Break-Glass Reveal** bắt buộc lý do & ghi vào Hash Chain; Retention TTL `30d`. |
| **FR-13** | **WORM Audit & SIEM** | `REVOKE UPDATE, DELETE` trên `audit_logs` cho `aegis_app`; `HMAC-SHA256` kèm `hmac_key_id`; ghi cả thao tác Admin; hỗ trợ **SIEM Webhook Export**. |
| **FR-14** | **AI-SPM & Prompts** | Kho kiểm kê Models/Providers/Tools/RAG Docs + **Prompt Templates** chuẩn hóa theo phòng ban. |
| **FR-15** | **Control Plane UI (7 Screens)** | End-User `/workspace` + 6 màn hình quản trị (`Overview`, `People & Chargeback`, `Audit & SIEM`, `Tool Approvals`, `RAG Studio`, `Governance & AI-SPM`). |

---

## 4. Yêu cầu Phi chức năng (Non-Functional Requirements — NFR)
* **Latency:** Overhead của Gateway (Auth + Redis RL + DLP) `p95 < 15ms` (không tính thời gian LLM upstream).
* **Availability & Blast Radius:** Sập Temporal không làm gián đoạn Chat/RAG; sập Redis tự chuyển Local Token Bucket; sập Primary LLM tự failover đúng Residency.
* **Security & Privacy:** 0% raw secret trong `audit_logs`; 0% cross-tenant/cross-clearance leak; 100% Audit chain tamper-evident.
