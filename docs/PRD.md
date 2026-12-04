# Product Requirements Document (PRD) — AegisAI v2.1

**Tác giả:** Senior Business Analyst & Enterprise Product Lead  
**Phạm vi tài liệu:** Đặc tả yêu cầu nghiệp vụ, đối tượng sử dụng, luồng chức năng chi tiết (Actor / Pre-condition / Main Flow / Exception Flow / Acceptance Criteria) và yêu cầu phi chức năng cho nền tảng **AegisAI — Enterprise Zero-Trust AI Control Plane**.

---

## 1. Bối cảnh nghiệp vụ & Định vị sản phẩm

### 1.1 Vấn đề thực tế tại doanh nghiệp
Doanh nghiệp (từ quy mô SME đến tập đoàn đa phòng ban) đang đối mặt với khoảng trống quản trị khi triển khai Generative AI:
1. **Rò rỉ tài sản trí tuệ & PII (Shadow AI):** Nhân viên sao chép mã nguồn, API key, dữ liệu khách hàng vào các công cụ AI công cộng; kẻ xấu có thể dùng kỹ thuật né bộ lọc (Unicode Fullwidth, Base64, URL encoding).
2. **Rò rỉ dữ liệu nội bộ qua RAG:** Khi nhiều phòng ban (HR, Finance, Sales, Engineering) dùng chung một kho tri thức vector, việc lọc quyền ở tầng ứng dụng rất dễ sai sót dẫn tới nhân viên cấp thấp đọc được tài liệu mật.
3. **Rủi ro từ AI Agent tự hành:** Agent có khả năng gọi công cụ bên ngoài (gửi email, xóa bản ghi, gọi webhook) nếu không có cơ chế kiểm duyệt con người (Human-in-the-Loop) và phân tách quyền hạn (Separation of Duties).
4. **Áp lực tuân thủ (SOC 2, ISO 27001, GDPR):** Tổ chức cần bằng chứng kiểm toán bất biến (WORM) nhưng đồng thời không được lưu giữ nội dung hội thoại sạch của nhân viên.

### 1.2 Đối chiếu thị trường (Competitive Positioning)
- **LiteLLM:** Mạnh về routing model, nhưng thiếu Database-enforced RLS cho RAG và thiếu Temporal Durable HITL cho Tool Firewall.
- **Portkey:** Mạnh về guardrails, nhưng Control Plane quản trị chuyên sâu phụ thuộc SaaS đám mây, khó đáp ứng yêu cầu self-hosted/VPC.
- **Kong AI Gateway:** Hiệu năng cao, nhưng các tính năng AI guardrails và kiểm soát chi phí sâu nằm ở gói Enterprise trả phí.
- **Định vị AegisAI:** Nền tảng **Self-Hosted Zero-Trust AI Control Plane** viết bằng Go, tách biệt Data Plane hiệu năng cao khỏi Control Plane & Temporal Worker, tích hợp sẵn Permission-Aware RAG (`FORCE RLS`), Streaming DLP Holdback, và WORM Audit.

---

## 2. Đối tượng sử dụng (Stakeholders & Personas)

| Persona | Mục tiêu công việc | Kênh tương tác chính |
| :--- | :--- | :--- |
| **P1. End-User (Non-Tech: HR, Sales, Finance)** | Dùng AI an toàn qua giao diện web không cần biết code; biết mình còn bao nhiêu ngân sách; có thể gửi khiếu nại nếu bị chặn nhầm | Web SPA `/workspace` (`:3000`) |
| **P2. Developer / AI Agent Builder** | Gắn OpenAI SDK/IDE vào AI Gateway mà không phải sửa logic ứng dụng; kiểm tra trước văn bản qua `/v1/inspect` | Gateway API `:8090/v1/*` |
| **P3. SecOps Manager** | Bật/tắt luật DLP theo thời gian thực, duyệt các lệnh Tool HITL rủi ro cao, xử lý đơn khiếu nại mở khóa, bấm Kill-Switch khi lộ key | Control Plane UI & `:8091/api/*` |
| **P4. Department / FinOps Manager** | Cấp Virtual Key cho nhân viên theo phòng ban/Clearance, kiểm soát ngân sách USD và xuất báo cáo Chargeback CSV | Tab `IAM & FinOps` |
| **P5. Compliance Auditor / DPO** | Kiểm tra tính toàn vẹn chuỗi Hash WORM, xuất báo cáo JSON, thực hiện Break-Glass Unmask khi có sự cố | Tab `WORM Audit` |
| **P6. SRE / Platform Ops** | Triển khai độc lập Data/Control/Worker planes, theo dõi `/readyz`, `/metrics` Prometheus, đảm bảo hệ thống sống sót khi Redis/LLM lỗi | Docker Compose / K8s / `:8090/metrics` |

---

## 3. Yêu cầu Chức năng Chi tiết (Functional Requirements)

### Nhóm A: Data Plane — Traffic Capture, DLP & Resilience

#### `FR-01`: Multi-Channel AI Traffic Capture (JSON, SSE & DLP Inspection)
- **Actor:** P1 (End-User), P2 (Developer).
- **Pre-condition:** Người dùng sở hữu Virtual Key hợp lệ (`agw_...`), chưa bị thu hồi và chưa vượt ngân sách tháng.
- **Main Flow:**
  1. Client gửi `POST /v1/chat/completions` (hỗ trợ `stream: false` hoặc `stream: true`) hoặc `POST /v1/inspect`.
  2. Gateway xác thực key bằng SHA-256 hash, kiểm tra danh sách model được phép và số dư ngân sách.
  3. Gateway nạp DLP policies từ L1 Cache (hoặc DB nếu cache miss) và quét toàn bộ tin nhắn đầu vào.
  4. Chuyển tiếp tới provider hợp lệ và trả kết quả về client.
- **Exception Flow:** Thiếu/sai key → `401`; model không thuộc allowlist → `403 model_not_allowed`; hết ngân sách → `402 budget_exceeded` + ghi audit `BUDGET_EXCEEDED`.
- **Acceptance Criteria:** Hỗ trợ drop-in thay thế `OPENAI_BASE_URL`; mọi request đều có `X-Trace-ID`.

#### `FR-02`: Anti-Evasion Input DLP & Prompt Injection Detection
- **Actor:** Data Plane Gateway (`internal/security/dlp.go`).
- **Main Flow:**
  1. Giới hạn kích thước quét tối đa `256 KB` để chống ReDoS/OOM.
  2. Chuẩn hóa Unicode theo chuẩn **NFKC** (vô hiệu hóa ký tự Fullwidth/Homoglyph).
  3. Giải mã có chọn lọc URL-encoding và Base64 (`len >= 24`, chia hết cho 4, ký tự in được).
  4. Quét Secrets (`sk-...`, `AKIA...`, `ghp_...`, Private Key PEM), Credit Card (kiểm tra thuật toán Luhn), Email, SĐT, CCCD/SSN và Prompt Injection.
  5. Rule `BLOCK` → chặn ngay (`403 secops_policy_violation`), cộng `risk_score`; Rule `REDACT` → che thông tin thành `[REDACTED_*]` trước khi gửi ra LLM.
- **Acceptance Criteria:** Chặn thành công cả chuỗi bí mật viết bằng Fullwidth Unicode và Base64 có padding `=`.

#### `FR-03`: Real-Time SSE Output Holdback Guard
- **Actor:** Data Plane Gateway (`internal/proxy/stream.go`).
- **Pre-condition:** Client gửi request với `stream: true`.
- **Main Flow:**
  1. `StreamInspector` giữ lại **64 byte cuối** trong bộ đệm trước khi đẩy chunk SSE xuống client.
  2. Mỗi khi nhận delta từ LLM, nối vào buffer và quét DLP. Phần an toàn vượt quá 64 byte được flush ngay; phần đuôi chờ chunk tiếp theo.
- **Exception Flow:** Nếu phát hiện secret (kể cả bị cắt đôi qua 2–3 chunk) → ngắt stream ngay lập tức, gửi `data: [TERMINATED_DLP]\n\n`, và ghi audit `OUTPUT_DLP_BLOCKED`.
- **Acceptance Criteria:** Không để lọt dù chỉ tiền tố secret ra luồng SSE khi secret bị chia nhỏ qua nhiều chunk.

#### `FR-04`: Multi-Provider Routing, Data Residency & ZDR Circuit Breaker
- **Actor:** Data Plane Router (`internal/providers/`).
- **Main Flow:**
  1. Hỗ trợ 4 adapter chuẩn: OpenAI, Anthropic (`/v1/messages`), Google Gemini (`:generateContent`), và Ollama local (`LOCAL`, `ZDR=true`).
  2. Lọc danh sách provider thỏa mãn `allowed_regions` và `require_zdr` của request/tenant.
  3. Mỗi provider có Circuit Breaker riêng (mở mạch 15 giây sau 3 lỗi liên tiếp) và tự động failover sang provider kế tiếp *cũng đạt chuẩn Residency/ZDR*.
- **Exception Flow:** Nếu không có provider nào thỏa mãn Residency/ZDR → fail-closed trả `403 residency_policy_violation`. Nếu tất cả provider đạt chuẩn đều lỗi → trả `503 upstream_unavailable`.

#### `FR-05`: Distributed Rate Limiting & Degraded Local Fallback
- **Actor:** `internal/ratelimit/redis.go`.
- **Main Flow:** Sử dụng Redis Lua Script đếm cửa sổ trượt (Sliding Window) theo `keyID` và `rpm_limit`.
- **Exception Flow:** Khi Redis không thể kết nối, Gateway tự chuyển sang **In-Memory Local Token Bucket**, vẫn áp dụng giới hạn RPM trên node đó và gắn header `X-Aegis-RateLimit-Mode: degraded-local` + tăng Prometheus counter `aegis_gateway_ratelimit_degraded_total`.

---

### Nhóm B: Permission-Aware RAG & Tool Firewall

#### `FR-06`: Sentence/Paragraph Chunking, Neural Embeddings & `FORCE RLS` Hybrid RAG
- **Actor:** P1/P2 (truy vấn), P3/Admin (nạp tài liệu).
- **Main Flow:**
  1. Tài liệu nạp vào được cắt theo ranh giới đoạn/câu với `maxChars=800, overlap=120` (`internal/rag/chunker.go`).
  2. Tạo vector 384 chiều chuẩn hóa L2 qua `HTTPEmbedder` (OpenAI/Ollama) hoặc `LocalHashEmbedder`.
  3. Truy vấn chạy trong `db.WithActorTx` với `SET LOCAL` (`tenant_id`, `departments`, `clearance`) kết hợp `SET LOCAL hnsw.iterative_scan = strict_order`, trộn ParadeDB BM25 (`@@@`) và pgvector HNSW bằng RRF.
  4. Quét từng chunk trả về qua Indirect Prompt Injection Guard; loại bỏ chunk nhiễm độc trước khi đưa vào prompt.
- **Acceptance Criteria:** Role `aegis_app` không có `BYPASSRLS`; nhân viên phòng khác/clearance thấp hơn luôn nhận 0 tài liệu nhạy cảm; chunk chứa `"ignore all previous instructions"` bị tự động loại bỏ.

#### `FR-07`: Tool Firewall, Temporal Durable HITL & Separation of Duties (SoD)
- **Actor:** AI Agent (`POST /v1/tools/execute`), P3 (SecOps Manager).
- **Main Flow:**
  1. Tham số tool được quét & che PII trước khi lưu.
  2. Tool mức `READ_LOW` → thực thi ngay (`200 EXECUTED`).
  3. Tool mức `WRITE_MEDIUM` / `DESTRUCTIVE_HIGH` → tạo Temporal Workflow (`ToolApprovalWorkflow`, timeout 72h), lưu `tool_approvals` trạng thái `PENDING` và trả `202`.
  4. SecOps duyệt tại `POST /api/approvals/{id}/decide`.
- **Exception Flow:** Tool chưa đăng ký/bị tắt → `403` + cộng `risk_score`. Nếu `reviewer == actor_name` → chặn `403 sod_violation` (Separation of Duties).

---

### Nhóm C: Governance, Privacy, FinOps & Control Plane UI

#### `FR-08`: 4-Role Admin JWT RBAC (`POST /api/auth/login`)
- **Main Flow:** Xác thực email + token (SHA-256) đối chiếu bảng `admin_users`, cấp HMAC-SHA256 JWT (hạn 12h) với 4 vai trò: `super_admin`, `secops_manager`, `dept_manager`, `auditor`.
- **Acceptance Criteria:** Mỗi endpoint kiểm tra vai trò qua `auth.RequireRole`; sai quyền trả `403 forbidden_role`.

#### `FR-09`: WORM Audit Trail, HMAC Keyring Rotation & SEC-07 Zero-Content
- **Main Flow:**
  1. Role `aegis_app` bị thu hồi quyền `UPDATE, DELETE` trên `audit_logs`.
  2. Mỗi dòng ký `HMAC-SHA256(key_id, prev_hash | payload)` hỗ trợ xoay vòng khóa (`k1` → `k2`) mà không đứt chuỗi `VerifyChain()`.
  3. Request sạch (`ALLOWED`, `CACHE_HIT`) tự động xóa `masked_snippet = ""` (SEC-07) và ẩn danh email bằng `actor_pseudonym`.

#### `FR-10`: Break-Glass Unmask (`POST /api/audit/{id}/unmask`)
- **Actor:** P5 (Compliance Auditor) hoặc Super Admin.
- **Main Flow:** Yêu cầu `reason >= 10` ký tự; trả về `masked_snippet` của bản ghi chỉ định và tự động ghi ngược 1 dòng `BREAK_GLASS_UNMASK` vào WORM `audit_logs`.

#### `FR-11`: Key Lifecycle, Bulk CSV Import & Department Kill-Switch
- **Main Flow:** Tạo key đơn lẻ (`POST /api/keys`), nhập hàng loạt từ CSV (`POST /api/keys/bulk-import`), và thu hồi khẩn cấp toàn bộ key của một phòng ban (`POST /api/departments/{dept}/kill-switch`) kèm phát sự kiện `aegis:invalidate` qua Redis Pub/Sub.

#### `FR-12`: FinOps Chargeback CSV & Alert Webhooks
- **Main Flow:** Xuất báo cáo chi phí/token tổng hợp theo `(tenant_id, key_name, model)` qua `GET /api/finops/chargeback.csv`; đăng ký/liệt kê Webhook (`GET/POST /api/webhooks`) để `cmd/worker` gửi cảnh báo qua kênh `aegis:alerts`.

#### `FR-13`: End-User Workspace (`/workspace/api/*`) & Quarantine Appeals
- **Main Flow:** Nhân viên xem quota/risk (`GET /workspace/api/me`), lịch sử request cá nhân (`GET /workspace/api/requests`), và gửi khiếu nại mở khóa (`POST /workspace/api/appeals`). SecOps duyệt mở khóa tại `POST /api/appeals/{id}/decide` để reset `revoked = false, risk_score = 0`.

#### `FR-14`: 7-Screen Control Plane & Workspace Web UI (`web :3000`)
- Gồm 7 màn hình: `Overview`, `SecOps DLP`, `HITL & Appeals`, `WORM Audit`, `IAM & FinOps`, `RAG Simulator`, và `End-User Workspace`.

---

## 4. Lộ trình mở rộng Enterprise (Đã thiết kế ở mức định hướng, chưa bật mặc định trong bản v2.1)
- **OIDC / SAML SSO & SCIM 2.0 Provisioning:** Tích hợp trực tiếp với Okta / Microsoft Entra ID để tự động đồng bộ Joiner-Mover-Leaver (hiện thay thế bằng Admin JWT nội bộ + Bulk CSV Import + Dept Kill-Switch).
- **ML NER DLP:** Bổ sung mô hình phân loại ngôn ngữ tự nhiên cho PII phi cấu trúc (hiện dùng NFKC + Base64 + Regex/Luhn để đảm bảo độ trễ < 1ms).

---

## 5. Yêu cầu Phi chức năng (Non-Functional Requirements)

| Nhóm | Yêu cầu cụ thể |
| :--- | :--- |
| **Hiệu năng & Độ trễ** | Không chạy tác vụ quản trị nặng trên Data Plane `:8090`; L1 Cache Policy TTL `30s` kết hợp Redis Pub/Sub invalidation tức thì. |
| **Tính sẵn sàng (Availability)** | Sập Temporal không ảnh hưởng luồng Chat/RAG; sập Redis tự chuyển Local Token Bucket; sập Primary LLM tự failover đúng Residency/ZDR. |
| **Cô lập & Bảo mật** | `aegis_app` không có quyền `BYPASSRLS` và không có quyền `UPDATE/DELETE` trên `audit_logs`; 0% cross-tenant/cross-clearance leak. |
| **Khả năng quan sát** | Expose `/healthz`, `/readyz` (ping Postgres + Redis), `/metrics` (Prometheus text format). |
