# AegisAI — Enterprise Zero-Trust AI Control Plane

**AegisAI** là lớp kiểm soát bảo mật và quản trị AI (Zero-Trust AI Control Plane) đặt giữa **nhân viên / ứng dụng / AI Agent** của doanh nghiệp và các **nhà cung cấp LLM** (OpenAI, Anthropic, Google Gemini, hoặc Ollama chạy nội bộ).

---

## 1. Tại sao doanh nghiệp cần AegisAI?

Khi doanh nghiệp cho nhân viên và AI Agent dùng LLM trực tiếp, 4 rủi ro lớn xảy ra ngay lập tức:
1. **Rò rỉ bí mật & PII (Shadow AI):** Nhân viên dán API key (`sk-proj-...`), mã nguồn, số thẻ tín dụng, hoặc email khách hàng vào prompt — hoặc tệ hơn, mã hóa Base64 / ký tự Fullwidth để lách bộ lọc đơn giản.
2. **Lộ dữ liệu nội bộ qua RAG:** Hệ thống tìm kiếm tài liệu (RAG) nếu chỉ lọc bằng `WHERE department = ...` trong code ứng dụng rất dễ bị bug hoặc prompt injection làm nhân viên phòng Sales đọc nhầm bảng lương của phòng HR.
3. **AI Agent tự ý gọi Tool nguy hiểm:** Agent có quyền gọi API gửi email ra ngoài, xóa dữ liệu, hoặc chuyển tiền mà không có bước con người phê duyệt (Human-in-the-Loop).
4. **Không có bằng chứng kiểm toán (Audit):** Khi xảy ra sự cố, log thông thường có thể bị sửa/xóa ở tầng DB, hoặc ngược lại lại lưu nguyên văn prompt nhạy cảm của nhân viên gây vi phạm GDPR.

**AegisAI giải quyết trọn vẹn 4 bài toán trên mà không cần sửa code ứng dụng AI hiện tại** — chỉ cần trỏ OpenAI SDK về Gateway `:8090/v1` và dùng Virtual Key (`agw_...`).

---

## 2. Kiến trúc 4 Plane tách biệt

```text
[ Nhân viên / App / AI Agent ]
             │
             ├──► Web UI (:3000, Nginx + React SPA)
             │       ├── /v1/*            ──► Data Plane: cmd/gateway (:8090)
             │       └── /api/*, /workspace/api/* ──► Control Plane: cmd/control (:8091)
             │
             ├──► Data Plane (cmd/gateway :8090)
             │       • Virtual Key Auth + L1 Cache (Redis Pub/Sub invalidation)
             │       • Rate Limit (Redis Lua + Local Token Bucket fallback)
             │       • DLP Input/Output (NFKC, Base64, URL, Luhn, 64B SSE Holdback)
             │       • Multi-Provider Router (OpenAI, Anthropic, Gemini, Ollama) + ZDR/Residency CB
             │       • Permission-Aware Neural RAG + Indirect Prompt Injection Guard
             │
             ├──► Control Plane (cmd/control :8091)
             │       • 4-Role JWT RBAC (super_admin, secops_manager, dept_manager, auditor)
             │       • HITL Tool Approval (Separation of Duties: reviewer != actor)
             │       • Break-Glass Unmask, Bulk CSV, Dept Kill-Switch, Chargeback CSV
             │       • End-User Workspace (/workspace/api/*) & Quarantine Appeals
             │
             └──► Worker Plane (cmd/worker)
                     • Temporal Durable HITL Workflow + Redis aegis:alerts Webhook Fan-out
```

---

## 3. Khởi chạy nhanh (Quick Start)

### Bước 1: Khởi động hạ tầng (PostgreSQL + ParadeDB + Redis + Temporal)
```bash
docker compose up -d
```

### Bước 2: Chạy Database Migrations (lần đầu)
```bash
# Chạy tuần tự 001 -> 002 -> 003 bằng role aegis_migrator
psql "postgres://postgres:dev_aegis_postgres@localhost:5436/aegis_ai?sslmode=disable" -f migrations/001_roles_and_extensions.sql
psql "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable" -f migrations/002_core_schema_and_rls.sql
psql "postgres://aegis_migrator:dev_migrator_pw@localhost:5436/aegis_ai?sslmode=disable" -f migrations/003_production_hardening.sql
```

### Bước 3: Khởi động toàn bộ Production Stack
```bash
docker compose -f docker-compose.prod.yml up -d --build
```
Kiểm tra trạng thái:
- **Web Console & End-User Workspace:** http://localhost:3000
- **Data Plane Gateway Ready Check:** `GET http://localhost:8090/readyz` → `{"plane":"data","status":"ready"}`
- **Control Plane Health Check:** `GET http://localhost:8091/healthz` → `{"plane":"control","status":"ok"}`
- **Temporal Workflow UI:** http://localhost:8234

### Bước 4: Dùng thử trong 30 giây
1. Mở http://localhost:3000, chọn **Super Admin** ở góc dưới bên trái.
2. Vào mục **IAM & FinOps**, bấm **Issue Key** để tạo một Virtual Key (`agw_...`).
3. Thử gọi API kiểm tra DLP độc lập (`POST /v1/inspect`):
```bash
curl -X POST http://localhost:8090/v1/inspect \
  -H "Authorization: Bearer agw_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"text":"Liên hệ alice@acme.com với key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"}'
```
Kết quả trả về `blocked: true`, `triggered_rules: ["secret_openai_key", "pii_email"]` và **không gửi** dữ liệu ra LLM.

---

## 4. Chạy bộ kiểm thử tự động (16 Integration & E2E Tests)
```bash
docker run --rm --network aegis-ai_default \
  -e APP_DATABASE_URL="postgres://aegis_app:dev_app_pw@aegis-postgres:5432/aegis_ai?sslmode=disable" \
  -e MIGRATOR_DATABASE_URL="postgres://aegis_migrator:dev_migrator_pw@aegis-postgres:5432/aegis_ai?sslmode=disable" \
  -e REDIS_ADDR="aegis-redis:6379" \
  -e TEMPORAL_ADDRESS="aegis-temporal:7233" \
  -v "${PWD}:/app" -w /app golang:1.23 \
  sh -c "go build -mod=vendor ./... && go test -v -mod=vendor ./tests/..."
```

---

## 5. Danh mục tài liệu đầy đủ

| Tài liệu | Đối tượng đọc | Nội dung chính |
| :--- | :--- | :--- |
| [docs/USER_GUIDE.md](file:///E:/Projects/aegis-ai/docs/USER_GUIDE.md) | Nhân viên, SecOps, Auditor | Hướng dẫn chi tiết từng màn hình UI, tích hợp SDK, xử lý Appeal & Break-Glass |
| [docs/DEPLOYMENT_AND_RUNBOOK.md](file:///E:/Projects/aegis-ai/docs/DEPLOYMENT_AND_RUNBOOK.md) | DevOps / SRE | Triển khai production, biến môi trường, xử lý sự cố (Kill-Switch, Redis down) |
| [docs/SECURITY_AND_COMPLIANCE.md](file:///E:/Projects/aegis-ai/docs/SECURITY_AND_COMPLIANCE.md) | CISO, Compliance | Ánh xạ kiểm soát SOC 2, GDPR, ISO 27001, HIPAA, WORM, SoD, ZDR |
| [docs/LIMITATIONS_AND_TRADEOFFS.md](file:///E:/Projects/aegis-ai/docs/LIMITATIONS_AND_TRADEOFFS.md) | Architect, Tech Lead | Giới hạn thực tế của hệ thống, đánh đổi kỹ thuật và những gì nằm ngoài phạm vi |
| [docs/hoc-tu-dau.md](file:///E:/Projects/aegis-ai/docs/hoc-tu-dau.md) | Kỹ sư muốn hiểu sâu | Phân tích bản chất System Design, Concurrency, RLS, WORM, Holdback DLP từ con số 0 |
| [docs/system-design.html](file:///E:/Projects/aegis-ai/docs/system-design.html) | Architect, Reviewer | Bản thiết kế kiến trúc hệ thống trực quan |
| [docs/dataflow.html](file:///E:/Projects/aegis-ai/docs/dataflow.html) | Tất cả | 4 sơ đồ luồng dữ liệu chuẩn Archify (Gateway DLP, RAG RLS, Tool HITL, Audit) |
