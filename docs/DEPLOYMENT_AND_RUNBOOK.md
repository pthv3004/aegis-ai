# AegisAI — Deployment & Incident Runbook

Tài liệu vận hành dành cho **DevOps / SRE** khi triển khai AegisAI lên môi trường staging/production và xử lý sự cố thực tế.

---

## 1. Kiến trúc Container Production (`docker-compose.prod.yml`)

| Service | Container | Port | Vai trò |
| :--- | :--- | :--- | :--- |
| `postgres` | `aegis-postgres` | `5436` | ParadeDB (PostgreSQL + pgvector + BM25) lưu policies, keys, documents, WORM `audit_logs` |
| `redis` | `aegis-redis` | `6380` | Sliding-window rate limit, response cache, Pub/Sub (`aegis:invalidate`, `aegis:alerts`) |
| `temporal` | `aegis-temporal` | `7234` / `8234` | Durable workflow engine cho HITL Tool Firewall |
| `gateway` | `aegis-gateway` | `8090` | Data Plane LLM Proxy & DLP |
| `control` | `aegis-control` | `8091` | Control Plane RBAC & Workspace API |
| `worker` | `aegis-worker` | — | Temporal Worker & Webhook Dispatcher |
| `web` | `aegis-web` | `3000` | Nginx + React SPA Reverse Proxy |

---

## 2. Triển khai từng bước (Step-by-Step)

### Bước 1: Chuẩn bị biến môi trường
Copy `.env.example` và điền các giá trị bảo mật production:
- `APP_DATABASE_URL`: Kết nối bằng user ít quyền `aegis_app` (tuyệt đối **không** dùng `aegis_migrator` hay `postgres` cho runtime).
- `AEGIS_JWT_SECRET`: Chuỗi ngẫu nhiên >= 32 bytes (dùng để ký JWT cho 4 vai trò Admin).
- `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`: Chỉ nạp key của các provider bạn muốn kích hoạt.
- `OLLAMA_BASE_URL`: Trỏ tới Ollama nội bộ (ví dụ `http://host.docker.internal:11434/v1`) nếu chạy mô hình on-premise ZDR.

### Bước 2: Chạy Migration & Khởi động Stack
```bash
docker compose up -d
# Chạy migrations 001 -> 002 -> 003 bằng role aegis_migrator (chỉ chạy 1 lần khi nâng cấp schema)
docker compose -f docker-compose.prod.yml up -d --build
```

### Bước 3: Kiểm tra Health & Readiness
```bash
curl -f http://localhost:8090/readyz   # Kiểm tra kết nối Postgres + Redis của Data Plane
curl -f http://localhost:8091/healthz  # Kiểm tra Control Plane
curl -f http://localhost:8090/metrics  # Kiểm tra Prometheus metrics
```

---

## 3. Incident Runbooks (Quy trình xử lý sự cố)

### Sự cố 1: Nghi ngờ lộ API Key hàng loạt trong một phòng ban
1. Đăng nhập Control Plane với quyền `secops_manager` hoặc `super_admin`.
2. Gọi **Department Kill-Switch**:
   ```bash
   curl -X POST http://localhost:8091/api/departments/sales/kill-switch \
     -H "Authorization: Bearer <ADMIN_JWT>"
   ```
3. **Hệ quả tức thì:** Toàn bộ key thuộc phòng `sales` bị `revoked = true` trong DB và tín hiệu `aegis:invalidate` xóa L1 Cache trên mọi node Gateway ngay lập tức.

### Sự cố 2: Redis bị gián đoạn hoặc quá tải
- **Dấu hiệu:** Response từ Gateway xuất hiện header `X-Aegis-RateLimit-Mode: degraded-local` và metric `aegis_gateway_ratelimit_degraded_total` tăng.
- **Hành vi hệ thống:** Gateway **không** sập; nó tự chuyển sang token bucket cục bộ trên từng node để vừa duy trì dịch vụ, vừa chặn flood.
- **Khắc phục:** Kiểm tra container `aegis-redis`, giải phóng RAM hoặc restart Redis. Ngay khi Redis `PONG` trở lại, Gateway tự động quay về chế độ phân tán mà không cần restart.

### Sự cố 3: Điều tra sự cố bảo mật cần xem lại snippet đã che
1. Chỉ tài khoản `auditor` hoặc `super_admin` mới được gọi Break-Glass Unmask:
   ```bash
   curl -X POST http://localhost:8091/api/audit/42/unmask \
     -H "Authorization: Bearer <AUDITOR_JWT>" \
     -H "Content-Type: application/json" \
     -d '{"reason":"INC-2026-09 investigating potential credential leak"}'
   ```
2. Lý do bắt buộc >= 10 ký tự; hệ thống trả về `masked_snippet` đồng thời ghi thêm 1 dòng `BREAK_GLASS_UNMASK` vào WORM `audit_logs`.
