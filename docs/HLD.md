# High-Level Design (HLD) — AegisAI v2.1

**Tác giả:** Principal Systems Architect  
**Mục tiêu:** Mô tả chi tiết kiến trúc phân tách 4 mặt phẳng (4-Plane Architecture), mô hình dữ liệu & cô lập quyền ở tầng CSDL, giao thức đồng bộ trạng thái giữa các node, và ma trận xử lý lỗi (Failure Modes) của **AegisAI**.

---

## 1. Kiến trúc 4 Mặt phẳng Độc lập (4-Plane Decoupled Architecture)

```text
[ End-User Browser / OpenAI SDK / AI Agent ]
        │
        ├── HTTP/SSE (:3000 Nginx SPA)
        │     ├── /v1/*                   ──► [ 1. DATA PLANE: cmd/gateway :8090 ]
        │     └── /api/*, /workspace/api/* ──► [ 2. CONTROL PLANE: cmd/control :8091 ]
        │
        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ 1. DATA PLANE (cmd/gateway :8090) — Stateless, Scale ngang độc lập           │
│    L1 Cache (30s TTL) ◄── Redis Pub/Sub (aegis:invalidate)                   │
│    → Rate Limiter (Redis Lua Sliding Window / Local Token Bucket Fallback)   │
│    → Input DLP (NFKC + Base64/URL + Regex + Luhn + Injection, max 256KB)     │
│    → RAG Service (Chunker 800/120 → Embedder 384d → FORCE RLS → Inj. Guard) │
│    → Provider Router (Residency/ZDR Filter + Per-Provider Circuit Breaker)   │
│    → Output Guard (64B SSE Holdback StreamInspector)                         │
│    → WORM Audit Writer (HMAC-SHA256 Keyring k1/k2 + SEC-07 Zero-Content)     │
└──────────────┬───────────────────────────────────────┬───────────────────────┘
               │ Temporal gRPC                         │ pgxpool (aegis_app)
               ▼                                       ▼
┌──────────────────────────────────┐   ┌───────────────────────────────────────┐
│ 3. WORKER PLANE (cmd/worker)     │   │ 4. STATE & STORAGE PLANE              │
│  • Temporal ToolApprovalWorkflow │   │  • PostgreSQL + ParadeDB + pgvector   │
│    (Durable 72h HITL + Signals)  │   │    (FORCE RLS + WORM audit_logs)      │
│  • Redis Sub (aegis:alerts)      │   │  • Redis 7 (RL, Response Cache, PubSub)│
│    → Webhook Fan-out             │   └───────────────────────────────────────┘
└──────────────────────────────────┘
```

### Lý do tách Data Plane khỏi Control Plane & Worker
1. **Cách ly độ trễ (Latency Isolation):** Các thao tác nặng như xuất Chargeback CSV hoặc Bulk Import 1.000 keys chạy ở `:8091`, không tranh chấp CPU/Connection Pool với luồng chat thời gian thực ở `:8090`.
2. **Giảm Blast Radius:** Nếu Worker/Temporal gặp sự cố, tính năng Chat, DLP và RAG trên Gateway vẫn hoạt động 100%; chỉ các tool mức `WRITE_MEDIUM`/`DESTRUCTIVE_HIGH` tạm trả `503`.

---

## 2. Thiết kế Dữ liệu & Cô lập Bảo mật (Database & Storage Design)

### 2.1 Phân tách Role CSDL (`migrations/001` – `003`)
- **`aegis_migrator`:** Chỉ dùng khi chạy migration (`001`–`003`) để tạo bảng, index, RLS policy và cấp quyền. Không sử dụng trong runtime container.
- **`aegis_app`:** Role duy nhất được `gateway`, `control`, `worker` sử dụng lúc runtime:
  - `NOBYPASSRLS`, `NOSUPERUSER`, không sở hữu bảng.
  - Bị **`REVOKE UPDATE, DELETE ON audit_logs FROM aegis_app`** (đảm bảo tính chất WORM — Write-Once-Read-Many).

### 2.2 Các bảng cốt lõi
- `tenants`, `virtual_keys` (lưu `key_hash` SHA-256, `department`, `clearance`, `rpm_limit`, `monthly_budget_usd`, `spent_usd`, `risk_score`, `revoked`).
- `policies` (bật/tắt & action `BLOCK`/`REDACT` cho từng rule DLP).
- `documents`, `document_chunks` (vector 384 chiều + BM25 index; bật **`ENABLE` + `FORCE ROW LEVEL SECURITY`**).
- `tool_policies`, `tool_approvals` (trạng thái `PENDING`/`APPROVED`/`REJECTED` cho Temporal HITL).
- `audit_logs` (`prev_hash`, `row_hash`, `hmac_key_id`, `actor_pseudonym`, `masked_snippet`, `snippet_expires_at`).
- `admin_users` (4 vai trò RBAC), `providers` (Residency & ZDR), `exception_appeals` (khiếu nại mở khóa), `alert_webhooks`.

---

## 3. Đồng bộ Trạng thái & Bộ nhớ đệm (Cache & Pub/Sub)

- **L1 Cache (`internal/cache/l1.go`):** `Gateway` giữ bản sao `policies` trong RAM (`TTL = 30s`) để tránh query PostgreSQL trên mỗi request chat.
- **Invalidation tức thì:** Khi `Control Plane` cập nhật rule DLP (`PUT /api/policies/{id}`), duyệt mở khóa appeal (`POST /api/appeals/{id}/decide`), hoặc kích hoạt `Department Kill-Switch`, nó phát thông điệp JSON lên kênh Redis **`aegis:invalidate`**. Tất cả instance `cmd/gateway` đang chạy `StartInvalidationListener` sẽ gọi `policyCache.Clear()` ngay lập tức.
- **Cảnh báo bất đồng bộ:** Sự kiện bảo mật được đẩy qua kênh Redis **`aegis:alerts`** để `cmd/worker` đọc danh sách URL từ `alert_webhooks` và gửi HTTP POST webhook.

---

## 4. Ma trận Xử lý Lỗi & Chế độ Suy giảm (Failure Modes & Degradation)

| Sự cố xảy ra | Cơ chế ứng phó của hệ thống | Tác động & Tín hiệu quan sát |
| :--- | :--- | :--- |
| **Redis chết / mất kết nối** | `ratelimit.Limiter` tự chuyển sang In-Memory Local Sliding Window | Dịch vụ không gián đoạn; response thêm header `X-Aegis-RateLimit-Mode: degraded-local`; tăng metric `aegis_gateway_ratelimit_degraded_total` |
| **Primary LLM lỗi 3 lần liên tiếp** | `CircuitBreaker` mở mạch 15 giây; `Router` failover sang provider kế tiếp thỏa `AllowedRegions` & `RequireZDR` | Header `X-Gateway-Provider` đổi sang provider dự phòng; nếu không có provider đạt chuẩn → `403 residency_policy_violation` |
| **LLM stream cắt đôi secret qua nhiều chunk** | `StreamInspector` giữ lại 64 byte cuối trước khi flush | Ngắt stream ngay với `data: [TERMINATED_DLP]`, ghi `OUTPUT_DLP_BLOCKED`, tăng `aegis_gateway_output_dlp_blocked_total` |
| **Temporal Server mất kết nối** | `gateway` chat/RAG/DLP vẫn chạy bình thường; chỉ tool cần HITL báo lỗi | Chat không bị ảnh hưởng; `control` log cảnh báo khi khởi động |
| **Tài liệu RAG chứa Prompt Injection** | `rag.Search` quét từng chunk qua `injection_override` trước khi trả về | Chunk nhiễm độc bị loại bỏ thầm lặng khỏi ngữ cảnh gửi cho LLM |

---

## 5. Bảo mật theo mô hình STRIDE
- **Spoofing:** Virtual Key hash SHA-256; Admin JWT HMAC-SHA256 (`exp = 12h`); `RequireRole` middleware.
- **Tampering:** WORM `audit_logs` + HMAC-SHA256 hash chain có `hmac_key_id` (`k1`/`k2`) phát hiện sửa đổi ở mọi dòng.
- **Repudiation:** Mọi thao tác Chat, Tool, Appeal và Break-Glass Unmask đều ghi vết với `trace_id` và `actor_pseudonym`.
- **Information Disclosure:** Input DLP (NFKC/Base64/Luhn), SSE 64B Holdback, `FORCE RLS` trên RAG, và `SEC-07` Zero-Content cho request sạch.
- **Denial of Service:** `MaxBytesReader` trên mọi HTTP handler, `MaxScanBytes = 256KB` trên DLP, Rate Limiting có fallback cục bộ.
- **Elevation of Privilege:** Separation of Duties (`reviewer != actor_name`) trên Tool HITL; `aegis_app` không có `BYPASSRLS` và không thể `UPDATE/DELETE` audit log.
