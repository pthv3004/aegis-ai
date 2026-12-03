# AegisAI — Học Từ Đầu (System Design & High-Pressure Engineering)

Tài liệu này phân tích bản chất kiến trúc và các quyết định kỹ thuật cốt lõi của **AegisAI** để bạn nắm vững *tại sao* hệ thống được thiết kế như vậy thay vì chỉ chạy ra `200 OK`.

## 1. Tách 4 Plane (Decoupled Architecture)
- **Data Plane (`cmd/gateway :8090`)**: Chỉ xử lý hot-path LLM (`/v1/chat/completions`, `/v1/inspect`, `/v1/tools/execute`). Không chứa admin UI hay thao tác nặng (bulk CSV, report), giúp scale ngang độc lập và giữ p99 latency thấp.
- **Control Plane (`cmd/control :8091`)**: Quản trị RBAC 4 vai trò, Break-Glass, Chargeback CSV, Appeals. Khi chính sách hoặc Kill-Switch thay đổi, Control Plane bắn sự kiện qua Redis Pub/Sub `aegis:invalidate` để toàn bộ node Gateway xóa L1 Cache trong tích tắc.
- **Worker Plane (`cmd/worker`)**: Chạy Temporal Workflow cho HITL (chờ duyệt nhiều giờ/ngày mà không giữ HTTP connection hay mất state khi restart).
- **Presentation Plane (`web :3000`)**: React SPA + Nginx reverse proxy.

## 2. Concurrency & Resilience dưới áp lực cao
- **Degraded Rate Limit Fallback**: Khi Redis chập chờn hoặc down, Gateway không sập (`fail-closed` toàn bộ) mà tự chuyển sang In-Memory Local Sliding Window và gắn header `X-Aegis-RateLimit-Mode: degraded-local`.
- **Residency & ZDR Circuit Breaker**: Mỗi provider (`openai`, `anthropic`, `gemini`, `ollama-local`) có Circuit Breaker riêng. Failover chỉ chọn provider thỏa mãn `AllowedRegions` và `RequireZDR` — tuyệt đối không đẩy dữ liệu EU/ZDR sang endpoint vi phạm residency khi primary gặp sự cố.
- **SSE Streaming 64-byte Holdback**: Secret có thể bị LLM cắt đôi qua 2 TCP/SSE chunks (`sk-pro` + `j-AbCd...`). `StreamInspector` giữ lại 64 byte cuối trong bộ đệm trước khi flush ra client; nếu phát hiện secret, nó ngắt stream ngay lập tức với `[TERMINATED_DLP]`.

## 3. Database Isolation & WORM Audit
- **PostgreSQL `FORCE ROW LEVEL SECURITY`**: `aegis_app` không có `BYPASSRLS` và không phải owner bảng. Mọi truy vấn RAG chạy trong `WithActorTx` đặt `SET LOCAL app.tenant_id`, `app.departments`, `app.clearance`.
- **WORM + HMAC Keyring**: `aegis_app` bị thu hồi quyền `UPDATE, DELETE` trên `audit_logs`. Mỗi dòng được ký `HMAC-SHA256(key_id, prev_hash || payload)` để phát hiện sửa/xóa trái phép kể cả ở tầng DBA.
- **SEC-07 Zero-Content**: Request sạch (`ALLOWED`, `CACHE_HIT`) tự động xóa `masked_snippet` trước khi ghi log để tuân thủ tối đa quyền riêng tư nhân viên.
