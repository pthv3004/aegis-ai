# AegisAI — Enterprise Zero-Trust AI Control Plane

> Nền tảng hợp nhất giải quyết bài toán **AI Governance, Data Privacy & Agent Privilege Control** cho doanh nghiệp lớn: chặn lộ bí mật (DLP), khóa RAG theo quyền hạn thực của user (RLS), kiểm soát AI Agent gọi Tool (Temporal Human-in-the-Loop), và ghi Audit Log chống sửa lén (Hash Chain).

## Kiến trúc 4 trụ cột
1. **Zero-Trust AI Gateway (`/v1/chat/completions`):** Virtual Keys (SHA-256 + `department` + `clearance`), Redis Lua RPM Rate Limit, DLP (Secrets + Luhn Card + PII + Prompt Injection), Circuit Breaker & Fallback.
2. **Permission-Aware Hybrid RAG (PostgreSQL 18 + `pgvector` + BM25 + RLS):** AI Agent chỉ đọc được đúng tài liệu thuộc `tenant_id`, `department`, và `clearance` của người đang hỏi; trả kèm `citations`.
3. **Tool / MCP Firewall (`/v1/tools/execute`):** Phân cấp `READ_LOW` (chạy ngay) vs `WRITE_MEDIUM` / `DESTRUCTIVE_HIGH` (treo chờ Quản lý duyệt qua Temporal 72h).
4. **Tamper-Evident Audit & Control Plane UI (`/`):** Chuỗi hash `prev_hash -> entry_hash`, 0% raw secrets trong DB, Risk Score theo từng Virtual Key, Export Compliance JSON.

## Khởi chạy nhanh
```bash
docker compose up -d
go test -v ./tests/...
go run ./cmd/aegis
# Mở Control Plane UI: http://localhost:8090
```
