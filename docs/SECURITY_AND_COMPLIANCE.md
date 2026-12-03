# AegisAI — Security Controls & Compliance Mapping

Tài liệu này ánh xạ trực tiếp các cơ chế kỹ thuật đang chạy trong AegisAI với các yêu cầu kiểm toán phổ biến (**SOC 2 Type II**, **GDPR**, **ISO 27001**, **HIPAA**).

---

| Lĩnh vực kiểm soát | Cơ chế thực thi trong code | Bằng chứng kiểm toán (Evidence) | Chuẩn đối chiếu |
| :--- | :--- | :--- | :--- |
| **Chống sửa/xóa Audit Log (WORM)** | `REVOKE UPDATE, DELETE ON audit_logs FROM aegis_app` trong `003_production_hardening.sql` | `TestPhase1_WORM_AppCannotUpdateOrDeleteAuditLogs` | SOC 2 CC7.2, ISO 27001 A.8.15 |
| **Phát hiện giả mạo (Tamper-Evident)** | Chuỗi `HMAC-SHA256` nối `prev_hash` + `hmac_key_id` (`k1`/`k2`) trong `internal/audit/chain.go` | `VerifyChain()` + badge trên Overview UI | SOC 2 CC7.2, HIPAA §164.312(b) |
| **Giảm thiểu dữ liệu cá nhân (Zero-Content)** | `SEC-07`: tự động xóa `masked_snippet` với request `ALLOWED`/`CACHE_HIT`; pseudonymize email | `TestPhase1_HMACKeyRotationAndZeroContent` | GDPR Art. 5(1)(c), HIPAA Minimum Necessary |
| **Cô lập dữ liệu đa khách hàng & phòng ban** | PostgreSQL `FORCE ROW LEVEL SECURITY` trên `document_chunks` + role non-superuser `aegis_app` | `TestFoundation_RLSHardening`, `TestPhase3_RAG_RLS_Isolation_And_IndirectInjectionGuard` | SOC 2 CC6.1, ISO 27001 A.8.3 |
| **Phân tách quyền hạn (Separation of Duties)** | `HandleDecideApprovalSoD` từ chối `403 sod_violation` nếu `reviewer == actor_name` | `TestPhase4_AdminRBAC_4Roles_And_SoD` | SOC 2 CC6.2, PCI-DSS 6.4 |
| **Kiểm soát truy cập đặc quyền (Break-Glass)** | `POST /api/audit/{id}/unmask` giới hạn cho `auditor`/`super_admin`, bắt buộc `reason >= 10 chars` | Ghi log `BREAK_GLASS_UNMASK` vào WORM `audit_logs` | ISO 27001 A.8.15 |
| **Chủ quyền dữ liệu & Zero Data Retention** | `providers.Router.Eligible()` lọc nghiêm ngặt `AllowedRegions` + `RequireZDR` trước khi failover | `TestPhase2_Residency_ZDR_And_CircuitBreakerFailover` | GDPR Chapter V |
