# AegisAI — Hướng Dẫn Sử Dụng Chi Tiết (User & Operator Guide)

Tài liệu này hướng dẫn từng bước cách sử dụng AegisAI cho **3 nhóm người dùng thực tế** trong doanh nghiệp:
1. **Nhân viên / Developer (End-User)** — Dùng AI an toàn qua Virtual Key & Workspace.
2. **SecOps / Department Manager** — Cấu hình DLP, duyệt Tool HITL, cấp/thu hồi key, Kill-Switch.
3. **Compliance Auditor** — Kiểm tra tính toàn vẹn Audit Log, xuất báo cáo và Break-Glass Unmask.

---

## Phần A: Dành cho Nhân viên & Developer

### 1. Kết nối ứng dụng / IDE với AegisAI Gateway
Bất kỳ thư viện tương thích OpenAI nào (Python `openai`, Node SDK, LangChain, Cursor...) chỉ cần đổi `base_url` sang `http://localhost:8090/v1` và dùng **Virtual Key (`agw_...`)** thay cho key thật của OpenAI/Anthropic.

**Ví dụ Python:**
```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8090/v1",
    api_key="agw_live_your_virtual_key"
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Tóm tắt chính sách bán hàng Q4"}],
    extra_body={"use_rag": True}  # Bật RAG theo đúng phòng ban & clearance của bạn
)
print(resp.choices[0].message.content)
```

**Kiểm tra văn bản trước khi gửi (`POST /v1/inspect`):**
Nếu bạn muốn kiểm tra xem một đoạn log/tài liệu có chứa bí mật hay PII trước khi gửi cho AI hay không:
```bash
curl -X POST http://localhost:8090/v1/inspect \
  -H "Authorization: Bearer agw_live_your_virtual_key" \
  -H "Content-Type: application/json" \
  -d '{"text":"Khách hàng: bob@company.com, thẻ 4111-1111-1111-1111"}'
```
- Nếu chứa **email/SĐT** (rule `REDACT`): trả về `redacted: true` cùng `sanitized_text` đã che `[REDACTED_EMAIL]`.
- Nếu chứa **API key / Private key / Credit card** (rule `BLOCK`): trả về `blocked: true` và **không** gọi ra LLM.

### 2. Sử dụng End-User AI Workspace (`http://localhost:3000`)
1. Mở http://localhost:3000 → chọn tab **End-User Workspace** ở menu trái.
2. Dán Virtual Key (`agw_...`) vào ô **Paste your Virtual Key** → bấm **Connect Key**.
3. Màn hình hiển thị ngay:
   - **Department / Clearance:** Phòng ban và cấp độ bảo mật (`L1`, `L2`, `L3`) của bạn.
   - **Monthly Budget:** Số tiền USD đã dùng / hạn mức tháng.
   - **RPM Limit:** Giới hạn số request/phút.
   - **Risk Score:** Điểm rủi ro tích lũy (nếu gửi bí mật bị chặn nhiều lần, Risk Score tăng và key có thể bị khóa tạm thời).
4. **Nộp đơn khiếu nại (Appeal) khi bị khóa nhầm:**
   - Nếu bạn bị chặn do nhận diện nhầm (false positive), nhập lý do công việc vào mục **Submit False-Positive / Quarantine Appeal** → bấm **Submit Appeal**.
   - Yêu cầu được gửi tới hàng đợi của SecOps; khi SecOps bấm **Unblock**, key của bạn tự động mở khóa và `risk_score` được reset về `0`.

---

## Phần B: Dành cho Quản trị viên (Control Plane Console)

### 1. Đăng nhập theo 4 vai trò RBAC
Ở góc dưới bên trái của http://localhost:3000 có **RBAC Persona Switcher** (trong môi trường dev/demo). Mỗi vai trò chỉ gọi được đúng các API được phép:

| Vai trò | Email | Token (Dev) | Quyền hạn chính |
| :--- | :--- | :--- | :--- |
| **Super Admin** | `super@aegis.local` | `aegis-super-dev` | Toàn quyền hệ thống |
| **SecOps Manager** | `secops@aegis.local` | `aegis-secops-admin-dev` | Bật/tắt DLP rules, duyệt HITL Tool & Appeals, Bulk CSV, Kill-Switch |
| **Dept Manager** | `sales.mgr@aegis.local` | `aegis-sales-mgr-dev` | Cấp Virtual Key cho nhân viên, xem báo cáo chi phí Chargeback CSV |
| **Compliance Auditor** | `auditor@aegis.local` | `aegis-auditor-dev` | Chỉ đọc WORM Audit Logs, Export JSON, Break-Glass Unmask |

> **Lưu ý kiểm thử thực tế:** Nếu bạn đăng nhập bằng **Compliance Auditor** và thử bấm tạo/nhập key, backend Control Plane sẽ từ chối với HTTP `403 forbidden_role`.

### 2. Hướng dẫn từng màn hình quản trị

1. **Overview:**
   - Xem tổng số request, số mối đe dọa bị chặn (`Blocked Threats`), số PII đã che (`Redacted PII`), tổng chi phí USD, trạng thái **Circuit Breaker**, và huy hiệu **`WORM Hash Chain: VERIFIED`** (xác minh toàn bộ chuỗi log chưa từng bị sửa lén).
2. **SecOps DLP (`Policies`):**
   - Xem danh sách các rule DLP & Prompt Injection (`secret_openai_key`, `pii_credit_card`, `pii_email`, `injection_override`, ...).
   - Bấm **Disable / Enable** để bật/tắt rule theo thời gian thực. Ngay khi bấm, Control Plane bắn tín hiệu qua Redis Pub/Sub `aegis:invalidate` để Gateway xóa L1 Cache ngay lập tức.
3. **HITL & Appeals (`Approvals`):**
   - **HITL Tool Firewall Queue:** Khi AI Agent gọi tool rủi ro cao (ví dụ `send_external_email`, `delete_records`), Temporal workflow treo lệnh lại ở trạng thái `PENDING`. SecOps bấm **Approve** hoặc **Reject**.
   - **Separation of Duties (SoD):** Hệ thống kiểm tra `reviewer != actor_name`. Nếu người duyệt chính là người gửi lệnh, hệ thống chặn với lỗi `403 sod_violation`.
   - **Employee Quarantine Appeals:** Xem danh sách khiếu nại từ nhân viên và bấm **Unblock** hoặc **Reject**.
4. **WORM Audit (`Audit`):**
   - Xem từng bản ghi audit kèm `row_hash`.
   - Bấm **Export JSON** để tải file kiểm toán tuân thủ.
   - **Break-Glass Unmask:** Khi Compliance Auditor cần xem `masked_snippet` của một sự cố nghiêm trọng, bấm **Unmask** và nhập lý do tối thiểu 10 ký tự (ví dụ `INC-402 security investigation`). Bản thân hành động mở khóa này cũng bị ghi vĩnh viễn vào `audit_logs` với action `BREAK_GLASS_UNMASK`.
5. **IAM & FinOps (`IAM & FinOps`):**
   - **Issue Key:** Tạo Virtual Key mới theo phòng ban, cấp clearance (`1–3`), và ngân sách USD/tháng. Key chỉ hiển thị 1 lần duy nhất (DB chỉ lưu SHA-256 hash).
   - **Department Kill-Switch:** Nhập tên phòng ban (ví dụ `sales`) và bấm **Department Kill-Switch** để thu hồi toàn bộ key của phòng ban đó trong tích tắc khi phát hiện sự cố lộ key diện rộng.
   - **Download Chargeback CSV:** Tải bảng tổng hợp token & chi phí USD theo từng key/model/tenant để hạch toán chi phí AI cuối tháng.
6. **RAG Simulator (`RAG Simulator`):**
   - Cho phép nạp thử tài liệu mật (ví dụ phòng `finance`, clearance `3`), sau đó giả lập tìm kiếm dưới danh nghĩa nhân viên phòng khác (ví dụ `engineering`, clearance `1`) để chứng minh PostgreSQL `FORCE RLS` trả về `[]` (0 tài liệu rò rỉ) trước khi đưa vào vận hành thật.

---

## Phần C: Tra cứu nhanh mã lỗi & Trạng thái thường gặp

| Mã HTTP / Tín hiệu | Ý nghĩa | Cách xử lý |
| :--- | :--- | :--- |
| `401 missing_api_key` / `invalid_api_key` | Thiếu header `Authorization: Bearer agw_...` hoặc key đã bị thu hồi | Kiểm tra lại Virtual Key hoặc liên hệ SecOps/Dept Manager |
| `402 budget_exceeded` | Key đã tiêu hết `monthly_budget_usd` | Xin nâng hạn mức ngân sách tại mục IAM & FinOps |
| `403 secops_policy_violation` | Prompt chứa secret/injection bị rule `BLOCK` chặn | Xóa bí mật hoặc thử trước với `POST /v1/inspect`; nếu chặn nhầm hãy gửi **Appeal** |
| `403 residency_policy_violation` | Không có provider nào thỏa mãn `allowed_regions` + `require_zdr` | Bật Ollama local hoặc nới cấu hình vùng được phép |
| `403 sod_violation` / `forbidden_role` | Vi phạm Separation of Duties hoặc sai vai trò RBAC | Nhờ một SecOps Manager khác duyệt lệnh (người gửi không được tự duyệt) |
| `429 rate_limited` | Vượt ngưỡng `rpm_limit` của key | Chờ theo header `Retry-After: 60` |
| `data: [TERMINATED_DLP]` | Output stream từ LLM chứa secret và bị 64-byte Holdback ngắt | Kiểm tra `audit_logs` (`OUTPUT_DLP_BLOCKED`) để xác định nguồn rò rỉ |
