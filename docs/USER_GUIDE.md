# AegisAI — Hướng Dẫn Sử Dụng Chi Tiết (User & Operator Guide)

Tài liệu này hướng dẫn từng bước cách sử dụng **AegisAI** cho cả **người dùng không chuyên kỹ thuật (Sales, HR, Finance, SecOps, Compliance)** lẫn **Developer tích hợp API/SDK**.

---

## Phần 1: Dành cho Nhân viên Văn phòng (Không cần biết code)

Bạn có thể sử dụng AI an toàn ngay trên trình duyệt tại **http://localhost:3000** mà không cần cài đặt phần mềm hay xin key trực tiếp từ OpenAI/Anthropic.

![Hướng dẫn End-User Workspace 4 bước](./assets/guide-workspace.svg)

### Bước 1: Kết nối tài khoản bằng Virtual Key
1. Mở trình duyệt vào **http://localhost:3000**.
2. Ở thanh menu bên trái, bấm **End-User Workspace**.
3. Dán mã **Virtual Key** (dạng `agw_live_...`) do Quản lý cấp vào ô **Paste your Virtual Key** và bấm **Connect Key**.
4. Ngay sau khi kết nối, bạn sẽ thấy 4 thẻ thông tin của riêng mình:
   - **Department / Clearance:** Phòng ban và cấp độ bảo mật tài liệu bạn được phép đọc (`L1`, `L2`, hoặc `L3`).
   - **Monthly Budget:** Số tiền bạn đã sử dụng trong tháng / hạn mức tối đa (`$`).
   - **RPM Limit:** Số lượt hỏi tối đa mỗi phút.
   - **Risk Score:** Điểm rủi ro (bình thường là `0`). Nếu bạn nhiều lần dán bí mật công ty, điểm rủi ro tăng lên; khi bị khóa (`QUARANTINED`), key sẽ tạm ngưng hoạt động.

### Bước 2: Kiểm tra văn bản trước khi hỏi AI (`DLP Inspect Only`)
Trước khi gửi một đoạn email, hợp đồng hay báo cáo dài cho AI, bạn nên kiểm tra xem có vô tình dính dữ liệu nhạy cảm không:
1. Dán đoạn văn bản vào khung **Safe AI Prompt & DLP Pre-Flight Tester**.
2. Bấm nút **DLP Inspect Only**.
3. Đọc kết quả hiển thị ngay bên dưới:
   - Nếu thấy `redacted: true`: Thông tin như Email/SĐT đã tự động được che thành `[REDACTED_EMAIL]`.
   - Nếu thấy `blocked: true`: Văn bản đang chứa bí mật nghiêm trọng (API key, số thẻ tín dụng, Private Key). Hãy xóa phần đó đi trước khi gửi.

### Bước 3: Hỏi AI & Tìm kiếm tài liệu nội bộ (Permission-Aware RAG)
1. Nếu muốn AI trả lời dựa trên tài liệu nội bộ của phòng ban bạn, tích vào ô **Enable Permission-Aware RAG**.
2. Bấm **Send to AI Gateway**.
3. Hệ thống tự động tìm các đoạn tài liệu bạn có quyền đọc, gửi tới nhà cung cấp AI đạt chuẩn bảo mật, và trả câu trả lời kèm danh sách trích dẫn (`citations`).
4. Kéo xuống bảng **My Recent Requests** bên dưới để xem lại lịch sử các câu hỏi của chính bạn (người khác không xem được).

### Bước 4: Gửi khiếu nại mở khóa khi bị chặn nhầm (`Appeal`)
Nếu hệ thống nhận diện nhầm dữ liệu thử nghiệm là bí mật thật và khóa key của bạn:
1. Kéo xuống mục **Submit False-Positive / Quarantine Appeal**.
2. Nhập lý do công việc rõ ràng (ví dụ: *"Đây là mã mẫu phục vụ đào tạo nội bộ, không phải key thật"*).
3. Bấm **Submit Appeal**. Yêu cầu sẽ chuyển sang hàng đợi của SecOps Manager để mở khóa và đưa `Risk Score` về `0`.

---

## Phần 2: Dành cho Quản lý Phòng ban & SecOps Manager

![Hướng dẫn Admin Console cho SecOps và Dept Manager](./assets/guide-secops-console.svg)

### Bước 1: Chọn đúng vai trò đăng nhập (`RBAC Persona Switcher`)
Ở góc dưới bên trái của **http://localhost:3000**, chọn vai trò phù hợp với công việc của bạn:
- **Super Admin** (`super@aegis.local`): Toàn quyền cấu hình hệ thống, Tenant và nhân sự.
- **SecOps Manager** (`secops@aegis.local`): Quản lý luật DLP, duyệt lệnh AI Agent (HITL), duyệt khiếu nại mở khóa, nhập key hàng loạt, bấm Kill-Switch.
- **Sales Dept Mgr** (`sales.mgr@aegis.local`): Cấp Virtual Key cho nhân viên phòng ban và tải báo cáo chi phí Chargeback CSV.
- **Compliance Auditor** (`auditor@aegis.local`): Xem Audit Log bất biến, xuất báo cáo kiểm toán và thực hiện Break-Glass Unmask.

> **Lưu ý:** Nếu bạn chọn vai trò **Compliance Auditor** rồi thử vào chức năng cấp Key hoặc sửa luật DLP, hệ thống sẽ từ chối (`403 forbidden_role`) để đảm bảo phân tách quyền hạn.

### Bước 2: Theo dõi bức tranh tổng quan (`Overview`)
- Xem nhanh 4 chỉ số chính: **Total Requests**, **Blocked Threats**, **Redacted PII**, **Total Cost (USD)**.
- Kiểm tra huy hiệu góc phải trên: **`WORM Hash Chain: VERIFIED`** chứng tỏ toàn bộ lịch sử kiểm toán chưa từng bị chỉnh sửa.
- Kiểm tra trạng thái **Primary Circuit Breaker** (`CLOSED` = nhà cung cấp chính đang khỏe; `OPEN` = đang tự động chuyển dự phòng sang nhà cung cấp khác).

### Bước 3: Bật / Tắt luật bảo mật (`SecOps DLP`)
1. Chọn tab **SecOps DLP**.
2. Xem danh sách các rule đang chạy (`secret_openai_key`, `pii_credit_card`, `pii_email`, `injection_override`,...).
3. Bấm **Disable** hoặc **Enable** ở cột cuối để bật/tắt rule. Thay đổi có hiệu lực ngay lập tức trên toàn bộ Gateway nhờ đồng bộ qua Redis Pub/Sub.

### Bước 4: Phê duyệt lệnh AI Agent & Đơn khiếu nại (`HITL & Appeals`)
1. Chọn tab **HITL & Appeals**.
2. **Phê duyệt Tool Agent (`HITL Tool Firewall Queue`):**
   - Các hành động rủi ro cao của AI Agent (như gửi email ra ngoài, xóa dữ liệu) sẽ dừng ở trạng thái `PENDING` (chờ tối đa 72 giờ).
   - Kiểm tra tên người yêu cầu (`Actor`), tên công cụ (`Tool`) và bấm **Approve** hoặc **Reject**.
   - **Quy tắc Separation of Duties (SoD):** Bạn không thể tự duyệt lệnh do chính tài khoản của mình gửi lên (hệ thống chặn lỗi `403 sod_violation`).
3. **Duyệt khiếu nại mở khóa (`Employee Quarantine Appeals`):**
   - Đọc lý do của nhân viên và bấm **Unblock** (tự động mở khóa key + reset `risk_score = 0`) hoặc **Reject**.

### Bước 5: Cấp Key, Xuất Chi Phí & Ngắt Khẩn Cấp (`IAM & FinOps`)
1. Chọn tab **IAM & FinOps**.
2. **Cấp 1 Key mới:** Nhập tên nhân viên/ứng dụng, phòng ban, mức Clearance (`1–3`), ngân sách tháng (`USD`) → bấm **Issue Key**. Hãy sao chép và gửi key `agw_...` cho nhân viên ngay vì key chỉ hiện **1 lần duy nhất**.
3. **Tải báo cáo chi phí cuối tháng:** Bấm **Download Chargeback CSV** để tải file Excel/CSV thống kê tổng token và chi phí USD theo từng key, model và tenant.
4. **Ngắt khẩn cấp cả phòng ban (`Department Kill-Switch`):**
   - Khi phát hiện sự cố lộ key hàng loạt ở một phòng ban (ví dụ `sales`), nhập tên phòng ban vào ô bên dưới và bấm nút đỏ **Department Kill-Switch**. Toàn bộ key của phòng đó sẽ bị vô hiệu hóa ngay lập tức.

---

## Phần 3: Dành cho Kiểm toán viên (Auditor) & Quản trị RAG

![Hướng dẫn Compliance Auditor và RAG Simulator](./assets/guide-audit-rag.svg)

### 1. Kiểm tra Audit Log & Break-Glass Unmask (`WORM Audit`)
1. Chọn tab **WORM Audit**.
2. Các yêu cầu sạch (`ALLOWED`, `CACHE_HIT`) không lưu nội dung prompt để bảo vệ quyền riêng tư nhân viên (`SEC-07 Zero-Content`).
3. Bấm **Export JSON** để tải toàn bộ log kiểm toán về lưu trữ.
4. Khi cần điều tra một sự cố bị chặn/che (`BLOCKED`/`REDACTED`), bấm **Unmask** ở dòng tương ứng → nhập lý do kiểm toán (bắt buộc **>= 10 ký tự**, ví dụ `INC-2026-102 audit review`). Hành động mở khóa này cũng được ghi vĩnh viễn vào `audit_logs` (`BREAK_GLASS_UNMASK`).

### 2. Nạp tài liệu & Kiểm thử chống rò rỉ (`RAG Simulator`)
1. Chọn tab **RAG Simulator**.
2. **Nạp tài liệu mới:** Nhập tiêu đề, phòng ban (ví dụ `finance`), mức bảo mật (`3`), dán nội dung → bấm **Chunk & Ingest**. Hệ thống tự động cắt đoạn có gối đầu (overlap) và tạo vector nhúng.
3. **Giả lập kiểm tra rò rỉ (Zero-Leak Test):**
   - Nhập `Actor Dept = engineering`, `Clearance = 1`, câu hỏi liên quan tới tài liệu `finance` ở trên → bấm **Simulate Search**.
   - Kết quả trả về bắt buộc phải là `[]` (rỗng), chứng minh tầng PostgreSQL `FORCE RLS` đã chặn hoàn toàn truy cập chéo phòng ban.

---

## Phần 4: Dành cho Developer & Platform Ops (API & SDK)

### 1. Tích hợp OpenAI SDK (Python / Node)
Chỉ cần đổi `base_url` sang `http://localhost:8090/v1` (hoặc `http://localhost:3000/v1` qua Nginx) và truyền Virtual Key:
```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8090/v1", api_key="agw_live_your_key")
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    stream=True,
    messages=[{"role": "user", "content": "Tóm tắt chính sách bảo mật Q4"}],
    extra_body={
        "use_rag": True,
        "allowed_regions": ["EU", "LOCAL"],
        "require_zdr": True
    }
)
for chunk in resp:
    print(chunk.choices[0].delta.content or "", end="")
```

### 2. Các API quản trị nâng cao (Control Plane `:8091`)
- **Nhập danh sách nhân viên hàng loạt (Bulk CSV Import):** `POST /api/keys/bulk-import` với nội dung CSV (`name,tenant_id,department,clearance,rpm_limit,monthly_budget_usd`).
- **Quản lý Tenant & Alert Webhooks:** `GET/POST /api/tenants` và `GET/POST /api/webhooks` (nhận cảnh báo realtime khi có `CRITICAL_LEAK`, `AUTO_QUARANTINE`, `TOOL_PENDING`, `BUDGET_80`).
- **Giám sát sức khỏe Data Plane:** `GET http://localhost:8090/readyz` và Prometheus metrics tại `GET http://localhost:8090/metrics`.

---

## Phần 5: Tra cứu nhanh mã lỗi thường gặp

| Mã HTTP / Tín hiệu | Ý nghĩa | Cách xử lý |
| :--- | :--- | :--- |
| `401 missing_api_key` / `invalid_api_key` | Thiếu Virtual Key hoặc key đã bị thu hồi | Kiểm tra lại key hoặc liên hệ Quản lý cấp lại |
| `402 budget_exceeded` | Đã tiêu hết ngân sách USD tháng của key | Yêu cầu Dept Manager tăng `monthly_budget_usd` |
| `403 secops_policy_violation` | Nội dung chứa API key, thẻ tín dụng hoặc Prompt Injection | Chạy `DLP Inspect Only` để xem rule vi phạm; gửi **Appeal** nếu chặn nhầm |
| `403 residency_policy_violation` | Không có provider nào đạt chuẩn vùng (`allowed_regions`) + `require_zdr` | Bật Ollama local (`LOCAL`, ZDR=true) hoặc điều chỉnh policy |
| `403 sod_violation` / `forbidden_role` | Tự duyệt lệnh của chính mình hoặc sai vai trò RBAC | Nhờ SecOps Manager khác duyệt, hoặc đổi vai trò ở Persona Switcher |
| `429 rate_limited` | Vượt quá giới hạn RPM/phút | Đợi theo header `Retry-After: 60` |
| `data: [TERMINATED_DLP]` | Phản hồi stream từ LLM bị lộ secret và bị 64B Holdback ngắt | Kiểm tra tab **WORM Audit** (`OUTPUT_DLP_BLOCKED`) |
