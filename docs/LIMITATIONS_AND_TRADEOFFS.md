# AegisAI — Limitations, Trade-offs & Non-Goals

Một hệ thống Enterprise đáng tin cậy phải nói rõ **giới hạn hiện tại và sự đánh đổi kỹ thuật** để đội ngũ triển khai không hiểu nhầm năng lực của sản phẩm.

---

## 1. Các đánh đổi kỹ thuật (Engineering Trade-offs)

1. **DLP dựa trên Canonicalization + Regex thay vì mô hình ML NER:**
   - *Lợi ích:* Độ trễ cực thấp (< 1ms/request), kết quả tất định (deterministic), không cần GPU hay phụ thuộc dịch vụ phân loại bên ngoài.
   - *Giới hạn:* Chặn rất chính xác các bí mật có cấu trúc (API keys, Private keys, Credit cards qua Luhn, Email, SĐT, Injection patterns) và biến thể NFKC/Base64/URL; nhưng sẽ bỏ sót thông tin nhạy cảm viết bằng văn xuôi tự do (ví dụ: *"lương tháng này của anh A là năm mươi triệu"*).

2. **SSE Streaming 64-Byte Holdback:**
   - *Lợi ích:* Chặn được secret bị LLM cắt qua 2–3 chunk SSE trước khi lọt xuống client.
   - *Giới hạn:* Giữ lại 64 byte cuối của stream làm tăng nhẹ độ trễ ở phần đuôi (~1–2 token) và giả định prefix/token nhạy cảm nằm trong cửa sổ 64 byte.

3. **Degraded Local Rate Limit khi Redis mất kết nối:**
   - *Lợi ích:* Giữ Gateway hoạt động liên tục (high availability) thay vì làm tê liệt toàn công ty khi Redis gặp sự cố.
   - *Giới hạn:* Nếu triển khai nhiều replica Gateway (`N` nodes), một key có thể dùng tối đa tới `N × RPM` trong thời gian Redis bị đứt kết nối, trước khi tự động đồng bộ lại khi Redis hồi phục.

4. **Embedding mặc định cho môi trường Offline/Test:**
   - `rag.Service` mặc định dùng `LocalHashEmbedder` (384 chiều) nếu chưa cấu hình `HTTPEmbedder` (OpenAI/Ollama). Trong môi trường production thực tế cần tìm kiếm ngữ nghĩa sâu, bắt buộc cấu hình `SetEmbedder(rag.NewHTTPEmbedder(...))` tới mô hình neural embedding.

---

## 2. Những gì KHÔNG nằm trong phạm vi (Non-Goals)
- **Không phải nền tảng train/fine-tune LLM:** AegisAI chỉ kiểm soát luồng suy luận (inference), công cụ (tools) và dữ liệu RAG.
- **Không thay thế Enterprise IdP:** Tài khoản admin hiện dùng JWT nội bộ với 4 vai trò mẫu; khi triển khai quy mô lớn nên tích hợp OIDC/SAML (Okta, Entra ID) ở tầng edge hoặc phát hành JWT chuẩn từ IdP.
- **Không phải EDR/Firewall tầng hệ điều hành:** AegisAI bảo vệ giao thức AI (HTTP/SSE/MCP tool calls), không giám sát tiến trình OS trên máy trạm nhân viên.
