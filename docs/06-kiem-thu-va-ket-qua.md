# 06 — Kiểm thử và kết quả

## 1. Ba tầng kiểm thử

| Tầng | Số test | Chạy cái gì thật | Lệnh |
|---|---|---|---|
| **Unit** | 200 | Logic từng module, file nén thật do `zip`/`7z` tạo ra, báo cáo Cuckoo thật của đồ án | `make test-unit` |
| **Tích hợp** | 19 | Toàn bộ pipeline với sandbox/threat-intel giả lập trong tiến trình | `make test-unit` |
| **Đầu-cuối (e2e)** | 18 | **Tiến trình `mitmdump` thật**, HTTP thật, server CAPEv2 giả lập **nói đúng REST API thật** | `make test-e2e` |
| **Tổng** | **237** | | `make test` |

Độ bao phủ: **88%** (yêu cầu tối thiểu 80%).

```
TOTAL                               1844 stmts   170 miss   496 branch   88%
```

## 2. E2E kiểm chứng những gì

`tests/e2e/test_e2e_gateway.py` dựng một phòng lab thu nhỏ:

```
requests ──proxy──► mitmdump (tiến trình riêng, nạp addon thật)
                        │
                        ├──► OriginServer   (HTTP thật, phát file)
                        └──► FakeCapeServer (HTTP thật, nói /apiv2/... của CAPEv2)
```

| Test | Khẳng định điều gì |
|---|---|
| `test_normal_web_page_is_untouched` | Trang web thường không bị đụng tới |
| `test_clean_download_arrives_byte_identical` | File sạch về đến client **nguyên vẹn từng byte** |
| `test_malicious_download_is_blocked_with_403` | Mã độc bị chặn 403 |
| `test_cape_really_received_the_sample` | CAPE **thật sự** nhận được mẫu, đúng header `Authorization: Token ...` |
| `test_block_page_quotes_the_cape_findings` | Trang chặn trích đúng tên họ, C2, mã MITRE lấy từ báo cáo CAPE |
| `test_encrypted_zip_returns_a_password_form` | ZIP khoá → trả form nhập mật khẩu |
| `test_wrong_password_is_rejected_and_counted` | Sai mật khẩu → đếm lùi số lần thử |
| `test_correct_password_unlocks_and_blocks_malware_inside` | Mở khoá xong, **mật khẩu được chuyển tiếp sang CAPE** qua `options` |
| `test_correct_password_on_clean_archive_returns_the_file` | Nội dung sạch → trả lại đúng file gốc |
| `test_session_cannot_be_reused_after_success` | Phiên dùng một lần |
| `test_forged_session_id_is_refused` | `session_id = "../../etc/passwd"` bị từ chối |
| `test_default_password_infected_needs_no_prompt` | Mẫu nén bằng `infected` được mở tự động, không làm phiền người dùng |

`tests/e2e/test_e2e_ml_mode.py` chạy **hai tiến trình mitmdump song song** trên
cùng một mẫu — một bật ML, một tắt — và kiểm tra rằng chỉ bản bật ML mới có
dòng "ML tĩnh (PE header): xác suất mã độc ...". Đây là bằng chứng công tắc ML
hoạt động ở mức hệ thống, không chỉ ở mức hàm.

## 3. Hai lỗi do e2e phát hiện mà unit test bỏ sót

Đây là lý do phải có tầng e2e. Cả hai lỗi đều không thể lộ ra khi dùng mock.

### Lỗi 1 — addon tự quét lại phản hồi của chính nó (nghiêm trọng)

**Triệu chứng:** nhập đúng mật khẩu, nội dung bên trong sạch, nhưng người dùng
nhận lại… **trang hỏi mật khẩu** thay vì file.

**Nguyên nhân:** mitmproxy vẫn gọi hook `response()` cho cả những phản hồi được
tạo ra trong hook `request()`. Addon trả file gốc kèm
`Content-Disposition: attachment` → `looks_like_download()` trả True → addon
quét lại chính file đó → lại phát hiện ZIP có mật khẩu → lại hỏi mật khẩu.
Một vòng lặp mà người dùng không bao giờ thoát ra được.

**Sửa:** mọi phản hồi do addon sinh ra đều gắn header `X-AMP-Handled: 1`;
`response()` thấy header này thì bỏ qua.
Test hồi quy: `test_addon_does_not_rescan_its_own_response`.

### Lỗi 2 — trang hỏi mật khẩu không hiện tên file

**Triệu chứng:** trang luôn hiển thị chữ "file nen" thay vì tên file thật.

**Nguyên nhân:** `AnalysisResult` cho trường hợp `NEED_PASSWORD` không mang
`artifact`, nên `pages.page_for()` rơi vào giá trị mặc định.

**Sửa:** pipeline gắn `FileArtifact` mô tả gói nén đang bị giữ vào kết quả.
Test hồi quy: `test_password_page_shows_the_real_filename`.

## 4. Một vấn đề bảo mật phát hiện khi viết test biên

Gói nén **không lấy ra được file nào** (gói hỏng, hoặc định dạng/biến thể mà thư
viện của ta không đọc được nhưng máy nạn nhân vẫn mở được) trước đây rơi vào
nhánh "rỗng" và được **cho qua im lặng**. Đó là một đường vòng: kẻ tấn công chỉ
cần tạo gói nén mà `rarfile`/`py7zr` đọc ra 0 entry.

Đã sửa theo đúng chính sách *unscannable file* của các Secure Web Gateway
thương mại: trả về **WARN** kèm lý do "không đọc được nội dung bên trong nên
không thể quét", thay vì ALLOW.
Test: `test_unreadable_archive_is_flagged_unscannable_not_allowed`.

## 5. Khoá API bị lộ trong mã nguồn gốc — cần xử lý

Quét bảo mật trên `legacy/` tìm thấy **hai khoá thật nằm cứng trong mã**:

| File gốc | Loại khoá | Trạng thái |
|---|---|---|
| `misp_mitmproxy.txt` (2 chỗ) | MISP API key | đã che trong repo |
| `cuckoo.txt` | Cuckoo API Bearer token | đã che trong repo |

Trong repo này cả hai đã được thay bằng `<<REDACTED_...>>`. **Nhưng chúng đã
từng tồn tại ở dạng rõ trong file nộp bài**, nên phải coi là đã lộ:

1. Vào MISP → Administration → List Auth Keys → thu hồi khoá cũ, cấp khoá mới.
2. Cấp lại API token của sandbox.
3. Khoá mới đặt trong `.env` (đã nằm trong `.gitignore`), không bao giờ commit.

Hệ thống mới đọc toàn bộ khoá từ biến môi trường qua `Settings.from_env()` —
không còn chỗ nào nhận giá trị mặc định là khoá thật.

## 6. Kết quả mô hình

### Tầng tĩnh (dữ liệu thật — ClaMP, 5.210 mẫu)

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 0.9914 |
| Precision / Recall / F1 (mã độc) | 0.9872 / 0.9963 / 0.9918 |
| ROC-AUC | 0.9996 |
| CV 5-fold | 0.9900 ± 0.0029 |

### Tầng động (bootstrap mô phỏng — **không dùng làm kết quả báo cáo**)

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 0.9367 |
| F1 (mã độc) | 0.9373 |
| ROC-AUC | 0.9386 |

Xem phần "đọc con số một cách trung thực" trong [04](04-cai-tien-3-machine-learning.md) §4.3 và §5.3.

## 7. Chạy lại toàn bộ

```bash
make install-dev
make dataset && make train-all
make test            # 237 test
make coverage        # báo cáo HTML trong htmlcov/
```
