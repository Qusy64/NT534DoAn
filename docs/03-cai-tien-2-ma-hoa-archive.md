# 03 — Cải tiến 2: xử lý file nén có mật khẩu (Interactive Archive Decryption)

## 1. Vấn đề

Mã nguồn gốc (`legacy/misp_mitmproxy.py`) xử lý mọi file `.zip` như sau:

```python
password = "infected"
command = ["7z", "x", f"-p{password}", filepath, f"-o{OUTPUT_PATH}"]
subprocess.run(command, check=True)
```

Mật khẩu bị gán cứng. Nếu kẻ tấn công nén payload bằng *bất kỳ* mật khẩu nào
khác, `7z` trả về lỗi, `check=True` ném ngoại lệ, và hàm `response()` của
mitmproxy chết giữa chừng — **file đi lọt mà không hề được quét**.

Đây đúng là kỹ thuật MITRE ATT&CK:

* **T1027** — Obfuscated Files or Information
* **T1560.001** — Archive Collected Data: Archive via Utility

Các Secure Web Gateway thương mại gọi cách xử lý đúng là *Interactive Archive
Decryption* / *Prompt User for Unscannable Files* (OPSWAT MetaDefender,
Zscaler ZIA, Netskope).

## 2. Giải pháp: hỏi mật khẩu ngay tại proxy

```
①  Trình duyệt tải hoa-don.zip
②  Addon đọc HEADER (không giải nén) → phát hiện cờ mã hoá
③  Giữ file trong kho cách ly, sinh session_id ngẫu nhiên 24 byte
④  Thử trước các mật khẩu phổ biến (infected, malware, 123456...)
⑤  Không mở được → trả về trang HTML có ô nhập mật khẩu (thay cho file)
⑥  Người dùng POST /amp/unlock {session_id, password}
⑦  Giải nén an toàn → đưa nội dung bên trong vào MISP → ML tĩnh → CAPE → ML động
⑧  Sạch   → trả lại ĐÚNG file gốc cho trình duyệt
    Độc hại → trang 403 kèm lý do
```

## 3. Bước ②: phát hiện mà không giải nén

### ZIP — bit 0 của *general purpose bit flag*

Theo đặc tả PKWARE APPNOTE.TXT, mỗi entry trong ZIP có trường
*general purpose bit flag*; **bit 0 = 1** nghĩa là entry đó được mã hoá. Python
phơi bày trường này qua `ZipInfo.flag_bits`, nên chỉ cần đọc central directory:

```python
for info in zf.infolist():
    if info.flag_bits & 0x1:      # bit 0
        return True
```

Cách này đúng cho **cả ZipCrypto cổ điển lẫn WinZip AES-256** — hai loại đều bật
bit 0, khác nhau ở phần mở rộng AES chứ không ở cờ.

### 7z — header có thể bị mã hoá

`7z a -mhe=on` mã hoá cả danh sách tên file. `py7zr` khi đó ném
`PasswordRequired` ngay lúc mở; trường hợp nhẹ hơn thì `needs_password()` trả về
True. Cả hai được quy về `ArchiveInfo(is_encrypted=True, header_encrypted=...)`.

### RAR — nhận diện bằng magic + `needs_password()`

Magic `Rar!\x1a\x07\x00` (RAR4) / `Rar!\x1a\x07\x01\x00` (RAR5), sau đó hỏi
`rarfile.RarFile.needs_password()` nếu có binary `unrar`.

Hiện thực: [`src/amp/archive/detect.py`](../src/amp/archive/detect.py).
Hàm `inspect_archive()` **không bao giờ ném ngoại lệ** — mọi sự cố đi vào
`ArchiveInfo.error` để proxy còn đường xử lý.

## 4. Bước ③: kho cách ly

| Rủi ro | Biện pháp |
|---|---|
| Người khác đoán được phiên của nạn nhân | `secrets.token_urlsafe(24)` — 192 bit ngẫu nhiên mật mã |
| Path traversal qua `session_id` | Khớp regex `^[A-Za-z0-9_-]{16,64}$` + kiểm tra `is_relative_to()` |
| Tên file độc (`../../etc/cron.d/x`) | `sanitise_filename()` — chỉ giữ basename, lọc ký tự |
| File cách ly nằm lại mãi trên đĩa | TTL (mặc định 900 s) + `purge_expired()` |
| Brute-force mật khẩu qua form | Đếm số lần thử, mặc định tối đa 5 lần rồi chặn |
| File cách ly bị user khác trên máy đọc | `chmod 0700` thư mục, `0600` file |

Hiện thực: [`src/amp/archive/quarantine.py`](../src/amp/archive/quarantine.py).

## 5. Bước ⑦: giải nén an toàn

Giải nén là hành động nguy hiểm nhất của cải tiến này — ta đang **chủ động mở
một gói do người lạ gửi đến**. Ba lớp bảo vệ, mỗi lớp có test riêng:

| Tấn công | Phòng thủ | Test |
|---|---|---|
| **Zip-slip** (`../../etc/passwd`, đường dẫn tuyệt đối, `C:\`) | Kiểm tra mọi tên entry *trước khi* ghi; từ chối cả archive | `test_zip_slip_entry_is_rejected`, `test_absolute_path_entry_is_rejected` |
| **Decompression bomb** | ZIP và RAR: đếm từng chunk, dừng ngay khi vượt. 7z: kiểm tra kích thước khai báo trước và dung lượng thật ngay sau khi giải nén (py7zr không cho đọc theo luồng) | `test_decompression_bomb_is_rejected`, `test_7z_size_limit` |
| **Quá nhiều entry** | Giới hạn `max_entries` (mặc định 500) | `test_too_many_entries_is_rejected` |
| Sai mật khẩu | Không ghi file nào ra đĩa; trả `WRONG_PASSWORD` rõ ràng | `test_extract_zipcrypto_with_wrong_password` |
| **Va chạm byte kiểm tra của ZipCrypto** (1/256 mật khẩu sai vẫn lọt qua rồi làm vỡ tầng giải nén với `zlib.error`) | Bắt cả `zlib.error`; phân loại lỗi theo *đã có mật khẩu hay chưa* thay vì dò chuỗi thông báo lỗi | `test_zipcrypto_check_byte_collision_does_not_crash` |
| **Gói nén lồng nhau** (zip trong zip để làm mù hệ thống chỉ bóc một lớp) | Đệ quy tới `AMP_MAX_NESTED_DEPTH` lớp; lồng sâu hơn hoặc lồng có mật khẩu riêng → WARN | `test_zip_inside_zip_is_unpacked_and_scanned` |
| **Brute-force song song** vượt giới hạn 5 lần thử | Bộ đếm được bảo vệ bằng khoá file `fcntl.flock` | `test_concurrent_attempts_are_all_counted` |

Hiện thực: [`src/amp/archive/extract.py`](../src/amp/archive/extract.py).
ZIP dùng `pyzipper` (hỗ trợ cả ZipCrypto lẫn AES), 7z dùng `py7zr`, RAR dùng `rarfile`.

## 6. Bảo mật của chính trang hỏi mật khẩu

* **Chống XSS** — tên file do máy chủ bên ngoài đặt; mọi giá trị động đều qua
  `html.escape()` trước khi chèn vào HTML (`amp/proxy/pages.py`), có test riêng.
* **Mật khẩu không bao giờ được ghi log** — chỉ dùng trong bộ nhớ và chuyển
  tiếp cho CAPE qua tham số `options`.
* **Không tự quét lại phản hồi của chính mình** — header `X-AMP-Handled` ngăn
  vòng lặp vô tận (lỗi này được test e2e phát hiện, xem [06](06-kiem-thu-va-ket-qua.md)).

## 7. Tài liệu tham khảo

* PKWARE APPNOTE.TXT — đặc tả định dạng ZIP, general purpose bit flag
* Python `zipfile.ZipInfo.flag_bits` — https://docs.python.org/3/library/zipfile.html#zipfile.ZipInfo.flag_bits
* OPSWAT MetaDefender — Processing Encrypted Archives — https://www.opswat.com/docs/mdkiosk/operating/processing-encrypted-archives
* Zscaler ZIA — Malware Protection Security Exceptions — https://help.zscaler.com/zia/configuring-security-exceptions-malware-protection-policy
* Netskope — Alert/Block upon detection of password protected files — https://docs.netskope.com/en/alert-block-upon-detection-of-password-protected-files
* MITRE ATT&CK T1027 — https://attack.mitre.org/techniques/T1027/
* MITRE ATT&CK T1560.001 — https://attack.mitre.org/techniques/T1560/001/
* mitmproxy `http.Response` API — https://docs.mitmproxy.org/stable/api/mitmproxy/http.html#Response
