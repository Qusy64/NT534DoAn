# 02 — Cải tiến 1: thay Cuckoo Sandbox v2.0.7 bằng CAPEv2

## 1. Vì sao phải thay

| Tiêu chí | Cuckoo v2.0.7 (hiện trạng) | CAPEv2 (đề xuất) |
|---|---|---|
| Ngôn ngữ / HĐH | Python 2.7 (EOL 2020) → bắt buộc nuôi riêng máy **Ubuntu 18.04** | Python 3 → chạy chung **Ubuntu 22.04/24.04** với MISP, MITMProxy, Nessus |
| Ảo hoá | VirtualBox — dấu vết máy ảo lộ qua Registry/BIOS/MAC/CPUID | KVM/QEMU + `kvm-qemu.sh` (doomedraven) vá chuỗi định danh phần cứng |
| Theo dõi | API hooking user-mode cơ bản | Debugger tích hợp `capemon`, đặt breakpoint động trên bộ nhớ |
| Bóc packer | Thủ công / dựa vào `procmemdump=yes` | **Tự động** bắt payload ngay khi mã độc vừa giải mã trong RAM |
| Trích xuất cấu hình | Không có | **`CAPE.configs`**: C2, mutex, khoá RC4/AES, botnet ID của hàng trăm họ |
| Chuẩn hoá | Danh sách API/Registry thô | **`ttps`** ánh xạ MITRE ATT&CK + YARA/Capa |

Bằng chứng từ chính báo cáo của nhóm: mẫu `a205b3000e...` có `info.score = 0.0`
(xem `legacy/openai_remediation/data/cuckoo_a205.json`) — mẫu chạy trong sandbox
nhưng Cuckoo không ghi nhận được hành vi đáng kể. Đây đúng là kịch bản
anti-VM / packer mà CAPEv2 sinh ra để xử lý.

## 2. Ánh xạ API: cũ → mới

| Việc cần làm | Cuckoo 2.0.7 | CAPEv2 |
|---|---|---|
| Nộp mẫu | `POST /tasks/create/file` | `POST /apiv2/tasks/create/file/` |
| Xác thực | `Authorization: Bearer <token>` | `Authorization: Token <token>` |
| Biết đã xong | *đọc file `cuckoo.log`* | `GET /apiv2/tasks/status/<id>/` → `"reported"` |
| Lấy báo cáo | `GET /tasks/report/<id>` | `GET /apiv2/tasks/get/report/<id>/json/` |
| Mật khẩu archive | `options=password=...` | `options=password=...` (giữ nguyên) |

Hiện thực: [`src/amp/sandbox/cape.py`](../src/amp/sandbox/cape.py).
Bản Cuckoo vẫn còn trong [`cuckoo_legacy.py`](../src/amp/sandbox/cuckoo_legacy.py)
để chạy lại kịch bản demo cũ khi cần so sánh — đổi `AMP_SANDBOX_BACKEND=cuckoo`.

## 3. Chuẩn hoá báo cáo

Hai định dạng được quy về một kiểu `SandboxReport`:

| Trường | Nguồn CAPE | Nguồn Cuckoo |
|---|---|---|
| `score` | `malscore` | `info.score` |
| `signatures` | `signatures[]` | `signatures[]` |
| `ttps` | `ttps[].ttp` → `("T1055", ...)` | **rỗng** (Cuckoo không có) |
| `malware_families` | `detections[].family` + khoá của `CAPE.configs` | `signatures[].families` |
| `c2_indicators` | `CAPE.configs[*][*].{C2,address,domains,...}` | **rỗng** |

Nhờ vậy tầng quyết định (`verdict/`) và tầng trích xuất đặc trưng ML
(`ml/features_dynamic.py`) viết một lần, dùng cho cả hai sandbox. Khi chạy
Cuckoo, các đặc trưng `n_ttps`, `n_c2_indicators`, `n_families` đơn giản bằng 0
— và đó chính là cách đo được CAPEv2 đóng góp thêm bao nhiêu thông tin.

## 4. Tác động lan toả lên các thành phần khác

* **MISP** — `CAPE.configs` cho IOC chất lượng cao (C2 dự phòng nằm cứng trong
  mã) ngay cả khi máy ảo chạy `route=none` và mã độc không kết nối ra ngoài.
* **MITMProxy** — nhận được tên họ mã độc thay vì chỉ "có hành vi đáng ngờ", nên
  trang chặn giải thích được cho người dùng.
* **Báo cáo OpenAI** (`legacy/openai_remediation/`) — thay vì nhồi JSON thô đầy
  `kernel32.dll`, prompt nhận `ttps` chuẩn MITRE và `cape.configs` đã giải mã →
  giảm hiện tượng ảo giác của mô hình ngôn ngữ.

## 5. Lộ trình triển khai

1. **Ảo hoá chống phát hiện** — thay VirtualBox bằng KVM/QEMU, chạy
   [`kvm-qemu.sh`](https://github.com/doomedraven/Tools/blob/master/Virtualization/kvm-qemu.sh)
   để vá BIOS/ACPI/ổ đĩa/card mạng thành tên phần cứng thật.
2. **Cài CAPEv2** — theo [tài liệu chính thức](https://capev2.readthedocs.io/en/latest/),
   máy ảo Windows 10 gắn `agent.py` bản Python 3.
3. **Đổi cấu hình** — `AMP_SANDBOX_BACKEND=cape`, `AMP_CAPE_URL`, `AMP_CAPE_TOKEN`.
   Không phải sửa dòng mã nào khác.
4. **Gộp hạ tầng** — gỡ máy Ubuntu 18.04; MISP, MITMProxy, CAPEv2, Nessus về
   cùng một nền Ubuntu 22.04.

## 6. Tài liệu tham khảo

* Mã nguồn CAPEv2 — https://github.com/kevoreilly/CAPEv2
* Tài liệu kiến trúc & REST API — https://capev2.readthedocs.io/en/latest/
* Script KVM/QEMU chống anti-VM — https://github.com/doomedraven/Tools/blob/master/Virtualization/kvm-qemu.sh
* Cuckoo 2.0.7 REST API (để đối chiếu) — https://cuckoo.readthedocs.io/en/latest/usage/api/
