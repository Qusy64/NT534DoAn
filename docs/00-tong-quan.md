# 00 — Tổng quan: từ đồ án thực hành lên đồ án môn học

## 1. Hệ thống gốc (Nhóm 10 — Advanced Malware Protection)

```
Máy Kali ──HTTP──► MITMProxy (Ubuntu 22.04) ──► Internet
                        │
                        ├─ lưu file, nếu .zip thì giải nén bằng mật khẩu CỨNG "infected"
                        ├─ SHA256 ──► MISP (10.81.36.10)   → trùng thì trả 403
                        └─ TCP socket :9999 ──► máy Cuckoo (Ubuntu 18.04)
                                                   ├─ wget file từ HTTP server
                                                   ├─ cuckoo submit
                                                   ├─ đọc vòng lặp /home/cuckoo/.cuckoo/log/cuckoo.log
                                                   ├─ curl REST /tasks/report/<id>
                                                   └─ luật tay: severity>2 hoặc đếm(severity==2)>2
```

Mã nguồn gốc được giữ nguyên trong [`legacy/`](../legacy/) để đối chiếu.

## 2. Ba điểm yếu và ba cải tiến tương ứng

| # | Điểm yếu của hệ thống gốc | Cải tiến | Tài liệu |
|---|---------------------------|----------|----------|
| 1 | Cuckoo v2.0.7 chạy Python 2.7 (EOL 2020), phải nuôi riêng một máy Ubuntu 18.04; không tự bóc packer; không có config extractor; không ánh xạ MITRE ATT&CK; biết task xong bằng cách **đọc file log** | Chuyển sang **CAPEv2** qua REST `/apiv2/...`, bỏ hẳn socket TCP và vòng lặp đọc log | [02](02-cai-tien-1-cape.md) |
| 2 | File nén có mật khẩu là **điểm mù**: code cũ chỉ thử đúng một mật khẩu `infected`, sai là bỏ qua — attacker chỉ cần đặt mật khẩu khác là đi lọt | Đọc **header** để biết archive có mã hoá, giữ file lại trong kho cách ly và **hỏi mật khẩu người dùng** ngay trên trình duyệt, rồi mới giải nén và phân tích | [03](03-cai-tien-2-ma-hoa-archive.md) |
| 3 | Kết luận độc hại/sạch dựa trên **2 ngưỡng do người đặt** (`severity > 2`, `đếm(severity==2) > 2`); mẫu `score: 0.0` trong chính báo cáo demo cho thấy luật này bỏ lọt | Thêm **2 tầng Machine Learning** (tĩnh trên PE header, động trên hành vi sandbox) + tầng hợp nhất, **bật/tắt được bằng một biến môi trường** | [04](04-cai-tien-3-machine-learning.md) |

## 3. Kiến trúc sau cải tiến

```
Máy Kali ──HTTP──► MITMProxy addon (amp.proxy.addon)
                        │
                        │ ① đọc header archive
                        ├────► có mật khẩu? ──► giữ trong kho cách ly
                        │                        └─► trả trang HTML hỏi mật khẩu
                        │                              └─► POST /amp/unlock → giải nén an toàn
                        │
                        │ ② SHA256 ──► MISP / VirusTotal     → trùng thì chặn ngay
                        │ ③ [ML tĩnh]  PE header → p_static   (~10 ms)
                        │ ④ CAPEv2 REST /apiv2/tasks/create/file/
                        │ ⑤ [ML động]  hành vi  → p_dynamic
                        │ ⑥ hợp nhất  → ALLOW / WARN / BLOCK + danh sách lý do
                        ▼
                  Trình duyệt nhận file, trang cảnh báo, hoặc trang chặn
```

Các bước ③⑤⑥ nằm trong ngoặc vuông: chúng **chỉ chạy khi `AMP_ML_ENABLED=1`**.

## 4. Hai phiên bản từ một mã nguồn

| | Đồ án **thực hành** | Đồ án **môn học** |
|---|---|---|
| Biến môi trường | `AMP_ML_ENABLED=0` | `AMP_ML_ENABLED=1` |
| Thư viện cần cài | `requirements.txt` | `requirements.txt` + `requirements-ml.txt` |
| Ra quyết định bằng | Luật ngưỡng (giống bản gốc, có bổ sung tín hiệu CAPE) | 2 mô hình ML + hợp nhất, bộ luật làm lưới an toàn |
| Gói `amp.ml` | **Không được import** (có test chứng minh) | Được nạp |
| Cả 3 cải tiến 1 & 2 | Vẫn đầy đủ | Vẫn đầy đủ |

Cách chuyển: sửa một dòng trong `.env` rồi khởi động lại `mitmdump`. Không đổi mã nguồn.

## 5. Mục lục tài liệu

| Tài liệu | Nội dung |
|---|---|
| [01 — Kiến trúc](01-kien-truc.md) | Sơ đồ, các gói, luồng dữ liệu, quyết định thiết kế |
| [02 — Cải tiến 1: CAPEv2](02-cai-tien-1-cape.md) | So sánh Cuckoo/CAPE, lộ trình chuyển đổi, ánh xạ API |
| [03 — Cải tiến 2: archive mã hoá](03-cai-tien-2-ma-hoa-archive.md) | Phát hiện bằng header, luồng hỏi mật khẩu, phòng thủ |
| [04 — Cải tiến 3: Machine Learning](04-cai-tien-3-machine-learning.md) | Đặt ML ở đâu và tại sao, đặc trưng, huấn luyện, kết quả |
| [05 — Triển khai](05-trien-khai.md) | Cài đặt trên lab, cấu hình, chạy thử |
| [06 — Kiểm thử & kết quả](06-kiem-thu-va-ket-qua.md) | Chiến lược test, số liệu, lỗi do e2e và agent rà soát phát hiện |
| [07 — Đối chiếu cũ/mới](07-doi-chieu-cu-moi.md) | Chạy luật cũ và hệ thống mới trên chính mẫu của đồ án cũ |
