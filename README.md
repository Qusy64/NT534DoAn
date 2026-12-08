# NT534 — Advanced Malware Protection Gateway (AMP) v2

Nâng cấp đồ án **Advanced Malware Protection** (Nhóm 10, môn NT534) với ba cải tiến:

| # | Cải tiến | Trạng thái |
|---|---|---|
| 1 | **Cuckoo Sandbox 2.0.7 → CAPEv2** (REST `/apiv2`, MITRE ATT&CK, config extractor) | ✅ |
| 2 | **Hỏi mật khẩu giải nén ngay tại proxy** cho file nén có mã hoá | ✅ |
| 3 | **Machine Learning 2 tầng + hợp nhất**, bật/tắt bằng một biến môi trường | ✅ |

Mã nguồn gốc được giữ nguyên trong [`legacy/`](legacy/) để đối chiếu trong báo cáo.

---

## Công tắc ML: một mã nguồn, hai phiên bản đồ án

```ini
# .env
AMP_ML_ENABLED=0   # ĐỒ ÁN THỰC HÀNH — chạy bằng luật, không cần scikit-learn
AMP_ML_ENABLED=1   # ĐỒ ÁN MÔN HỌC   — bật 2 tầng ML + hợp nhất
```

Hai cải tiến 1 và 2 hoạt động đầy đủ ở **cả hai** chế độ. Khi tắt ML, gói
`amp.ml` thậm chí không được import — có test chạy trong tiến trình riêng để
chứng minh điều đó.

---

## Triển khai CAPEv2

```bash
make cape-preflight   # máy có đủ điều kiện không (CPU ảo hoá, RAM, đĩa)
make cape-fetch       # tải script cài đặt chính thức về để ĐỌC rồi tự chạy
make cape-verify      # CAPE đã chạy chưa, AMP nối được chưa
make cape-doctor      # chẩn đoán khi không kết nối được
```

Không có lệnh `install` tự động: bước cài chính là chạy script của bên thứ ba
với quyền root, và việc tạo máy ảo Windows bắt buộc phải làm tay (chọn ảnh,
cấu hình mạng, chụp snapshot sạch). Chi tiết: [docs/05](docs/05-trien-khai.md).

## Cài đặt nhanh

```bash
git clone https://github.com/TuanHung1149/NT534DoAn.git && cd NT534DoAn
python3 -m venv .venv && source .venv/bin/activate

make install          # bản không ML
# hoặc
make install-ml       # bản có ML

cp .env.example .env  # sửa IP/khoá theo phòng lab
```

Phụ thuộc hệ thống: `sudo apt install -y p7zip-full unrar`

## Huấn luyện mô hình (chỉ khi bật ML)

```bash
make dataset        # tải tập ClaMP (5.210 mẫu PE đã gán nhãn)
make train-all      # -> models/static_pe.joblib + models/dynamic_behaviour.joblib
```

## Chạy

```bash
make run            # proxy ở chế độ luật  (cổng 8080)
make run-ml         # proxy ở chế độ ML
make info           # xem cấu hình + trạng thái model
```

Trên máy khách:

```bash
export http_proxy=http://<IP-gateway>:8080
echo "<IP-gateway> amp.local" | sudo tee -a /etc/hosts   # cho trang nhập mật khẩu
```

## Quét một file không cần proxy

```bash
python -m amp.cli scan mau.exe
python -m amp.cli scan goi-nen.zip --password 'BiMat@2026'
python -m amp.cli scan mau.exe --json
```

## Kiểm thử

```bash
make test        # 411 test
make test-e2e    # chỉ test đầu-cuối (mitmdump thật + HTTP thật)
make coverage    # 87%
make adversarial # đo độ bền của mô hình trước kỹ thuật né tránh
make ablation    # bao nhiêu phần của điểm số là thiên lệch tập dữ liệu
make benchmark   # so sánh hệ thống cũ vs mới trên dữ liệu đồ án cũ
```

---

## Luồng hoạt động

```
Máy Kali ──HTTP──► MITMProxy addon
                        │
                        │ ① đọc header archive (không giải nén)
                        ├────► có mật khẩu? ──► giữ trong kho cách ly
                        │                        └─► TRANG HỎI MẬT KHẨU        ← cải tiến 2
                        │                              └─► POST /amp/unlock
                        │ ② SHA256 ──► MISP / VirusTotal → trùng thì chặn ngay
                        │ ③ [ML tĩnh]  PE header → p_static   (~10 ms)          ← cải tiến 3
                        │ ④ CAPEv2 REST /apiv2/tasks/create/file/               ← cải tiến 1
                        │ ⑤ [ML động]  hành vi  → p_dynamic                     ← cải tiến 3
                        │ ⑥ hợp nhất  0.35·p_tĩnh + 0.65·p_động
                        ▼
              ALLOW (trả file) · WARN (trang cảnh báo) · BLOCK (403 + lý do)
```

Các bước trong `[ ]` chỉ chạy khi `AMP_ML_ENABLED=1`.

## Kết quả — cả hai mô hình đều huấn luyện trên dữ liệu thật

| Tầng | Tập dữ liệu | Số mẫu | Accuracy | ROC-AUC | Ngưỡng tại FPR 1% |
|---|---|---|---|---|---|
| Tĩnh (PE header) | ClaMP | 5.210 | 0.9933 | 0.9994 | 0.591 → bắt 99.45% |
| Động (hành vi) | MalBehavD-V1 (Cuckoo thật) | 2.570 | 0.9553 | 0.9808 | 0.887 → bắt 93.00% |

Ngưỡng **không đặt tay**: suy ngược từ ràng buộc "được phép chặn nhầm bao nhiêu
phần trăm file lành tính".

> **Đọc cho đúng:** nghiên cứu loại bỏ đặc trưng (`make ablation`) cho thấy 14
> đặc trưng kiểu *"file này có được build tử tế không"* một mình đã đạt 93.67%
> trên ClaMP. Con số 99% đo được rằng pipeline hoạt động đúng, **không** đo
> được năng lực phát hiện ngoài thực tế. Chi tiết:
> [docs/04 §8](docs/04-cai-tien-3-machine-learning.md).

## Hệ thống mới tốt hơn cũ bao nhiêu?

Chạy cả hai trên **chính mẫu và kết quả VirusTotal của đồ án cũ** (`make benchmark`):

| | Bắt đúng | Bỏ lọt |
|---|---|---|
| Hệ thống **cũ** | 1/3 | 2 |
| Hệ thống **mới** | 3/3 | 0 |

Mẫu `a205...` trong chính demo của nhóm bị Cuckoo chấm **0.0 điểm** trong khi
VirusTotal xác nhận **52/74 engine** là `trojan.stealer`. Chi tiết và hai lỗi
khác của hệ thống cũ: [docs/07](docs/07-doi-chieu-cu-moi.md).

---

## Tài liệu

| | |
|---|---|
| [00 — Tổng quan](docs/00-tong-quan.md) | Hiện trạng, ba điểm yếu, ba cải tiến |
| [01 — Kiến trúc](docs/01-kien-truc.md) | Sơ đồ, các gói, luồng dữ liệu |
| [02 — Cải tiến 1: CAPEv2](docs/02-cai-tien-1-cape.md) | So sánh, ánh xạ API, lộ trình |
| [03 — Cải tiến 2: archive mã hoá](docs/03-cai-tien-2-ma-hoa-archive.md) | Header, kho cách ly, phòng thủ |
| [04 — Cải tiến 3: ML](docs/04-cai-tien-3-machine-learning.md) | Đặt ML ở đâu, đặc trưng, kết quả |
| [05 — Triển khai](docs/05-trien-khai.md) | Cài đặt, cấu hình, kịch bản demo |
| [06 — Kiểm thử](docs/06-kiem-thu-va-ket-qua.md) | 411 test, các lỗi do e2e và agent rà soát tìm ra |
| [07 — Đối chiếu cũ/mới](docs/07-doi-chieu-cu-moi.md) | Bằng chứng hệ thống mới tốt hơn, trên dữ liệu thật |
| [08 — Testcase dữ liệu ngoài](docs/08-testcase-du-lieu-ngoai.md) | MalwareBazaar, EMBER2024, 150 báo cáo CAPEv2 thật (`make tc2`/`tc3`/`tc4`) |
| [09 — Hướng dẫn demo](docs/09-huong-dan-demo.md) | Kịch bản trình bày từng bước để seminar hoặc quay video |
| [10 — Kịch bản quay video](docs/10-kich-ban-quay-video.md) | Bảy cảnh quay kèm lời thoại, và cách tự ghi terminal thành MP4/GIF |

## ⚠️ Cảnh báo bảo mật quan trọng

Mã nguồn gốc chứa **hai khoá API thật** nằm cứng trong file (`misp_mitmproxy.txt`,
`cuckoo.txt`). Trong repo này chúng đã được che, nhưng **phải coi là đã lộ** và
cần thu hồi, cấp lại. Xem [docs/06](docs/06-kiem-thu-va-ket-qua.md) §5.

## Cấu trúc thư mục

```
src/amp/        mã nguồn (archive · intel · sandbox · ml · verdict · proxy)
tests/          unit (269) · integration (27) · e2e (39)
docs/           tài liệu cho báo cáo
legacy/         mã nguồn + dữ liệu gốc của đồ án, để đối chiếu
models/         mô hình đã huấn luyện (.joblib)
scripts/        tải dữ liệu, gán nhãn bằng VirusTotal
```
