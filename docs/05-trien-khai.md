# 05 — Triển khai

## 1. Sơ đồ phòng lab

| Máy | Hệ điều hành | Vai trò | IP (ví dụ) |
|---|---|---|---|
| Gateway | Ubuntu 22.04 | MITMProxy + AMP + MISP + Nessus | 10.81.36.10 |
| Sandbox | Ubuntu 22.04 | **CAPEv2** + KVM/QEMU + VM Windows 10 | 10.81.36.30 |
| Nạn nhân | Kali Linux | Trình duyệt, đi qua proxy | 10.81.36.20 |

So với bản gốc: **không còn máy Ubuntu 18.04** (CAPEv2 chạy Python 3).

## 2. Cài đặt

```bash
git clone https://github.com/TuanHung1149/NT534DoAn.git
cd NT534DoAn
python3 -m venv .venv && source .venv/bin/activate

# Bản ĐỒ ÁN THỰC HÀNH (không ML)
pip install -r requirements.txt

# Bản ĐỒ ÁN MÔN HỌC (có ML)
pip install -r requirements.txt -r requirements-ml.txt

cp .env.example .env     # rồi sửa theo lab
```

Phụ thuộc hệ thống: `p7zip-full` (7z), `unrar` (nếu cần đọc RAR).

```bash
sudo apt install -y p7zip-full unrar
```

## 3. Cấu hình `.env`

```ini
# ===== CÔNG TẮC ML =====
AMP_ML_ENABLED=0            # 0 = đồ án thực hành · 1 = đồ án môn học

# ===== SANDBOX =====
AMP_SANDBOX_BACKEND=cape    # cape | cuckoo
AMP_CAPE_URL=http://10.81.36.30:8000
AMP_CAPE_TOKEN=<token CAPEv2>

# ===== THREAT INTEL =====
AMP_MISP_URL=https://10.81.36.10
AMP_MISP_KEY=<khoá MISP>
AMP_MISP_VERIFY_CERT=0
AMP_VT_API_KEY=<tuỳ chọn>

# ===== ARCHIVE =====
AMP_DEFAULT_PASSWORDS=infected,malware,virus,123456
AMP_SESSION_TTL=900
```

> **Không bao giờ commit `.env`.** File này đã nằm trong `.gitignore`.
> Hai khoá API trong mã nguồn gốc (`legacy/`) đã bị che và **cần được thu hồi,
> cấp lại** — xem [06](06-kiem-thu-va-ket-qua.md) §5.

## 4. Triển khai CAPEv2

```bash
make cape-preflight     # kiểm tra CPU ảo hoá, /dev/kvm, RAM, đĩa, Python
make cape-fetch         # tải cape2.sh + kvm-qemu.sh chính thức về ~/cape-setup
```

`cape-fetch` **không chạy** hai script đó — nó in ra mã băm, đường dẫn và thứ
tự lệnh để bạn đọc trước rồi tự chạy. Chạy mù một script root tải từ Internet
là thói quen xấu, càng không nên có trong một đồ án về an toàn thông tin.

Thứ tự cài (script sẽ in lại):

1. `sudo ~/cape-setup/kvm-qemu.sh all $USER` — vá chuỗi định danh phần cứng ảo
2. `sudo ~/cape-setup/cape2.sh base` — cài CAPEv2
3. Tạo máy ảo Windows 10 + cài agent (**làm tay** — phải chọn ảnh, cấu hình
   mạng, chụp snapshot sạch)
4. `sudo systemctl enable --now cape cape-processor cape-web`
5. Tạo API token cho AMP — lệnh chính thức của CAPEv2:
   ```bash
   cd /opt/CAPEv2
   sudo -u cape poetry run python3 manage.py drf_create_token <tên_user>
   ```
   Nếu `conf/api.conf` có `token_auth_enabled = no` thì bỏ qua bước này —
   client trong `amp/sandbox/cape.py` chạy được cả hai kiểu (chỉ gửi header
   `Authorization: Token ...` khi `AMP_CAPE_TOKEN` có giá trị).
6. Chọn chế độ định tuyến mạng cho máy ảo phân tích trong `conf/routing.conf`:

   | Chế độ | Ý nghĩa | Dùng khi |
   |---|---|---|
   | `none` | Không định tuyến gì, **không cần chạy Rooter** | Đơn giản nhất, cài xong chạy luôn |
   | `drop` | Chặn sạch mọi lưu lượng ngoài CAPE | **An toàn nhất** |
   | `inetsim` | Trả về dịch vụ giả — mã độc tưởng mình đang online | **Tốt nhất để demo** (lộ nhiều hành vi, báo cáo đẹp) |
   | `internet` / `tor` / `vpn` / `wireguard` | Ra Internet thật | Cẩn thận, cần được phép |

   Lưu ý: ngay cả với `none`, CAPEv2 vẫn bóc được C2 từ bộ nhớ nhờ config
   extractor — đây chính là ưu điểm so với Cuckoo (xem [02](02-cai-tien-1-cape.md) §3.2).
7. `make cape-verify` — kiểm tra REST API trả lời, có máy ảo, AMP nối được

Hỏng ở đâu thì `make cape-doctor` (kiểm tra dịch vụ, cổng, tường lửa, log).

## 5. Huấn luyện mô hình (chỉ khi bật ML)

```bash
make dataset          # tải ClaMP về data/raw/
make train-static     # -> models/static_pe.joblib
make train-dynamic    # -> models/dynamic_behaviour.joblib (bootstrap mô phỏng)
```

Khi đã có kho báo cáo thật:

```bash
python scripts/label_reports_from_virustotal.py --reports-dir data/reports
python -m amp.ml.train_dynamic --reports-dir data/reports --labels data/reports/labels.csv
```

## 6. Chạy

```bash
make run              # mitmdump -s src/amp/proxy/mitm_entry.py --listen-port 8080
```

Trên máy Kali:

```bash
export http_proxy=http://10.81.36.10:8080
export https_proxy=http://10.81.36.10:8080
# cài chứng chỉ mitmproxy nếu cần kiểm tra HTTPS:
#   http://mitm.it  → tải và tin tưởng CA
```

Để trang hỏi mật khẩu hoạt động, máy khách phải phân giải được host nội bộ:

```bash
echo "10.81.36.10 amp.local" | sudo tee -a /etc/hosts
```

(Hoặc đổi `AMP_PROXY_UNLOCK_HOST` thành thẳng địa chỉ IP của gateway.)

## 7. Kiểm tra nhanh không cần proxy

```bash
python -m amp.cli info                          # xem cấu hình & trạng thái model
python -m amp.cli scan mau.exe                  # quét một file
python -m amp.cli scan goi.zip --password 'X'   # quét file nén có mật khẩu
python -m amp.cli scan mau.exe --json           # xuất JSON cho script khác
```

## 8. Kịch bản demo đề xuất

| # | Thao tác trên Kali | Kết quả mong đợi |
|---|---|---|
| 1 | Tải một file PDF bình thường | Tải về nguyên vẹn |
| 2 | Tải mẫu mã độc đã có trong MISP | Trang 403 "Trùng threat intelligence (MISP)" — **không** tốn 3 phút sandbox |
| 3 | Tải mẫu mã độc chưa biết | Chờ CAPE → trang 403 kèm tên họ, C2, mã MITRE |
| 4 | Tải `.zip` khoá mật khẩu | **Trang hỏi mật khẩu** (điểm mới) |
| 5 | Nhập sai mật khẩu 2 lần | "Mật khẩu không đúng. Còn N lần thử." |
| 6 | Nhập đúng, bên trong sạch | Nhận lại đúng file gốc |
| 7 | Nhập đúng, bên trong có mã độc | Trang 403 |
| 8 | Đổi `AMP_ML_ENABLED=1`, chạy lại #3 | Trang kết quả có thêm dòng "ML tĩnh (PE header): xác suất mã độc ..." |
| 9 | Tắt dịch vụ CAPE rồi tải lại #3 | Trang "hệ thống không quét được file này" — **không** im lặng cho qua |
| 10 | `make adversarial-real SAMPLES=~/mẫu` | Bảng điểm tụt theo từng thủ đoạn né tránh |

## 9. Vận hành

```bash
# dọn phiên cách ly quá hạn (thêm vào cron mỗi 10 phút)
python -c "from amp.config import Settings; from amp.archive.quarantine import QuarantineStore; \
s=Settings.from_env(); print(QuarantineStore(s.archive.quarantine_dir, s.archive.session_ttl).purge_expired())"
```
