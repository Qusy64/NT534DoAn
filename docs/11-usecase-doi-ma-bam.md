# 11 — UC-11: đổi mã băm thì tầng nào còn chặn được?

> Trạng thái: **đã chạy và đo**, bằng mẫu tổng hợp của chính đồ án.
> Chạy lại: `python3 scripts/demo_usecases.py --only UC11 --ml`

## Câu hỏi

Blocklist theo mã băm vỡ chỉ với **một bit** thay đổi — điều này ai cũng biết, không
phải phát hiện gì mới. Câu hỏi thật sự là: **khi lớp mã băm đã trượt, tầng hành vi
(CAPEv2 + ML động) có còn bắt được không?**

Đây là phép thử "phòng thủ nhiều lớp" — lý do chính để có sandbox chứ không chỉ có
threat intel.

## Cách đo

Hai mẫu **chỉ khác nhau đúng một byte** ở phần đuôi:

| | Nội dung | SHA-256 | Đăng ký trên threat intel |
|---|---|---|---|
| Bản gốc | `MALWARE + "UC11-BAN-GOC"` | `0da2803e9bc8921a…` | **có** |
| Bản đổi byte | như trên `+ \x00` | `a893981128d21107…` | **không** |

Vì phần thân giống hệt nhau nên **hành vi khi chạy là như nhau** — chỉ mã băm khác.
Nhờ vậy tách bạch được: lớp mã băm trượt vì *mã băm đổi*, không phải vì mẫu hiền đi.

## Kết quả đo được

| Bước | HTTP | Tầng quyết định | Sandbox có được dùng |
|---|---|---|---|
| Bản gốc | 403 | `threat_intel` | **không** (0,02 s) |
| Bản đổi byte | 403 | `rules` | **có** |

Lý do chặn bản đổi byte, lấy từ chính trang trả về:

```
VirusTotal: VirusTotal chua biet mau nay      <- lớp mã băm đã trượt
Sandbox: 33 canh bao, muc cao nhat = 7
Diem sandbox 9.6 >= nguong 6.0
Nhan dien ho ma doc: Trojan.Win32.Stealer
Trich xuat duoc C2: 185.11.61.125:28978
MITRE ATT&CK: T1055, T1547.001, T1555.003
```

**Kết luận chính:** đổi mã băm **không** thoát được. Lớp hành vi bắt lại.

## Nhưng ML thì không bắt — phải nói thẳng

Tài liệu bàn giao kỳ vọng `deciding_stage=FUSION` với cả hai thẻ ML có điểm. **Đo
thật thì không phải vậy:**

| Thẻ | Kết quả thật | Vì sao |
|---|---|---|
| `ML_STATIC` | **không có điểm** | mẫu tổng hợp không phải PE hợp lệ nên bỏ qua phân tích tĩnh |
| `ML_DYNAMIC` | xác suất mã độc **7,1% → clean** | dịch miền: mô hình huấn luyện trên Cuckoo, chấm báo cáo CAPE |
| Tầng quyết định | **`rules`**, không phải `fusion` | bộ luật đọc báo cáo CAPE và chặn |

Nghĩa là **ML không đóng góp gì vào lần chặn này** — bộ luật làm hết. Kết quả này
khớp với testcase 4: `ml_dynamic` bắt 66/150, và **0 mẫu nào chỉ riêng nó bắt được**.

Không nên trình bày UC-11 như "ML chặn được mã độc đã đổi mã băm". Nói đúng là:
**tầng hành vi chặn được; trong tầng đó, bộ luật mới là thứ ra quyết định.**

## Giới hạn của phép đo này

1. **Mẫu tổng hợp, không phải mã độc thật.** Báo cáo CAPE là bản cố định dựng sẵn,
   nên không đo được ML trên hành vi thật.
2. **Không đo được giá phải trả.** Sandbox giả lập trả ngay, nên chênh lệch
   0,02 s / 0,20 s là vô nghĩa. Với CAPE thật, bản đổi byte phải chờ trọn một lượt
   cho nổ (~5 phút) — đó mới là cái giá thật của việc mất lớp mã băm.
3. **`ML_STATIC` chưa bao giờ được chấm** vì mẫu không phải PE thật.

## Muốn đo với mẫu thật thì làm thế nào

Chỉ chạy **trong VM sandbox CAPE** của máy lab — đúng mục đích của sandbox. Không
giải nén trên laptop cá nhân, giữ nguyên mã hoá của gói tải về.

```bash
# trên máy lab, mẫu đã có sẵn trong kho của nhóm
python3 scripts/cape_batch.py --dir <thu-muc-mau> --label 1
python3 scripts/measure_fpr.py --malware-dir data/external/hf_cape/JSON
```

Khi đó `ML_STATIC` mới có điểm (vì là PE thật) và `ML_DYNAMIC` mới chấm trên hành vi
thật. Đó là lúc kiểm chứng được kỳ vọng `deciding_stage=FUSION`.

Đồ án **không** tạo công cụ biến đổi mẫu để né phần mềm diệt virus — việc đổi một
byte ở đây chỉ nhằm làm đổi SHA-256, tức là đánh đúng vào điểm yếu đã biết của tra
cứu khớp-chính-xác, không phải kỹ thuật né tránh.

## Liên quan

- [08 — testcase dữ liệu ngoài](08-testcase-du-lieu-ngoai.md) — EMBER2024 đo trên mã độc né tránh thật (recall 54,1%)
- [10 — kịch bản quay video](10-kich-ban-quay-video.md)
