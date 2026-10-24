# 07 — Đối chiếu trực diện: hệ thống cũ vs hệ thống mới

> Chạy lại bất cứ lúc nào: `make benchmark` (hoặc `make benchmark-ml`)

Cả cải tiến 3 dựa trên một tuyên bố: *hệ thống mới phán đoán tốt hơn luật
`severity > 2` của hệ thống cũ*. Tài liệu này là bằng chứng cho tuyên bố đó,
chạy trên **chính các mẫu và kết quả VirusTotal của đồ án cũ**.

## 1. Cách đối chiếu cho công bằng

Luật cũ được **tái hiện nguyên văn** trong
[`src/amp/verdict/legacy_rule.py`](../src/amp/verdict/legacy_rule.py), chép
đúng từ `legacy/cuckoo_socket_server.py`, **không sửa lỗi gì** — kể cả những
chỗ nó sai. Đối chiếu mà "dọn dẹp" luật cũ trước khi so thì không còn ý nghĩa.

Nhãn đúng lấy từ **VirusTotal thật** trong file của đồ án cũ
(`vt_7004.json`, `vt_a205.json`), ngưỡng ≥ 5 engine báo độc hại.

## 2. Kết quả

| Mẫu | Sự thật (VirusTotal) | Luật cũ | Hệ thống mới |
|---|---|---|---|
| `7004...` (báo cáo đầy đủ, 37 signature) | độc hại — 69/77, `trojan.teslacrypt` | Malicious ✅ | BLOCK ✅ |
| `a205...` (Cuckoo chấm **0.0 điểm**) | độc hại — 52/74, `trojan.stealer/fragtor` | **CRASH** ❌ | BLOCK ✅ |
| `7004...` (bản rút gọn sau `report_overall_cuckoo.py`) | độc hại — 69/77 | **CRASH** ❌ | BLOCK ✅ |

| | Bắt đúng | Bỏ lọt |
|---|---|---|
| Hệ thống **cũ** | 1/3 | 2 |
| Hệ thống **mới** | 3/3 | 0 |

> **Giới hạn phải nói rõ:** n = 3, và cả ba đều là mẫu độc hại — không có mẫu
> lành tính nào trong bộ này nên **không đo được tỷ lệ chặn nhầm**. Đây là một
> *case study* trên dữ liệu thật, không phải một thống kê. Khi có kho báo cáo
> CAPE của phòng lab thì chạy `make benchmark` với `--corpus` để có số liệu
> đủ lớn.

## 3. Ba vấn đề của hệ thống cũ mà đối chiếu này phơi ra

### 3.1 Mẫu `a205` — Cuckoo chấm 0.0 nhưng đó là Trojan Stealer thật

Mẫu này nằm ngay trong demo của nhóm. Cuckoo cho `info.score = 0.0`, không
signature nào kích hoạt. Luật cũ chỉ đọc `signatures` nên kết luận "Clean".

Nhưng mở chính báo cáo đó ra thì bằng chứng nằm sẵn:

```
regkey_written:
  HKEY_CURRENT_USER\...\CurrentVersion\Run\MicrosoftStartupData     ← T1547.001

file_opened / file_read: 402 đường dẫn trong
  ...\Google\Chrome\User Data\Default\Web Data-journal              ← T1555.003
  ...\Microsoft\Edge\User Data\Edge Wallet\...
```

Ghi khoá tự khởi động với cái tên giả dạng Microsoft, cộng với 402 lượt chạm
vào kho dữ liệu trình duyệt. VirusTotal: **52/74 engine**, nhãn
`trojan.stealer/fragtor`.

Đây chính là lý do bộ luật mới đọc thẳng `behavior.summary` thay vì chỉ tin
vào bộ chấm điểm signature của sandbox.

### 3.2 Báo cáo thiếu khoá `signatures` làm sập luồng xử lý

```python
dt = data['signatures']        # KeyError nếu báo cáo không có khoá này
```

Hai trong ba mẫu rơi vào trường hợp này (bản rút gọn của
`report_overall_cuckoo.py` **xoá hẳn** trường `signatures`). Trong bản gốc,
ngoại lệ bay ra giữa hàm `response()` của mitmproxy → luồng xử lý chết →
**không có phản hồi thay thế nào được đặt** → file đi thẳng tới người dùng.

Nghĩa là: lỗi này không chỉ làm hỏng kết quả, nó biến hệ thống thành
*fail-open*.

### 3.3 Điều kiện chặn của proxy cũ luôn đúng

`legacy/misp_mitmproxy.py`:

```python
if ("Clean" not in result) or ("Warning" not in result):
    flow.response = http.Response.make(403, result, ...)
```

`or` giữa hai phủ định ⇒ biểu thức **luôn đúng**:

| `result` | `"Clean" not in result` | `"Warning" not in result` | `or` |
|---|---|---|---|
| `"Clean"` | False | **True** | **True** → chặn |
| `"Warning"` | **True** | False | **True** → chặn |
| mô tả mã độc | **True** | **True** | **True** → chặn |

Mọi file không trùng MISP đều bị trả 403, kể cả file hoàn toàn sạch. Đúng ra
phải là `and`. Kiểm chứng trong
[`tests/unit/test_legacy_rule.py`](../tests/unit/test_legacy_rule.py)
(`test_proxy_condition_is_always_true`).

Hệ quả cho việc đọc kết quả demo cũ: hệ thống cũ "bắt được" mã độc một phần
là vì nó chặn tất cả mọi thứ.

## 4. Hệ thống mới bắt được `a205` bằng cách nào

Không phải bằng ML — bằng chính **bộ luật**, ở chế độ `AMP_ML_ENABLED=0`:

```
Hành vi: ghi khoá Registry tự khởi động cùng Windows (MITRE T1547.001);
         đọc kho mật khẩu / cookie của trình duyệt (MITRE T1555.003).
```

Ngưỡng là **≥ 2 dấu hiệu cùng lúc**, không phải 1. Lý do: một dấu hiệu đơn lẻ
quá yếu — trình cài đặt hợp pháp cũng ghi khoá Run, và chính trình duyệt cũng
đọc thư mục dữ liệu của nó. Chi tiết về cách chọn ngưỡng và số đo tỷ lệ dương
tính giả: [04 §7](04-cai-tien-3-machine-learning.md).

## 5. Tự chạy lại

```bash
make benchmark            # chế độ luật
make benchmark-ml         # bật ML

# khi có kho báo cáo của phòng lab:
python scripts/benchmark_engines.py --corpus data/reports --labels data/reports/labels.csv
```
