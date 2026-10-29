# `data/` — dữ liệu huấn luyện

Hai tập dữ liệu dưới đây được đưa thẳng vào repo để **kết quả trong báo cáo tái
lập được mà không cần Internet** (máy chấm bài có thể không ra mạng, và kho
thượng nguồn có thể thay đổi hoặc biến mất).

Tải lại bất cứ lúc nào: `make dataset` hoặc `python scripts/fetch_dataset.py`.

## `raw/ClaMP_Integrated-5184.csv` — tầng ML tĩnh

| | |
|---|---|
| Tên | ClaMP (Classification of Malware with PE headers) |
| Tác giả | Ajit Kumar, K.S. Kuppusamy, G. Aghila |
| Nguồn | https://github.com/urwithajit9/ClaMP |
| Kích thước | 5.210 mẫu — 2.488 lành tính / 2.722 mã độc, 69 cột đặc trưng PE header |
| Giấy phép | Kho không có file LICENSE. Tác giả ghi trong mã nguồn `scripts/integrated_features_extraction.py`: *"No license required for any kind of reuse. If using this script for your work, please refer this on your willingness."* |
| Dùng ở đâu | `python -m amp.ml.train_static` |

> **Cảnh báo khi trích dẫn kết quả:** tập này ghép mẫu lành tính từ file hệ
> thống Windows với mẫu độc hại tải từ kho malware, nên có thiên lệch hệ thống
> giữa hai lớp (56.3% mẫu lành là DLL vs 1.8% mẫu độc). Xem
> [`docs/04` §8](../docs/04-cai-tien-3-machine-learning.md) — chạy
> `make ablation` để tự kiểm chứng.

## `raw/MalBehavD-V1-dataset.csv` — tầng ML động

| | |
|---|---|
| Tên | MalBehavD-V1 |
| Tác giả | Pascal Maniriho và cộng sự (2022) |
| Nguồn | https://github.com/mpasco/MalBehavD-V1 |
| Kích thước | 2.570 mẫu PE đã chạy **thật** trong Cuckoo Sandbox — 1.285 lành tính / 1.285 mã độc |
| Nội dung | Chuỗi tên API theo thứ tự gọi (tối đa 175 lời gọi đầu mỗi mẫu) |
| Giấy phép | **MIT** — xem `MalBehavD-V1-LICENSE.txt` |
| Dùng ở đâu | `python -m amp.ml.train_dynamic --malbehavd ...` |

> **Lưu ý kỹ thuật:** mỗi mẫu bị cắt ở 175 lời gọi API, trong khi một báo cáo
> CAPE thật có hàng chục nghìn. Vì vậy mô hình **chỉ dùng đặc trưng bất biến
> theo độ dài** (tỷ lệ nhóm API, cờ có/không) — không dùng số đếm thô. Chi
> tiết: [`docs/04` §5.4](../docs/04-cai-tien-3-machine-learning.md).

## Các thư mục khác (không đưa lên git)

| Thư mục | Nội dung |
|---|---|
| `quarantine/` | File đang bị giữ trong lúc chờ người dùng nhập mật khẩu |
| `extracted/` | Thư mục tạm khi giải nén |
| `reports/` | Nơi đặt kho báo cáo CAPE của phòng lab (để huấn luyện lại mô hình động) |
| `external/` | Dữ liệu testcase 2–4 (MalwareBazaar, EMBER2024, báo cáo CAPE từ HuggingFace) — tải bằng `make tc2-fetch` / `tc3-fetch` / `tc4-fetch`, xem [docs/08](../docs/08-testcase-du-lieu-ngoai.md). **Một phần là mã độc thật** |
