# 08 — Testcase trên dữ liệu ngoài: MalwareBazaar, EMBER2024, báo cáo CAPEv2 thật

Testcase 1 là dữ liệu của chính đồ án cũ (xem [07](07-doi-chieu-cu-moi.md)). Ba testcase dưới đây
đưa hệ thống ra dữ liệu **không do nhóm tạo**, để kiểm tra những gì 3 mẫu của đồ án cũ không đủ
sức chứng minh.

| # | Nguồn | Giấy phép | Kiểm tra cái gì | Có mẫu lành tính? |
|---|---|---|---|---|
| 2 | [MalwareBazaar](https://bazaar.abuse.ch/browse/) | abuse.ch ToS | Cải tiến 2 (ZIP mật khẩu) + ML tĩnh trên mã độc mới | Không |
| 3 | [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) | Apache-2.0 | Phát hiện tĩnh có chịu được mã độc **né tránh** không | Có (tập test) |
| 4 | [unileon-robotics/malware-samples](https://huggingface.co/datasets/unileon-robotics/malware-samples) | CC BY-NC-SA 4.0 | Cải tiến 1 (đọc báo cáo CAPEv2 **thật**) + luật cũ/mới/ML | Không |
| 5 | Phần mềm thật chạy trong CAPE của nhóm | nguồn phát hành chính thức | **Tỷ lệ chặn nhầm** — thứ bốn testcase kia không đo được | **Chỉ** lành tính |

> **Giới hạn chung, phải nói rõ khi báo cáo:** testcase 2 và 4 chỉ có mã độc, nên đo được
> **tỷ lệ phát hiện (recall)** chứ không đo được tỷ lệ chặn nhầm. Một bộ luật "chặn tất cả"
> cũng đạt 100% ở hai testcase này. Testcase 3 có sẵn cả hai loại mẫu; testcase 5 bổ sung
> phía còn thiếu bằng phần mềm thật chạy trong sandbox của chính nhóm.

```bash
make install-ember            # lightgbm, thrember, huggingface_hub (tuỳ chọn)
make tc3-fetch && make tc3    # ~50 MB, ~2 phút
make tc4-fetch && make tc4    # ~2.4 GB, ~1 phút chạy
export AMP_MB_API_KEY=...     # đăng ký miễn phí: https://auth.abuse.ch/
make tc2-fetch && make tc2

# testcase 5 — cần máy CAPE của nhóm đang chạy
python scripts/fetch_benign_samples.py
python scripts/cape_batch.py --dir data/external/benign --label 0
python scripts/measure_fpr.py --malware-dir data/external/hf_cape/JSON
```

Toàn bộ dữ liệu nằm ở `data/external/` — đã có trong `.gitignore`, **không bao giờ** đưa lên git.

---

## Testcase 4 — 150 báo cáo CAPEv2 thật

Bộ dữ liệu có 2.713 file `.exe` (từ theZoo, MalwareDatabase, The-MALWARE-Repo), mỗi file đã
được chạy thật trong CAPEv2 và có `report.json`. Script chỉ tải thư mục `JSON/` (báo cáo), không
tải file thực thi. Lấy ngẫu nhiên 150 báo cáo ≤ 60 MB, seed 42 — chạy lại ra đúng 150 báo cáo đó.

### Kết quả đầu tiên đã lộ ra 3 lỗi thật trong code

Đây là giá trị lớn nhất của testcase này. Trước đó bộ chuẩn hoá báo cáo CAPE chỉ được kiểm bằng
báo cáo **nhóm tự viết theo tài liệu**. Báo cáo thật khác:

| Lỗi | Trước khi sửa | Sau khi sửa |
|---|---|---|
| `ttps` thật có dạng `{"signature": .., "ttps": ["T1106", ..]}`, code chỉ đọc khoá `ttp` | 0/150 báo cáo đọc được TTP | **138/150** |
| `behavior.summary` của CAPE dùng `write_keys`, `files`, `read_files` — code chỉ đọc khoá của Cuckoo (`regkey_written`, `file_opened`) | dấu hiệu hành vi: **0/150** | **19/150** |
| `CAPE.configs` có khoá nội bộ `_associated_config_hashes` bị đếm thành "họ mã độc"; C2 của LokiBot nằm trong list lồng list nên bị bỏ sót | họ mã độc giả, mất C2 | đúng |

Cả ba đã có test viết theo **đúng định dạng trích từ báo cáo thật**
(`tests/unit/test_sandbox_cape.py`, `tests/unit/test_behaviour.py`).

### Kết quả (sau khi sửa)

| Bộ quyết định | Chặn (BLOCK) |
|---|---|
| Luật cũ (`analyze_report` gốc) | 150/150 |
| Luật mới (`AMP_ML_ENABLED=0`) | 150/150 |
| ML (`AMP_ML_ENABLED=1`) | 150/150 |

Con số 100% này **không nói lên được nhiều** — vì vậy script tách từng tín hiệu ra xem tín hiệu
nào một mình bắt được bao nhiêu mẫu:

| Tín hiệu đứng một mình | Bắt được | Chỉ riêng nó bắt |
|---|---|---|
| Có signature mức 3 (luật cũ) | 150/150 | **33** |
| `malscore` của CAPE ≥ 6 | 116/150 | 0 |
| CAPE nhận diện họ mã độc / trích được C2 | 87/150 | 0 |
| ≥ 2 dấu hiệu hành vi (Run key, kho mật khẩu trình duyệt, tiêm mã) | 19/150 | 0 |
| ML động, xác suất ≥ 0.80 | 66/150 | 0 |

Đọc bảng này:

1. **Luật cũ "đúng" vì dễ dãi.** Cả 150 báo cáo đều có ít nhất một signature mức 3 — kể cả những
   signature như `static_pe_anomaly` (146/150) hay `injection_rwx` (120/150) vốn cũng xuất hiện
   ở phần mềm hợp lệ bị đóng gói. 33 mẫu bị chặn **chỉ** nhờ tín hiệu này. Không có báo cáo lành
   tính nên không đo được nó chặn nhầm bao nhiêu — đây chính là việc cần làm khi máy CAPE chạy lại.
2. **CAPE mạnh hơn Cuckoo thật sự**: 58% mẫu được CAPE gọi đúng tên họ / trích C2 từ bộ nhớ —
   bằng chứng định lượng cho cải tiến 1. Cuckoo của đồ án cũ không có tính năng này.
3. **ML động bị lệch miền (domain shift)** — kết quả âm tính nhưng đáng giá:

   | | MalBehavD (dữ liệu huấn luyện) | Báo cáo CAPE thật |
   |---|---|---|
   | Sandbox ghi | Cuckoo | CAPEv2 |
   | Số API khác nhau / mẫu (trung vị) | 37 | 88 |
   | Tỷ lệ từ vựng của mô hình xuất hiện | — | ~31% |
   | Xác suất trung vị | — | 0.685 (< ngưỡng chặn 0.80) |

   CAPE hook nhiều API tầng `Nt*` hơn Cuckoo, nên mô hình học trên Cuckoo chỉ nhận ra 37% mẫu ở
   ngưỡng chặn. Ở chế độ ML, kết quả cuối vẫn 150/150 là nhờ **lưới an toàn bằng luật** trong
   tầng hợp nhất — đúng mục đích nó được thiết kế. Hướng sửa: huấn luyện lại tầng động trên báo
   cáo CAPE (cần cả mẫu lành tính chạy trên máy CAPE của nhóm — `python -m amp.ml.train_dynamic
   --reports-dir data/reports`).

## Testcase 5 — phần mềm thật chạy trong sandbox của nhóm (đo chặn nhầm)

Bốn testcase trên đều chỉ có mã độc, nên không testcase nào trả lời được câu hỏi quan trọng nhất
với một proxy đặt trước người dùng: **nó có chặn nhầm phần mềm thật không?** Khi máy CAPE của
nhóm chạy được (xem [deploy/guest/README.md](../deploy/guest/README.md)), câu hỏi đó mới đo được.

```bash
python scripts/fetch_benign_samples.py                        # 20 phần mềm thật, nguồn chính thức
python scripts/cape_batch.py --dir data/external/benign --label 0   # detonate thật trong máy ảo
python scripts/measure_fpr.py --malware-dir data/external/hf_cape/JSON
```

`measure_fpr.py` gộp báo cáo lành tính của phòng lab với 150 báo cáo mã độc của testcase 4, rồi
chấm **cùng một bộ báo cáo** bằng cả ba bộ quyết định — nên FPR và recall nằm trên cùng thang đo.

### Phần mềm lành tính trông "độc" đến mức nào

| Mẫu | Nguồn | malscore CAPE | Số lời gọi API | Bị chặn? |
|---|---|---|---|---|
| `ADExplorer64.exe` | Microsoft Sysinternals | **8.0** | 1.982 | **có** |
| `AccessEnum.exe` | Microsoft Sysinternals | **8.0** | 1.434 | **có** |
| `Autologon64.exe` | Microsoft Sysinternals | **8.0** | 1.284 | **có** |

(`putty.exe` cũng đạt malscore 7.0 với 1.647 lời gọi API, nhưng nó được nộp thủ công lúc kiểm
tra máy ảo nên **không** nằm trong bộ 8 mẫu đo bên dưới.)

Ngưỡng chặn của luật là `malscore >= 6.0`. Tất cả đều là phần mềm hợp pháp tải từ trang phát hành
chính thức, vậy mà **vượt ngưỡng**. Chọn Sysinternals vào bộ mẫu chính vì lý do này: chúng đọc bộ
nhớ tiến trình khác, liệt kê handle, truy vấn registry hệ thống — đúng những hành vi mà bộ luật
coi là đáng ngờ.

Kết quả trên 8 mẫu lành tính + 150 báo cáo mã độc:

| Bộ quyết định | Chặn nhầm (FPR) | Phát hiện (recall) |
|---|---|---|
| Luật cũ | 37,5% | 100% |
| Luật mới | 37,5% | 100% |
| ML | 37,5% | 100% |

**Con số thật còn tệ hơn 37,5%.** Trong 8 mẫu, chỉ **3 mẫu thực sự chạy được** trong máy ảo;
5 mẫu còn lại cho báo cáo rỗng (trình cài đặt đứng chờ bấm nút, bản 32-bit không chạy). Chúng
được cho qua không phải vì hệ thống đánh giá đúng mà vì **không có gì để đánh giá**. Trên 3 mẫu
quan sát được, tỷ lệ chặn nhầm là **3/3**.

**Hạn chế phải nói rõ:** 3 mẫu là quá ít để kết luận một con số chính xác — mỗi mẫu phải chạy
thật 4–5 phút trong máy ảo. Nhưng chiều hướng thì rõ: phần mềm quản trị hợp pháp bị chấm điểm
ngang mã độc.

Đây là bằng chứng cho một điểm mà ba testcase kia không thể cho thấy: **con số 100% phát hiện ở
testcase 4 không miễn phí**. Cùng bộ luật đó, khi gặp phần mềm thật, vẫn chặn nhầm.

### Cách sửa đã đo được: cho ML quyền phủ quyết

Mô hình động chấm đúng cả ba phần mềm bị chặn oan: **0,0105 / 0,0114 / 0,0101** — thấp hơn ngưỡng
chặn 0,80 rất xa. Nó biết chúng sạch, nhưng tầng hợp nhất nối luật và ML bằng OR nên luật thắng.

`AMP_ML_VETO_THRESHOLD` cho phép ML hạ **CHẶN** xuống **CẢNH BÁO** khi nó rất chắc mẫu sạch.
Đo trên cùng bộ dữ liệu (150 báo cáo mã độc + 8 phần mềm thật):

| | Chặn nhầm | Phát hiện |
|---|---|---|
| Tắt phủ quyết (mặc định) | 37,5% | 100% |
| **Bật ở 0,03** | **0,0%** | **98,0%** |

Ba điều kiện phải cùng đúng thì ML mới được phủ quyết:

1. Tính năng được bật (`AMP_ML_VETO_THRESHOLD > 0`)
2. Mô hình động **thực sự chạy được** — báo cáo rỗng cũng cho xác suất thấp, nhưng đó là vì
   sandbox không quan sát được gì chứ không phải vì mẫu sạch
3. Bộ luật **không có bằng chứng cứng** — khi CAPE gọi đúng tên họ mã độc hoặc bóc tách được
   địa chỉ C2 từ bộ nhớ thì mô hình không được phép phủ quyết

Chọn ngưỡng 0,03 từ dữ liệu: chỉ **3/140** mẫu mã độc nằm dưới mức này, trong khi cả ba phần mềm
bị chặn oan đều ở khoảng 0,010–0,011. Mặc định vẫn **tắt** vì chỉ mới đo trên 3 mẫu lành tính chạy được —
cần thêm mẫu trước khi bật trong cấu hình chuẩn.

### Một hạn chế của sandbox cần nói rõ

Một số mẫu cho báo cáo **rỗng** (không có lời gọi API nào): trình cài đặt có giao diện đứng chờ
người dùng bấm nút, hoặc chương trình 32-bit không chạy. `measure_fpr.py` đếm riêng số báo cáo
này (`empty_reports`) thay vì lẳng lặng tính chúng là "sạch" — một báo cáo rỗng không chứng minh
được mẫu vô hại, nó chỉ cho biết sandbox chưa quan sát được gì.

## Testcase 3 — EMBER2024: mã độc né tránh

EMBER2024 chỉ chứa **đặc trưng đã trích** (JSON), không có file thực thi — an toàn trên máy cá
nhân. Đặc trưng EMBER (2.568 chiều) khác hẳn 66 đặc trưng ClaMP của mô hình tĩnh trong AMP, nên
testcase này dùng **mô hình LightGBM tham chiếu của chính EMBER2024** (`EMBER2024_PE.model`) để
trả lời câu hỏi: *phát hiện tĩnh hiện đại chịu được mã độc né tránh đến đâu?*

Quy trình giống bài báo EMBER2024: lấy ngưỡng tại FPR cố định trên tập test (có cả lành tính),
rồi áp nguyên ngưỡng đó lên **tập challenge** — 6.315 mẫu mã độc lúc đầu qua mặt được phần lớn
antivirus trên VirusTotal (4.868 mẫu PE). Tập test được đọc thẳng từ file zip trên HuggingFace bằng
HTTP range (lấy ngẫu nhiên 8.000 dòng × 3 loại file từ tuần cuối), không cần tải 4 GB.

Tập test (PE, tuần 08–14/12/2024): 11.939 lành tính + 12.061 độc hại, **ROC-AUC 0.9981**.

| FPR mục tiêu | Ngưỡng | FPR thực | Recall tập test | Recall tập **challenge** |
|---|---|---|---|---|
| 1% | 0.689 | 0.99% | 96.14% | **54.09%** |
| 0.1% | 0.977 | 0.09% | 82.65% | **32.72%** |

Theo loại file (FPR 1%): Win32 49.7%, Win64 45.1%, .NET 79.9%. Theo họ: `snackarcin` 99.9%,
`opensupdater` 100%, nhưng `malicord` chỉ 9.8%, `fragtor` 18.9%, `rugmi` 20.7%.

**Ý nghĩa cho đồ án:** cùng một mô hình đạt 96% trên mẫu thường nhưng chỉ còn 54% trên mẫu né
tránh. Đó là lý do kiến trúc AMP **không để ML tĩnh tự quyết**: tầng tĩnh chỉ được phép bỏ qua
sandbox khi rất chắc chắn mẫu là độc (`AMP_ML_STATIC_FASTPATH`), còn mọi file khác vẫn phải
detonate trong CAPE. Kết quả này cũng khớp với thí nghiệm né tránh tự làm ở
[04](04-cai-tien-3-machine-learning.md) (`make adversarial`).

## Testcase 2 — MalwareBazaar: ZIP mật khẩu "infected"

MalwareBazaar phát mọi mẫu dưới dạng **ZIP mật khẩu `infected`** — đúng loại file mà proxy cũ để
lọt (Cuckoo không mở được → không có signature → cho qua). Với mỗi file zip, `make tc2` chạy đúng
các bước AMP làm trên proxy:

1. Đọc header → có nhận ra ZIP bị mã hoá không (`inspect_archive`)?
2. Thử các mật khẩu phổ biến (`infected`, …) — như `AMP_DEFAULT_PASSWORDS`.
3. Chấm ML tĩnh lên file PE bên trong; báo tỷ lệ BLOCK / WARN / ALLOW theo họ mã độc.

**An toàn:** bước 2–3 giải nén **hoàn toàn trong RAM** (`pyzipper` → bytes → `pefile`); không một
byte mã độc nào được ghi ra đĩa, không có gì được thực thi
(`tests/unit/test_eval_malwarebazaar.py::test_nothing_is_written_next_to_the_zip`). Để detonate thật
thì chạy trên máy CAPE.

**Trạng thái:** script và test đã sẵn sàng; cần API key MalwareBazaar (miễn phí, từ 2024 bắt buộc)
để tải mẫu — chưa có số liệu.
