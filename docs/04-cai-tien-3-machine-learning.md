# 04 — Cải tiến 3: thêm Machine Learning (bật/tắt được)

> **Câu hỏi gốc: "thêm ML vào chỗ nào?"**
> Trả lời ngắn: vào đúng chỗ hệ thống đang ra quyết định bằng **hai ngưỡng do
> con người đặt tay** — và thêm một tầng chặn sớm ở gateway để không phải chờ
> sandbox 3 phút cho mọi file.

## 1. Chỗ yếu nhất của hệ thống gốc

`legacy/cuckoo_socket_server.py`:

```python
if list_level[-1] > 2 or list_level.count(2) > 2:
    return ",".join(list_describ)     # độc hại
else:
    return "Warning"
```

Toàn bộ kết luận "độc hại hay không" nằm ở hai con số **2** và **2** này. Ba hệ quả:

1. **Không có thang điểm** — chỉ có 3 nhãn cứng, không có độ tin cậy, không
   điều chỉnh được theo khẩu vị rủi ro của tổ chức.
2. **Bỏ lọt mẫu né sandbox** — mẫu `a205b3000e...` trong chính demo của nhóm có
   `score = 0.0`; luật này cho qua.
3. **Mọi file đều phải detonate** — mất ~3 phút/mẫu, trong lúc đó mitmproxy giữ
   kết nối HTTP của người dùng.

## 2. Ba chỗ đặt ML và lý do

```
 bytes ─► MISP/VT ─► ① ML TĨNH ─► (② bỏ qua?) ─► CAPEv2 ─► ③ ML ĐỘNG ─► ④ HỢP NHẤT ─► quyết định
            ~50ms      ~10ms                      ~3 phút      ~5ms         ~0ms
```

### ① Tầng tĩnh — chặn sớm ngay tại gateway

* **Đầu vào:** 66 đặc trưng rút từ PE header (không chạy file).
* **Vì sao đặt ở đây:** chi phí ~10 ms so với ~3 phút của sandbox. Đây là tầng
  duy nhất có thể trả lời *trước khi* người dùng phải chờ.
* **Dùng để làm gì:** (a) góp điểm vào kết luận cuối; (b) nếu xác suất ≥
  `AMP_ML_STATIC_FASTPATH_THRESHOLD` (mặc định 0.95) thì **chặn luôn, bỏ qua
  detonate** — đường tắt này tắt được bằng `AMP_ML_STATIC_FASTPATH=0`.

### ③ Tầng động — thay cho luật `severity > 2`

* **Đầu vào:** 44 đặc trưng hành vi rút từ báo cáo CAPEv2/Cuckoo.
* **Vì sao đặt ở đây:** đây chính là chỗ bộ luật tay đang ra quyết định. Thay
  vì 2 ngưỡng trên 1 chiều dữ liệu, mô hình học trên 44 chiều.

### ④ Tầng hợp nhất — gộp mọi bằng chứng

`p = 0.35·p_tĩnh + 0.65·p_động` (động nặng hơn vì quan sát hành vi thật), kèm
**lưới an toàn**: nếu bộ luật thấy bằng chứng cứng (CAPE bóc được C2, nhận diện
được tên họ mã độc) thì chặn bất kể mô hình nói gì. ML **bổ sung** cho luật,
không thay thế hoàn toàn.

## 3. Công tắc bật/tắt

| | `AMP_ML_ENABLED=0` | `AMP_ML_ENABLED=1` |
|---|---|---|
| Tên gọi | Đồ án **thực hành** | Đồ án **môn học** |
| Engine | `RuleBasedEngine` | `MLVerdictEngine` |
| Gói `amp.ml` | **không import** | được nạp |
| Cần scikit-learn | không | có |
| Cần file model | không | có (thiếu thì tự lui về luật) |

Nơi duy nhất biết đến ML:

```python
# src/amp/verdict/factory.py
def build_verdict_engine(settings):
    if not settings.ml.enabled:
        return RuleBasedEngine()
    from amp.verdict.ml_engine import MLVerdictEngine   # import TRỄ, có chủ ý
    return MLVerdictEngine(settings)
```

Có test chạy trong **tiến trình riêng** để chứng minh `amp.ml` không nằm trong
`sys.modules` khi tắt ML: `test_ml_package_is_not_imported_when_disabled`.

## 4. Tầng tĩnh — đặc trưng và dữ liệu

### 4.1 Tập dữ liệu

**ClaMP (Classification of Malware with PE headers)** — Kumar et al.,
https://github.com/urwithajit9/ClaMP · `ClaMP_Integrated-5184.csv`

| | |
|---|---|
| Số mẫu | 5.210 |
| Lành tính (`class=0`) | 2.488 |
| Mã độc (`class=1`) | 2.722 |

Tải về: `python scripts/fetch_dataset.py` (hoặc `make dataset`).

### 4.2 66 đặc trưng

| Nhóm | Số lượng | Ví dụ |
|---|---|---|
| DOS header | 6 | `e_cblp`, `e_lfanew` |
| File header | 1 + 15 cờ | `NumberOfSections`, `FH_char0..14` |
| Optional header | 21 | `SizeOfCode`, `CheckSum`, `Subsystem` |
| DLL characteristics | 11 cờ | `OH_DLLchar0` (DYNAMIC_BASE), `OH_DLLchar2` (NX_COMPAT) |
| Stack/heap + loader | 5 | `SizeOfStackReserve`, `LoaderFlags` |
| Dẫn xuất | 7 | `sus_sections`, `E_text`, `E_data`, `E_file`, `filesize`, `fileinfo` |

Định nghĩa từng đặc trưng bám đúng script gốc của ClaMP
(`integrated_features_extraction.py`) để mô hình huấn luyện trên ClaMP dùng
được với file thật. **Ba cột của ClaMP bị loại bỏ có chủ ý:**

| Cột bị loại | Lý do |
|---|---|
| `CreationYear` | ClaMP định nghĩa là "năm biên dịch nằm trong 1980–2015". Mọi file biên dịch sau 2016 đều bị gán 0 → **lệch train/serve** trên mẫu hiện đại. |
| `packer`, `packer_type` | Cần bộ luật PEiD dạng YARA không đi kèm tập dữ liệu; không tái tạo được lúc chạy. Thông tin đóng gói vẫn được giữ gián tiếp qua `E_text`/`E_file`/`sus_sections`. |

> Chống **train/serve skew**: danh sách tên đặc trưng nằm trong
> `amp/ml/schema.py`, được **lưu kèm trong file model** và **đối chiếu lại lúc
> nạp**. Lệch schema → `ModelLoadError` ngay, không im lặng dự đoán sai.

### 4.3 Kết quả

Mô hình: `RandomForestClassifier(n_estimators=300, class_weight="balanced")`,
chia 80/20 có phân tầng, `random_state=42`.

| Chỉ số | Giá trị |
|---|---|
| Accuracy (tập test) | **0.9933** |
| Precision (lớp mã độc) | 0.9927 |
| Recall (lớp mã độc) | 0.9945 |
| F1 (lớp mã độc) | 0.9936 |
| ROC-AUC | **0.9994** |
| Cross-validation 5-fold | 0.9900 |
| Chia dữ liệu | 3.126 train / 1.042 hiệu chỉnh / 1.042 test |

> Con số này **không** đo được năng lực phát hiện thật — xem phần nghiên cứu
> loại bỏ đặc trưng ở §8, nơi chứng minh 14 đặc trưng kiểu "file có được build
> tử tế không" một mình đã đạt 93.67%.

10 đặc trưng quan trọng nhất:

| # | Đặc trưng | Độ quan trọng | Ý nghĩa |
|---|---|---|---|
| 1 | `FH_char12` | 0.1736 | cờ IMAGE_FILE_DLL |
| 2 | `CheckSum` | 0.0811 | nhiều mã độc để 0 / sai checksum |
| 3 | `E_file` | 0.0752 | entropy toàn file — dấu hiệu đóng gói |
| 4 | `OH_DLLchar2` | 0.0574 | NX_COMPAT |
| 5 | `fileinfo` | 0.0526 | có khối version info hợp lệ không |
| 6 | `OH_DLLchar0` | 0.0455 | DYNAMIC_BASE (ASLR) |
| 7 | `filesize` | 0.0450 | |
| 8 | `FH_char0` | 0.0395 | RELOCS_STRIPPED |
| 9 | `Subsystem` | 0.0345 | GUI/CUI |
| 10 | `AddressOfEntryPoint` | 0.0323 | |

> **Đọc con số này một cách trung thực.** ClaMP là tập dữ liệu học thuật đã cũ
> và tương đối dễ: mẫu lành tính chủ yếu là file hệ thống Windows có chữ ký và
> version info đầy đủ, mẫu độc hại thì thường thiếu. Vì vậy 99% ở đây **không**
> có nghĩa hệ thống sẽ đạt 99% trên mã độc ngoài thực tế. Nó chứng minh pipeline
> đặc trưng → mô hình → suy luận hoạt động đúng. Muốn con số sát thực tế hơn thì
> huấn luyện lại trên EMBER-2018 hoặc trên chính kho mẫu của phòng lab.

## 5. Tầng động — đặc trưng và dữ liệu

### 5.1 44 đặc trưng hành vi

| Nhóm | Số lượng | Ví dụ |
|---|---|---|
| Tổng quan | 10 | `sandbox_score`, `n_sig_sev3plus`, `max_severity`, `n_ttps`, `n_c2_indicators` |
| Hành vi trên máy | 13 | `n_api_calls`, `n_file_written`, `n_regkey_written`, `n_dropped_files` |
| Mạng | 6 | `n_dns`, `n_http`, `n_suspicious_domains` |
| Tỷ lệ nhóm API | 9 | `api_ratio_process`, `api_ratio_registry`, `api_ratio_crypto` |
| Cờ hành vi đặc trưng | 6 | `has_injection_api`, `has_persistence_regkey`, `has_credential_access` |

Bộ trích xuất đã được kiểm chứng trên **báo cáo Cuckoo thật của chính đồ án**
(mẫu trojan trong demo, 130 MB JSON): 97.763 lời gọi API, 37 signature,
`has_injection_api=1`, `has_persistence_regkey=1`, `has_credential_access=1`.
Bản rút gọn của báo cáo này nằm trong `tests/fixtures/cuckoo_report_trojan.json`
và được dùng làm fixture kiểm thử.

### 5.2 Dữ liệu huấn luyện: MalBehavD-V1 (dữ liệu Cuckoo thật)

| | |
|---|---|
| Nguồn | Maniriho et al., https://github.com/mpasco/MalBehavD-V1 |
| Số mẫu | **2.570** mẫu PE đã chạy thật trong Cuckoo Sandbox |
| Cân bằng | 1.285 lành tính / 1.285 mã độc |
| Nội dung | Chuỗi tên API theo thứ tự gọi |

Tải về: `python scripts/fetch_dataset.py` (tải cả ClaMP và MalBehavD-V1).

> Phiên bản trước của repo này dùng **dữ liệu mô phỏng** cho tầng động. Đã bỏ.
> Metadata của mô hình nay ghi `synthetic: false`.

### 5.3 Chống lệch train/serve: dùng chung một đoạn mã

Tập huấn luyện chỉ có chuỗi API, báo cáo CAPE thật thì có đủ thứ. Để hai phía
không lệch nhau, lúc huấn luyện ta **dựng một `SandboxReport` tối thiểu từ
chuỗi API** rồi cho đi qua **đúng bộ trích xuất đặc trưng** dùng lúc chạy
(`report_from_api_sequence` → `build_vector`). Không có hai đường mã song song
thì không có chỗ cho lệch.

Danh sách đặc trưng được **lưu trong file mô hình**, không nằm cứng trong
schema — nên huấn luyện lại trên kho báo cáo của phòng lab không cần sửa code.

### 5.4 Hai bài học phải trả giá mới có

**(a) Đặc trưng phải bất biến theo độ dài báo cáo.**
Phiên bản đầu đưa `n_api_calls` và `n_api_distinct` vào mô hình. MalBehavD cắt
mỗi mẫu ở 175 lời gọi đầu; một báo cáo CAPE thật có hàng chục nghìn. Hai phía
lệch thang hoàn toàn, và hậu quả quan sát được là: **một báo cáo rỗng được chấm
0.78 còn một trojan thật chỉ 0.50**. Đã bỏ hai đặc trưng đếm thô, chỉ giữ tỷ lệ
và cờ có/không. Bỏ xong thì accuracy **tăng** 0.9377 → 0.9533.

**(a′) Rồi chính nhóm "tỷ lệ" cũng phải bỏ nốt.** Khi có báo cáo CAPE thật để đối
chiếu thì lộ ra: `api_ratio_file` — đặc trưng nặng nhất của mô hình — tụt từ
**0.1384** lúc huấn luyện (Cuckoo) xuống **0.0259** lúc chạy (CAPE), vì hai sandbox
hook hai tầng tên API khác nhau. Đặc trưng quan trọng nhất lại là cái bất ổn nhất.
Bỏ cả nhóm `api_ratio_*` và tăng độ sâu cây lên 5, đo trên 140 báo cáo CAPE thật:
tỷ lệ bắt được ở ngưỡng 0.80 **tăng 31.4% → 47.1%**, còn xác suất cao nhất gán cho
phần mềm hợp pháp **giảm 0.0581 → 0.0114**. Xem `--drop-ratio-features`.

**(b) Không ngoại suy ra ngoài vùng đã thấy.**
Báo cáo không có lời gọi API nào → vector toàn 0, một vùng mô hình chưa bao giờ
gặp. Nay `DynamicPredictor` **từ chối chấm điểm** trong trường hợp đó và nhường
cho bộ luật, thay vì trả về một con số vô nghĩa.

### 5.5 Kết quả

| Chỉ số | Giá trị |
|---|---|
| Accuracy | **0.9553** |
| Precision / Recall / F1 (mã độc) | 0.9606 / 0.9494 / 0.9550 |
| ROC-AUC | 0.9808 |
| Cross-validation | 0.9603 |
| Số đặc trưng | 151 (1 cờ + 150 API có/không — đã bỏ 9 tỷ lệ) |
| Hiệu chỉnh được chọn | **none** — xem §6.3 |

Đặc trưng quan trọng nhất: `has_api:createprocessinternalw` và các cờ gọi API khác
— đều là tín hiệu hành vi thật, không
phải dấu vết của cách thu thập dữ liệu.

## 6. Hiệu chỉnh xác suất và chọn ngưỡng theo ràng buộc nghiệp vụ

### 6.1 Vấn đề với mô hình "thô"

`RandomForest.predict_proba` trả về **tỷ lệ phiếu bầu của cây**, không phải xác
suất thật. Mô hình nói `0.80` không có nghĩa "80 trong 100 mẫu như thế này là mã
độc". Vậy ngưỡng `AMP_ML_BLOCK_THRESHOLD=0.80` trong cấu hình không có ý nghĩa
định lượng — nó cũng chỉ là một con số đặt tay, đúng thứ mà cả cải tiến này
đang cố thoát ra.

### 6.2 Cách xử lý

Dữ liệu nay chia **ba** phần chứ không phải hai: `train` (3.126) / `calib`
(1.042) / `test` (1.042). Mô hình học trên `train`, tầng hiệu chỉnh
(isotonic regression) học trên `calib`, đánh giá trên `test`. Hiệu chỉnh trên
chính tập test sẽ cho con số đẹp giả tạo.

| Mô hình | Phương pháp được chọn | ECE trước | ECE sau |
|---|---|---|---|
| Tĩnh (RandomForest) | **sigmoid** | 0.0357 | **0.0056** |
| Động (GradientBoosting) | **none** | 0.0244 | 0.0244 |

### 6.3 Chọn phương pháp bằng đo đạc, kể cả chọn "không hiệu chỉnh"

Không đoán xem isotonic hay sigmoid hợp hơn — đo. Ba phương án được so bằng
**5-fold ngay trên tập hiệu chỉnh** (tập kiểm thử không bị đụng tới nên không
rò rỉ kết quả):

* `isotonic` — mạnh hơn, nhưng dễ quá khớp khi tập hiệu chỉnh nhỏ
* `sigmoid` (Platt) — ổn định hơn
* `none` — **bắt buộc phải có trong danh sách**, vì câu hỏi đúng là *"có nên
  hiệu chỉnh không, và nếu có thì kiểu gì"*

Tiêu chí không chỉ là ECE. Một bài học nữa phải trả giá mới có: isotonic trên
tập hiệu chỉnh nhỏ sinh hàm bậc thang thô, **nhiều mẫu rất khác nhau bị đưa về
cùng một giá trị** — đã từng làm một báo cáo trojan thật và một báo cáo rỗng
cùng nhận điểm 0.6875. ECE đẹp hơn nhưng mô hình mất độ phân giải. Vì vậy
phương pháp nào làm tụt AUC quá `MAX_AUC_SACRIFICE` (0.002) bị loại trước, rồi
mới chọn ECE thấp nhất trong số còn lại.

Kết quả: mô hình tĩnh chọn `sigmoid` (ECE giảm 6 lần, AUC còn tăng nhẹ), mô
hình động chọn `none` — GradientBoosting vốn đã khá chuẩn, hiệu chỉnh thêm chỉ
tốn độ phân biệt mà không được gì. **Quy trình mới là thứ đáng giá, không phải
con số.**

### 6.4 Ngưỡng suy từ ràng buộc, không đặt tay

Với một gateway, câu hỏi đúng không phải "ngưỡng bao nhiêu" mà là **"được phép
chặn nhầm bao nhiêu phần trăm file lành tính?"**. Từ đó suy ngược ra ngưỡng:

Mô hình **tĩnh** (ClaMP):

| FPR mục tiêu | Ngưỡng | FPR thực tế | Bắt được |
|---|---|---|---|
| 0.1% | 0.998 | 0.00% | 76.65% |
| 0.5% | 0.724 | 0.40% | 99.08% |
| **1.0%** | **0.591** | **0.60%** | **99.45%** |
| 5.0% | 0.032 | 4.62% | 100.00% |

Mô hình **động** (MalBehavD-V1):

| FPR mục tiêu | Ngưỡng | FPR thực tế | Bắt được |
|---|---|---|---|
| 0.1% | 0.983 | 0.00% | 87.16% |
| 0.5% | 0.887 | 0.39% | 93.00% |
| **1.0%** | **0.887** | **0.39%** | **93.00%** |
| 5.0% | 0.477 | 3.89% | 95.33% |

`make train-static` in thẳng ra khuyến nghị đặt `AMP_ML_BLOCK_THRESHOLD` bao
nhiêu — một câu có thể đưa thẳng vào báo cáo và bảo vệ được.

Code: [`src/amp/ml/calibration.py`](../src/amp/ml/calibration.py).

### Ngưỡng suy từ tập huấn luyện không tối ưu cho dữ liệu thật

Ngưỡng chặn 0,80 được suy từ ràng buộc FPR 1% **trên tập MalBehavD** — đúng về phương pháp.
Nhưng khi chạy trên báo cáo CAPE thật, phân bố xác suất dịch xuống, nên cùng một ngưỡng lại
quá bảo thủ:

| Ngưỡng | ML bắt được (140 mã độc CAPE) | ML chặn nhầm (3 phần mềm thật) |
|---|---|---|
| 0,20 | 85% | 0/3 |
| 0,30 | 76% | 0/3 |
| 0,50 | 66% | 0/3 |
| **0,80** *(đang dùng)* | **31%** | **0/3** |

Xác suất cao nhất trong ba phần mềm lành tính là **0,058**. Nhìn bảng thì có vẻ nên hạ ngưỡng
xuống 0,30 để bắt gấp đôi mà không chặn nhầm thêm.

**Nhưng không được làm vậy.** Ba mẫu lành tính là quá ít để đặt ngưỡng — làm thế là lặp lại đúng
sai lầm đã phát hiện ở bộ luật: *chọn ngưỡng trên dữ liệu không có đủ mẫu lành tính*. Ngưỡng 0,80
tuy không tối ưu cho CAPE nhưng ít nhất được suy từ 1.285 mẫu lành tính của MalBehavD.

Điều kiện để chỉnh đúng: chạy vài chục phần mềm thật qua máy CAPE để có phân bố lành tính **cùng
miền**, rồi mới chọn lại ngưỡng theo FPR mục tiêu. Công cụ thu thập đã sẵn
(`scripts/fetch_benign_samples.py` + `scripts/cape_batch.py`).

## 7. Độ bền trước kỹ thuật né tránh

Một mô hình đạt 99% vẫn vô dụng nếu kẻ tấn công chỉ cần sửa vài byte header là
điểm tụt xuống dưới ngưỡng. Với môn an toàn thông tin, **độ bền quan trọng hơn
độ chính xác**: kẻ tấn công không gửi mẫu ngẫu nhiên, họ gửi mẫu đã chỉnh sửa
có chủ đích.

```bash
make adversarial                          # trên mẫu PE tự sinh
make adversarial-real SAMPLES=~/mau-pe    # trên kho mẫu thật của lab
```

Chín phép biến đổi được thử, đều chỉ **sửa header, không đổi hành vi khi chạy** —
đúng loại thủ đoạn rẻ tiền nhất mà kẻ tấn công thử đầu tiên:

| Phép biến đổi | Tác động lên đặc trưng |
|---|---|
| `pad_zeros` | độn 512 KB byte 0 → đổi `filesize`, hạ `E_file` |
| `pad_entropy` | độn dữ liệu ngẫu nhiên → đẩy `E_file` lên ~8 |
| `rename_sections` | `UPX1` → `.rdata` → `sus_sections` về 0 |
| `zero_checksum` | xoá `CheckSum` |
| `modern_flags` | bật ASLR/DEP/CFG cho giống file biên dịch tử tế |
| `bump_versions` | nâng phiên bản linker/OS |
| `pose_as_dll` | bật cờ `IMAGE_FILE_DLL` — **đặc trưng quan trọng nhất của mô hình** |
| `fix_checksum` | tính lại `CheckSum` cho đúng thay vì để 0 |
| `combined` | tất cả cộng lại |

Hai phép cuối được thêm **sau khi** nghiên cứu loại bỏ đặc trưng (§8) chỉ ra
`FH_char12` và `CheckSum` là hai chỗ dễ giả mạo nhất. Đo lại thì đúng như dự
đoán: `pose_as_dll` trở thành thủ đoạn đơn lẻ hiệu quả nhất (điểm tụt trung
bình 0.130 so với 0.042 của việc độn byte). Phân tích dự đoán, đo đạc xác
nhận — đó là vòng khép kín nên có trong báo cáo.

Hai con số cần đọc: **`mean_drop`** (điểm tụt trung bình — càng lớn càng dễ bị
qua mặt) và **`flipped`** (số mẫu bị lật hẳn nhãn từ độc hại sang sạch — bất kỳ
giá trị nào > 0 đều là né tránh thành công).

> Lưu ý khi đưa vào báo cáo: chạy `--self-test` chỉ dùng mẫu PE tự sinh nên con
> số không đại diện. Kết quả có giá trị phải chạy trên kho mẫu thật của phòng lab.

Code: [`src/amp/ml/robustness.py`](../src/amp/ml/robustness.py).

## 8. Nghiên cứu loại bỏ đặc trưng: bao nhiêu phần của 99% là thật?

```bash
make ablation
```

Nghi ngờ có cơ sở: ClaMP ghép mẫu lành tính từ file hệ thống Windows (có chữ
ký, có version info, phần lớn là DLL) với mẫu độc hại tải từ kho malware. Một
mô hình có thể đạt điểm cao chỉ bằng cách học *"file này có được build tử tế
không"*.

Số đo trên chính tập ClaMP:

| Đặc trưng | Mẫu lành tính | Mẫu mã độc |
|---|---|---|
| `FH_char12` (là DLL) | 56.3% | **1.8%** |
| `fileinfo` (có version info) | 81.2% | 29.9% |
| `CheckSum = 0` | 9.8% | **59.2%** |

Kết quả loại bỏ:

| Bộ đặc trưng | Số đặc trưng | Accuracy | Tụt |
|---|---|---|---|
| Đầy đủ | 66 | 0.9914 | — |
| Bỏ `FH_char12` | 65 | 0.9914 | 0.0000 |
| Bỏ `fileinfo` | 65 | 0.9933 | −0.0019 |
| Bỏ `CheckSum` | 65 | 0.9894 | +0.0019 |
| Bỏ 11 cờ bảo mật | 55 | 0.9933 | −0.0019 |
| **Bỏ tất cả nhóm trên** | 52 | 0.9818 | **+0.0096** |
| **CHỈ dùng các nhóm bị nghi** | 14 | **0.9367** | — |

**Đọc cho đúng:** mô hình không *phụ thuộc* vào nhóm nào — bỏ hết 14 đặc trưng
bị nghi thì chỉ tụt 0.96 điểm phần trăm. Nhưng chiều ngược lại cho thấy vấn đề
thật: **chỉ 14 đặc trưng "file có được build tử tế không" đã đạt 93.67%**. Nghĩa
là hai lớp trong ClaMP tách nhau quá dễ, và phần lớn thông tin bị trùng lặp
giữa các đặc trưng.

Kết luận trung thực cho báo cáo: *con số trên ClaMP đo được rằng pipeline hoạt
động đúng, nhưng không đo được năng lực phát hiện mã độc trong thực tế, vì tập
dữ liệu có thiên lệch hệ thống giữa hai lớp.*

## 9. Còn có thể làm thêm gì

| # | Việc | Trạng thái |
|---|---|---|
| 1 | Mô hình động trên dữ liệu thật | ✅ **xong** — MalBehavD-V1, 2.570 mẫu Cuckoo thật |
| 2 | So sánh trực diện ML vs luật cũ | ✅ **xong** — [07](07-doi-chieu-cu-moi.md), chạy trên mẫu của chính đồ án |
| 3 | Hiệu chỉnh xác suất + ngưỡng theo FPR | ✅ **xong** — §6 |
| 4 | Độ bền trước né tránh | ✅ **xong** — §7 |
| 5 | Nghiên cứu loại bỏ đặc trưng | ✅ **xong** — §8 |
| 6 | **Huấn luyện lại trên kho báo cáo CAPE của phòng lab** | ⬜ cần hạ tầng — giá trị cao nhất còn lại |
| 7 | Chia tập theo thời gian (mẫu cũ huấn luyện, mẫu mới kiểm thử) | ⬜ cần dữ liệu có mốc thời gian |
| 8 | Giải thích từng dự đoán (SHAP) | ⬜ |
| 9 | Dùng EMBER-2018 (1,1 triệu mẫu) thay ClaMP | ⬜ dữ liệu vài GB |

## 10. Xuống cấp mềm dẻo

| Tình huống | Hành vi |
|---|---|
| Chưa cài scikit-learn, `AMP_ML_ENABLED=0` | Chạy bình thường bằng luật |
| `AMP_ML_ENABLED=1` nhưng thiếu `static_pe.joblib` | Thẻ ML tĩnh `enabled=False`, chỉ dùng điểm động |
| `AMP_ML_ENABLED=1` nhưng thiếu `dynamic_behaviour.joblib` | Tự lui về bộ luật cho tầng động, ghi rõ "(ML động chưa sẵn sàng, dùng bộ luật thay thế)" |
| File không phải PE (ví dụ `.pdf`) | Thẻ ML tĩnh `not_applicable`, vẫn detonate bình thường |
| File model lệch schema | `ModelLoadError` kèm hướng dẫn huấn luyện lại |

## 11. Tài liệu tham khảo

* A. Kumar, K.S. Kuppusamy, G. Aghila — *ClaMP: A Malware Classifier Dataset with PE header fields* — https://github.com/urwithajit9/ClaMP
* H. Anderson, P. Roth — *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models* (2018) — https://github.com/elastic/ember
* scikit-learn — RandomForestClassifier, GradientBoostingClassifier — https://scikit-learn.org/stable/
* pefile — https://github.com/erocarrera/pefile
* Guo et al., *On Calibration of Modern Neural Networks* (2017) — nguồn gốc chỉ số ECE
* Platt scaling / isotonic regression — https://scikit-learn.org/stable/modules/calibration.html
* Anderson et al., *Learning to Evade Static PE Machine Learning Malware Models via Reinforcement Learning* (2018) — các phép biến đổi né tránh
