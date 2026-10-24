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
| Accuracy (tập test) | **0.9914** |
| Precision (lớp mã độc) | 0.9872 |
| Recall (lớp mã độc) | 0.9963 |
| F1 (lớp mã độc) | 0.9918 |
| ROC-AUC | **0.9996** |
| Cross-validation 5-fold | 0.9900 ± 0.0029 |

Ma trận nhầm lẫn (1.042 mẫu test):

|  | dự đoán lành | dự đoán độc |
|---|---|---|
| **thực tế lành** | 491 | 7 |
| **thực tế độc** | 2 | 542 |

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

### 5.2 Huấn luyện trên dữ liệu thật (cách nên làm cho báo cáo)

```bash
# 1. Thu thập báo cáo JSON từ CAPE vào data/reports/
# 2. Gán nhãn (VirusTotal: >= 5 engine báo độc hại = 1, 0 engine = 0)
python scripts/label_reports_from_virustotal.py --reports-dir data/reports
# 3. Huấn luyện
python -m amp.ml.train_dynamic --reports-dir data/reports --labels data/reports/labels.csv
```

### 5.3 Mô hình bootstrap đi kèm repo

Vì phòng lab chưa có sẵn kho báo cáo đã gán nhãn, repo đi kèm một mô hình
**huấn luyện trên dữ liệu mô phỏng** để pipeline chạy được ngay:

```bash
python -m amp.ml.train_dynamic --bootstrap 3000
```

| Chỉ số | Giá trị |
|---|---|
| Số mẫu | 3.000 (đã trộn 6% nhãn nhiễu) |
| Accuracy | 0.9367 |
| F1 (mã độc) | 0.9373 |
| ROC-AUC | 0.9386 |

> **Mô hình này KHÔNG được dùng làm kết quả trong báo cáo.** Nó chỉ để chạy thử
> đầu-cuối. Metadata mang cờ `synthetic: true`, và `DynamicPredictor` tự động
> chèn dòng cảnh báo "mô hình đang dùng dữ liệu huấn luyện mô phỏng" vào trang
> kết quả hiển thị cho người dùng. Khi có báo cáo thật, huấn luyện lại là cờ
> này biến mất.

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

| Chỉ số | Trước hiệu chỉnh | Sau hiệu chỉnh |
|---|---|---|
| ECE (Expected Calibration Error) | 0.0357 | **0.0028** |

Giảm **13 lần**. Bảng độ tin cậy sau hiệu chỉnh (`mean_predicted` ≈ `observed`
nghĩa là xác suất đáng tin):

| Khoảng điểm | Số mẫu | Dự đoán TB | Thực tế |
|---|---|---|---|
| 0.0 – 0.1 | 487 | 0.001 | 0.000 |
| 0.5 – 0.6 | 16 | 0.500 | 0.438 |
| 0.8 – 0.9 | 6 | 0.875 | 0.833 |
| 0.9 – 1.0 | 533 | 1.000 | 0.998 |

### 6.3 Ngưỡng suy từ ràng buộc, không đặt tay

Với một gateway, câu hỏi đúng không phải "ngưỡng bao nhiêu" mà là **"được phép
chặn nhầm bao nhiêu phần trăm file lành tính?"**. Từ đó suy ngược ra ngưỡng:

| FPR mục tiêu | Ngưỡng | FPR thực tế | Bắt được |
|---|---|---|---|
| 0.1% | 1.000 | 0.20% | 97.61% |
| 0.5% | 0.875 | 0.40% | 98.71% |
| **1.0%** | **0.875** | **0.40%** | **98.71%** |
| 5.0% | 0.010 | 4.42% | 100.00% |

`make train-static` in thẳng ra khuyến nghị:
*"Đặt `AMP_ML_BLOCK_THRESHOLD=0.88` để chặn nhầm khoảng 0.4% file lành tính và
vẫn bắt được 98.7% mã độc."* — một câu có thể đưa thẳng vào báo cáo và bảo vệ được.

Code: [`src/amp/ml/calibration.py`](../src/amp/ml/calibration.py).

## 7. Độ bền trước kỹ thuật né tránh

Một mô hình đạt 99% vẫn vô dụng nếu kẻ tấn công chỉ cần sửa vài byte header là
điểm tụt xuống dưới ngưỡng. Với môn an toàn thông tin, **độ bền quan trọng hơn
độ chính xác**: kẻ tấn công không gửi mẫu ngẫu nhiên, họ gửi mẫu đã chỉnh sửa
có chủ đích.

```bash
make adversarial                          # trên mẫu PE tự sinh
make adversarial-real SAMPLES=~/mau-pe    # trên kho mẫu thật của lab
```

Bảy phép biến đổi được thử, đều chỉ **sửa header, không đổi hành vi khi chạy** —
đúng loại thủ đoạn rẻ tiền nhất mà kẻ tấn công thử đầu tiên:

| Phép biến đổi | Tác động lên đặc trưng |
|---|---|
| `pad_zeros` | độn 512 KB byte 0 → đổi `filesize`, hạ `E_file` |
| `pad_entropy` | độn dữ liệu ngẫu nhiên → đẩy `E_file` lên ~8 |
| `rename_sections` | `UPX1` → `.rdata` → `sus_sections` về 0 |
| `zero_checksum` | xoá `CheckSum` |
| `modern_flags` | bật ASLR/DEP/CFG cho giống file biên dịch tử tế |
| `bump_versions` | nâng phiên bản linker/OS |
| `combined` | tất cả cộng lại |

Hai con số cần đọc: **`mean_drop`** (điểm tụt trung bình — càng lớn càng dễ bị
qua mặt) và **`flipped`** (số mẫu bị lật hẳn nhãn từ độc hại sang sạch — bất kỳ
giá trị nào > 0 đều là né tránh thành công).

> Lưu ý khi đưa vào báo cáo: chạy `--self-test` chỉ dùng mẫu PE tự sinh nên con
> số không đại diện. Kết quả có giá trị phải chạy trên kho mẫu thật của phòng lab.

Code: [`src/amp/ml/robustness.py`](../src/amp/ml/robustness.py).

## 8. Còn có thể làm thêm gì

Xếp theo tỷ lệ *giá trị cho báo cáo / công sức bỏ ra*:

| # | Việc | Vì sao đáng làm | Công sức |
|---|---|---|---|
| 1 | **Gán nhãn kho báo cáo CAPE thật** rồi huấn luyện lại mô hình động | Đây là lỗ hổng lớn nhất còn lại — mô hình động hiện tại là bootstrap mô phỏng | Trung bình (cần chạy sandbox nhiều mẫu) |
| 2 | **So sánh trực diện ML vs luật cũ** trên cùng kho báo cáo đó | Thầy chắc chắn hỏi "ML hơn luật cũ bao nhiêu?" — cần bảng ma trận nhầm lẫn cạnh nhau | Thấp (có dữ liệu là chạy được ngay) |
| 3 | **Chia tập theo thời gian** (huấn luyện trên mẫu cũ, kiểm thử trên mẫu mới) | Chia ngẫu nhiên cho kết quả lạc quan giả; mã độc trôi theo thời gian | Thấp |
| 4 | **Giải thích từng dự đoán** (SHAP) | Trang chặn nói được "chặn vì entropy 7.9 + không có version info" thay vì chỉ một con số | Trung bình |
| 5 | **Dùng tập lớn hơn**: EMBER-2018 (1,1 triệu mẫu) hoặc BODMAS | ClaMP cũ và dễ; EMBER cho con số sát thực tế hơn nhiều | Cao (dữ liệu vài GB) |
| 6 | **Nghiên cứu loại bỏ đặc trưng** (ablation) | Chỉ ra đặc trưng nào thật sự cần — một mục phân tích tốt cho báo cáo | Thấp |
| 7 | **Phát hiện trôi khái niệm** (concept drift) + lịch huấn luyện lại | Phần "vận hành lâu dài" của báo cáo | Thấp (chủ yếu là viết) |

Mục 1 và 2 nên làm trước: chúng biến phần ML từ "có chạy" thành "chứng minh
được là tốt hơn cách cũ".

## 9. Xuống cấp mềm dẻo

| Tình huống | Hành vi |
|---|---|
| Chưa cài scikit-learn, `AMP_ML_ENABLED=0` | Chạy bình thường bằng luật |
| `AMP_ML_ENABLED=1` nhưng thiếu `static_pe.joblib` | Thẻ ML tĩnh `enabled=False`, chỉ dùng điểm động |
| `AMP_ML_ENABLED=1` nhưng thiếu `dynamic_behaviour.joblib` | Tự lui về bộ luật cho tầng động, ghi rõ "(ML động chưa sẵn sàng, dùng bộ luật thay thế)" |
| File không phải PE (ví dụ `.pdf`) | Thẻ ML tĩnh `not_applicable`, vẫn detonate bình thường |
| File model lệch schema | `ModelLoadError` kèm hướng dẫn huấn luyện lại |

## 10. Tài liệu tham khảo

* A. Kumar, K.S. Kuppusamy, G. Aghila — *ClaMP: A Malware Classifier Dataset with PE header fields* — https://github.com/urwithajit9/ClaMP
* H. Anderson, P. Roth — *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models* (2018) — https://github.com/elastic/ember
* scikit-learn — RandomForestClassifier, GradientBoostingClassifier — https://scikit-learn.org/stable/
* pefile — https://github.com/erocarrera/pefile
* Guo et al., *On Calibration of Modern Neural Networks* (2017) — nguồn gốc chỉ số ECE
* Platt scaling / isotonic regression — https://scikit-learn.org/stable/modules/calibration.html
* Anderson et al., *Learning to Evade Static PE Machine Learning Malware Models via Reinforcement Learning* (2018) — các phép biến đổi né tránh
