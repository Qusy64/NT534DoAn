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

## 6. Xuống cấp mềm dẻo

| Tình huống | Hành vi |
|---|---|
| Chưa cài scikit-learn, `AMP_ML_ENABLED=0` | Chạy bình thường bằng luật |
| `AMP_ML_ENABLED=1` nhưng thiếu `static_pe.joblib` | Thẻ ML tĩnh `enabled=False`, chỉ dùng điểm động |
| `AMP_ML_ENABLED=1` nhưng thiếu `dynamic_behaviour.joblib` | Tự lui về bộ luật cho tầng động, ghi rõ "(ML động chưa sẵn sàng, dùng bộ luật thay thế)" |
| File không phải PE (ví dụ `.pdf`) | Thẻ ML tĩnh `not_applicable`, vẫn detonate bình thường |
| File model lệch schema | `ModelLoadError` kèm hướng dẫn huấn luyện lại |

## 7. Tài liệu tham khảo

* A. Kumar, K.S. Kuppusamy, G. Aghila — *ClaMP: A Malware Classifier Dataset with PE header fields* — https://github.com/urwithajit9/ClaMP
* H. Anderson, P. Roth — *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models* (2018) — https://github.com/elastic/ember
* scikit-learn — RandomForestClassifier, GradientBoostingClassifier — https://scikit-learn.org/stable/
* pefile — https://github.com/erocarrera/pefile
