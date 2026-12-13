# 06 — Kiểm thử và kết quả

## 1. Ba tầng kiểm thử

| Tầng | Số test | Chạy cái gì thật | Lệnh |
|---|---|---|---|
| **Unit** | 348 | Logic từng module, file nén thật do `zip`/`7z` tạo ra, báo cáo Cuckoo thật của đồ án | `make test-unit` |
| **Tích hợp** | 27 | Toàn bộ pipeline với sandbox/threat-intel giả lập trong tiến trình | `make test-unit` |
| **Đầu-cuối (e2e)** | 40 | **Tiến trình `mitmdump` thật**, HTTP thật, server CAPEv2 giả lập **nói đúng REST API thật** | `make test-e2e` |
| **Tổng** | **415** | | `make test` |

Độ bao phủ: **87%** (yêu cầu tối thiểu 80%).

```
TOTAL                               2329 stmts   233 miss   654 branch   87%
```

## 2. E2E kiểm chứng những gì

`tests/e2e/test_e2e_gateway.py` dựng một phòng lab thu nhỏ:

```
requests ──proxy──► mitmdump (tiến trình riêng, nạp addon thật)
                        │
                        ├──► OriginServer   (HTTP thật, phát file)
                        └──► FakeCapeServer (HTTP thật, nói /apiv2/... của CAPEv2)
```

| Test | Khẳng định điều gì |
|---|---|
| `test_normal_web_page_is_untouched` | Trang web thường không bị đụng tới |
| `test_clean_download_arrives_byte_identical` | File sạch về đến client **nguyên vẹn từng byte** |
| `test_malicious_download_is_blocked_with_403` | Mã độc bị chặn 403 |
| `test_cape_really_received_the_sample` | CAPE **thật sự** nhận được mẫu, đúng header `Authorization: Token ...` |
| `test_block_page_quotes_the_cape_findings` | Trang chặn trích đúng tên họ, C2, mã MITRE lấy từ báo cáo CAPE |
| `test_encrypted_zip_returns_a_password_form` | ZIP khoá → trả form nhập mật khẩu |
| `test_wrong_password_is_rejected_and_counted` | Sai mật khẩu → đếm lùi số lần thử |
| `test_correct_password_unlocks_and_blocks_malware_inside` | Mở khoá xong, **mật khẩu được chuyển tiếp sang CAPE** qua `options` |
| `test_correct_password_on_clean_archive_returns_the_file` | Nội dung sạch → trả lại đúng file gốc |
| `test_session_cannot_be_reused_after_success` | Phiên dùng một lần |
| `test_forged_session_id_is_refused` | `session_id = "../../etc/passwd"` bị từ chối |
| `test_default_password_infected_needs_no_prompt` | Mẫu nén bằng `infected` được mở tự động, không làm phiền người dùng |

`tests/e2e/test_e2e_ml_mode.py` chạy **hai tiến trình mitmdump song song** trên
cùng một mẫu — một bật ML, một tắt — và kiểm tra rằng chỉ bản bật ML mới có
dòng "ML tĩnh (PE header): xác suất mã độc ...". Đây là bằng chứng công tắc ML
hoạt động ở mức hệ thống, không chỉ ở mức hàm.

## 3. Rà soát lại chính bộ e2e — nó đã đủ chưa?

Bộ e2e đầu tiên (18 test) **chưa đủ**. Rà soát lại cho thấy nó mới phủ đường đi
"đẹp": HTTP thường, định dạng ZIP, CAPE trả lời ngay lập tức, một người tải một
file. Mười một nhánh quan trọng chưa được chạm tới:

| Nhánh chưa phủ | Vì sao nguy hiểm nếu bỏ qua |
|---|---|
| **HTTPS** | Thực tế gần như mọi lượt tải đều qua TLS. Nếu khâu bóc TLS hỏng thì cả hệ thống vô dụng mà mọi test HTTP vẫn xanh |
| File vượt ngưỡng quét | Chính là lỗ hổng CRITICAL ở §4.2 — unit test bắt được, e2e thì không |
| Zip lồng zip | Payload thật không được bóc ra quét |
| Định dạng 7z | Chỉ ZIP được kiểm, 7z có đường mã lỗi riêng |
| CAPE trả lời chậm | Vòng lặp chờ chưa bao giờ được chạy thật |
| CAPE chết hẳn | Phát hiện ra hệ thống **fail-open** — xem §4.3 |
| Nhiều người tải cùng lúc | Hệ thống cũ hỏng đúng ở đây (`report_id` toàn cục) |
| Đoán mật khẩu song song | Chính là lỗi race ở §5.4 |
| Phiên hết hạn | TTL chưa bao giờ được kiểm trên tiến trình thật |
| Threat intel (MISP/VT) | Chưa có server giả lập nào |
| Dọn kho cách ly | File độc có thể nằm lại trên đĩa sau khi chặn |

Đã bổ sung **21 test e2e** cho đúng 11 nhánh đó, chia thành ba nhóm:

| File | Nội dung |
|---|---|
| `test_e2e_https.py` | Toàn bộ luồng qua TLS: mitmproxy tự sinh CA, client tin CA đó, origin dùng chứng chỉ tự ký. Kiểm cả luồng hỏi mật khẩu qua HTTPS |
| `test_e2e_hardening.py` | File quá lớn, zip lồng zip (2 và 4 lớp), 7z có mật khẩu, VirusTotal trúng IOC, phiên hết hạn, 6 lượt tải song song, 8 lượt đoán mật khẩu song song, dọn kho cách ly |
| `test_e2e_sandbox_states.py` | CAPE chậm (pending → running → reported), CAPE chết hẳn, kiểm tra không busy-loop |

Sau khi bổ sung: **39 test e2e**. Sau này thêm một test nữa cho header
`X-AMP-Stage` (nhìn HTML không biết tầng nào đã chặn, mà đó đúng là thứ UC11
cần phân biệt) → **40 test e2e**.

## 4. Lỗi do e2e phát hiện mà unit test bỏ sót

Đây là lý do phải có tầng e2e. Cả hai lỗi đều không thể lộ ra khi dùng mock.

### 4.1 Addon tự quét lại phản hồi của chính nó (nghiêm trọng)

**Triệu chứng:** nhập đúng mật khẩu, nội dung bên trong sạch, nhưng người dùng
nhận lại… **trang hỏi mật khẩu** thay vì file.

**Nguyên nhân:** mitmproxy vẫn gọi hook `response()` cho cả những phản hồi được
tạo ra trong hook `request()`. Addon trả file gốc kèm
`Content-Disposition: attachment` → `looks_like_download()` trả True → addon
quét lại chính file đó → lại phát hiện ZIP có mật khẩu → lại hỏi mật khẩu.
Một vòng lặp mà người dùng không bao giờ thoát ra được.

**Sửa:** mọi phản hồi do addon sinh ra đều gắn header `X-AMP-Handled: 1`;
`response()` thấy header này thì bỏ qua.
Test hồi quy: `test_addon_does_not_rescan_its_own_response`.

### 4.2 Trang hỏi mật khẩu không hiện tên file

**Triệu chứng:** trang luôn hiển thị chữ "file nen" thay vì tên file thật.

**Nguyên nhân:** `AnalysisResult` cho trường hợp `NEED_PASSWORD` không mang
`artifact`, nên `pages.page_for()` rơi vào giá trị mặc định.

**Sửa:** pipeline gắn `FileArtifact` mô tả gói nén đang bị giữ vào kết quả.
Test hồi quy: `test_password_page_shows_the_real_filename`.

### 4.3 Sandbox chết = mọi file lạ được cho qua (fail-open)

Test `test_gateway_survives_a_dead_sandbox` ban đầu chỉ kiểm "gateway không
sập". Nhưng khi xem kỹ nội dung trả về thì thấy: CAPE chết → không có bằng
chứng nào → kết luận ALLOW → **file đi thẳng tới người dùng**. Kẻ tấn công chỉ
cần làm sandbox bận hoặc chết là bypass toàn bộ hệ thống.

**Sửa:** thêm chính sách `AMP_ON_SCAN_ERROR`:

| Giá trị | Hành vi |
|---|---|
| `warn` (mặc định) | Hiện trang "hệ thống không quét được file này", người dùng tự quyết định |
| `block` | Chặn hẳn — an toàn nhất nhưng chặn cả lưu lượng bình thường khi sandbox chết |
| `allow` | Cho qua — **không khuyến nghị**, chỉ để đối chiếu với hành vi của hệ thống cũ |

Cấu hình sai chính tả thì lui về `warn`, **không** lui về `allow`. Chính sách
này không bao giờ ghi đè một phát hiện thật: threat intel trúng thì vẫn BLOCK.

## 5. Một vấn đề bảo mật phát hiện khi viết test biên

Gói nén **không lấy ra được file nào** (gói hỏng, hoặc định dạng/biến thể mà thư
viện của ta không đọc được nhưng máy nạn nhân vẫn mở được) trước đây rơi vào
nhánh "rỗng" và được **cho qua im lặng**. Đó là một đường vòng: kẻ tấn công chỉ
cần tạo gói nén mà `rarfile`/`py7zr` đọc ra 0 entry.

Đã sửa theo đúng chính sách *unscannable file* của các Secure Web Gateway
thương mại: trả về **WARN** kèm lý do "không đọc được nội dung bên trong nên
không thể quét", thay vì ALLOW.
Test: `test_unreadable_archive_is_flagged_unscannable_not_allowed`.

## 6. Rà soát bằng agent chuyên trách — 9 lỗi đã sửa

Sau khi code xong, mã nguồn được đưa qua hai agent rà soát độc lập
(`security-reviewer` và `python-reviewer`). Dưới đây là những gì họ tìm ra và
cách đã xử lý.

### 6.1 CRITICAL — `zlib.error` không được bắt, gateway sập ngẫu nhiên

ZipCrypto chỉ kiểm tra mật khẩu bằng **một byte**, nên khoảng **1/256** mật
khẩu sai vẫn lọt qua bước kiểm tra. Dữ liệu giải ra khi đó là rác và tầng
giải nén ném `zlib.error` — một ngoại lệ **không** thuộc
`OSError`/`RuntimeError`/`ValueError`, tức là không nằm trong khối `except` cũ.
Ngoại lệ bay thẳng ra ngoài và làm chết nguyên request của người dùng.

Đây chính là nguyên nhân của một test "chập chờn" quan sát được trong lúc phát
triển — hoá ra không phải test hỏng mà là **lỗi thật, xác suất 1/256**.

**Sửa:** bắt thêm `zlib.error`, và quan trọng hơn là **bỏ hẳn cách đoán ý nghĩa
lỗi bằng cách dò chuỗi** (`"password" in str(exc).lower()`). Nay phân loại theo
ngữ cảnh: *đã cung cấp mật khẩu mà vẫn hỏng → coi là sai mật khẩu*. Cách này
không vỡ khi thư viện đổi cách diễn đạt lỗi, và luôn fail-closed.

Test hồi quy dùng fixture cố định `tests/fixtures/zipcrypto_collision.zip` với
mật khẩu `wrong312` — cặp này luôn rơi đúng vào nhánh lỗi, nên test kiểm được
**mỗi lần chạy** thay vì thỉnh thoảng mới chạm tới.

### 6.2 CRITICAL — file quá lớn đi lọt mà không được quét (fail-open)

Phản hồi lớn hơn 100 MB trước đây khiến `response()` `return` sớm, nghĩa là
file **đi thẳng tới người dùng không qua bất kỳ bước quét nào**. Kẻ tấn công chỉ
cần độn file cho vượt ngưỡng là bypass toàn bộ hệ thống. Ngoài ra biến
`AMP_MAX_ARCHIVE_MB` được khai báo và ghi trong tài liệu nhưng **không nơi nào
đọc** — một cấu hình chết tạo cảm giác an toàn giả.

**Sửa:** vượt ngưỡng → trả trang "file quá lớn để quét" (chính sách
*unscannable*), và `AMP_MAX_ARCHIVE_MB` nay thực sự điều khiển ngưỡng đó.

### 6.3 HIGH — 7z/RAR không chặn dung lượng trong lúc giải nén

Nhánh ZIP đếm từng chunk và dừng ngay khi vượt ngưỡng, nhưng 7z và RAR chỉ xem
kích thước **khai báo trong header** rồi gọi `extractall()` một phát không kiểm
soát — đúng thứ mà một decompression bomb khai gian header sẽ lợi dụng.

**Sửa:** RAR nay giải nén theo luồng từng entry giống ZIP (chặn được giữa
chừng). 7z — do `py7zr` không cho đọc theo luồng — kiểm tra dung lượng **thật**
ngay sau khi giải nén và xoá sạch nếu vượt. Docstring đã sửa lại cho đúng phạm
vi bảo vệ thay vì hứa quá.

### 6.4 MEDIUM — đếm số lần nhập sai mật khẩu bị đua (race condition)

`record_attempt()` là đọc–sửa–ghi không khoá. Nhiều request `POST /amp/unlock`
song song cùng một phiên đều đọc được cùng một giá trị cũ, nên bộ đếm chỉ tăng
**một** lần dù có 12 lần thử — giới hạn "tối đa 5 lần" bị vô hiệu hoàn toàn.

**Sửa:** bọc đọc–sửa–ghi trong khoá file `fcntl.flock`.
Test: 12 luồng cùng lúc → bộ đếm phải đúng bằng 12.

### 6.5 MEDIUM — `AMP_MAX_NESTED_DEPTH` là cấu hình chết

Zip lồng trong zip trước đây được xử lý như một file nhị phân thường: payload
thật bên trong **không hề được bóc ra để quét tĩnh/ML**. Đây là kỹ thuật làm mù
rất phổ biến.

**Sửa:** pipeline nay đệ quy vào các gói nén lồng nhau cho tới
`AMP_MAX_NESTED_DEPTH` lớp. Gói lồng có mật khẩu riêng, hoặc lồng sâu quá giới
hạn, bị xếp vào *unscannable* (WARN) thay vì cho qua im lặng.

### 6.6 MEDIUM — mặc định không kiểm tra chứng chỉ TLS của MISP

`misp_verify_cert` mặc định `False` trong mã nguồn → ai quên đặt biến môi
trường sẽ chạy với TLS không xác thực, lộ khoá MISP và cho phép kẻ xen giữa
tiêm kết quả "sạch" giả.

**Sửa:** mặc định trong mã nguồn đổi thành `True`. Phòng lab dùng chứng chỉ tự
ký thì tắt một cách **có ý thức** bằng `AMP_MISP_VERIFY_CERT=0` trong `.env`,
và addon in cảnh báo khi phát hiện cấu hình này.

### 6.7 MEDIUM — mật khẩu người dùng đi qua HTTP không mã hoá tới sandbox

CAPE cần mật khẩu để giải nén trong máy ảo, nên mật khẩu bắt buộc phải truyền
đi. Mặc định là loopback nên an toàn, nhưng không có gì ngăn người triển khai
trỏ `AMP_CAPE_URL` sang một máy khác qua `http://`.

**Sửa:** addon in cảnh báo rõ ràng lúc khởi động nếu URL sandbox là HTTP và
không phải loopback.

### 6.8 MEDIUM — `poll_interval=0` làm vòng lặp quay 100% CPU

`wait_for_report` chỉ `sleep` khi `poll_interval` khác 0, nên đặt 0 sẽ dội
request liên tục vào REST API của CAPE. **Sửa:** kẹp sàn 1 giây.

### 6.9 LOW — chuỗi lỗi nội bộ hiển thị cho người dùng

Thông báo ngoại lệ (có thể chứa đường dẫn nội bộ, chi tiết thư viện) được render
thẳng vào trang trả về trình duyệt. **Sửa:** người dùng chỉ thấy thông báo
chung; chi tiết ghi vào log phía máy chủ. Hàm `_short()` còn lọc bỏ đường dẫn
tuyệt đối khỏi mọi chuỗi lỗi có thể lọt ra ngoài.

### Những điểm được xác nhận là KHÔNG có lỗi

* **Symlink thoát thư mục trong 7z/RAR** — `py7zr` và `rarfile` tự kiểm tra
  đích symlink; `_collect_artifacts` cũng bỏ qua symlink. Tuy vậy
  `requirements.txt` đã được ghim sàn `py7zr>=0.21.0`, `rarfile>=4.2` vì các
  bản cũ hơn chưa có kiểm tra này.
* **SSRF qua tên file / URL** — URL gửi tới VirusTotal chỉ dựng từ SHA256 do hệ
  thống tự tính; MISP nhận hash qua API của `pymisp`; URL sandbox do người vận
  hành cấu hình. Không có đường nào để dữ liệu ngoài điều khiển đích request.
* **Thoát ngữ cảnh thuộc tính HTML** — `html.escape()` chạy với `quote=True`
  mặc định nên `"` và `'` đều được thoát; mọi giá trị động đều nằm trong thuộc
  tính có dấu nháy kép.
* **Tính bất biến** — toàn bộ dataclass đều `frozen=True`; mọi thay đổi đều qua
  `dataclasses.replace`. Không nơi nào biến đổi tại chỗ.
* **Quy tắc kiến trúc ML** — `amp.ml` chỉ được import trong hai nhánh trễ, cả
  hai đều nằm sau kiểm tra `settings.ml.enabled`.

## 7. Khoá API bị lộ trong mã nguồn gốc — cần xử lý

Quét bảo mật trên `legacy/` tìm thấy **hai khoá thật nằm cứng trong mã**:

| File gốc | Loại khoá | Trạng thái |
|---|---|---|
| `misp_mitmproxy.txt` (2 chỗ) | MISP API key | đã che trong repo |
| `cuckoo.txt` | Cuckoo API Bearer token | đã che trong repo |

Trong repo này cả hai đã được thay bằng `<<REDACTED_...>>`. **Nhưng chúng đã
từng tồn tại ở dạng rõ trong file nộp bài**, nên phải coi là đã lộ:

1. Vào MISP → Administration → List Auth Keys → thu hồi khoá cũ, cấp khoá mới.
2. Cấp lại API token của sandbox.
3. Khoá mới đặt trong `.env` (đã nằm trong `.gitignore`), không bao giờ commit.

Hệ thống mới đọc toàn bộ khoá từ biến môi trường qua `Settings.from_env()` —
không còn chỗ nào nhận giá trị mặc định là khoá thật.

## 8. Kết quả mô hình

### Tầng tĩnh (dữ liệu thật — ClaMP, 5.210 mẫu)

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 0.9933 |
| ROC-AUC | 0.9994 |
| ECE trước / sau hiệu chỉnh | 0.0357 → **0.0056** (sigmoid) |
| Ngưỡng tại FPR 1% | 0.591 (FPR thật 0.60%, bắt được 99.45%) |

> Nghiên cứu loại bỏ đặc trưng (`make ablation`) cho thấy phần lớn con số này
> đến từ thiên lệch của tập ClaMP chứ không phải năng lực phát hiện — xem
> [04 §8](04-cai-tien-3-machine-learning.md).

### Tầng động (dữ liệu thật — MalBehavD-V1, 2.570 mẫu Cuckoo)

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 0.9553 |
| F1 (mã độc) | 0.9550 |
| ROC-AUC | 0.9808 |
| Hiệu chỉnh được chọn | `none` (GradientBoosting vốn đã khá chuẩn) |

> Bản trước dùng dữ liệu mô phỏng cho tầng này. Đã thay bằng dữ liệu thật;
> metadata của mô hình ghi `synthetic: false`.

### Đối chiếu với hệ thống cũ

Trên chính mẫu và kết quả VirusTotal của đồ án cũ: hệ thống cũ bắt đúng 1/3,
hệ thống mới 3/3. Chi tiết và ba lỗi của hệ thống cũ mà phép đối chiếu phơi
ra: [07](07-doi-chieu-cu-moi.md).

Xem phần "đọc con số một cách trung thực" trong [04](04-cai-tien-3-machine-learning.md) §4.3 và §5.3.

## 9. Chạy lại toàn bộ

```bash
make install-dev
make dataset && make train-all
make test            # 415 test (~70 giây)
make test-e2e        # chỉ 40 test đầu-cuối
make coverage        # báo cáo HTML trong htmlcov/
make adversarial     # đo độ bền trước kỹ thuật né tránh
make ablation        # bao nhiêu phần của điểm số là thiên lệch tập dữ liệu
make benchmark       # đối chiếu hệ thống cũ vs mới
```
