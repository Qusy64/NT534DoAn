# 09 — Hướng dẫn demo (bản đầy đủ để trình bày hoặc quay video)

Tài liệu này viết để **làm theo từng dòng**. Mỗi bước đều ghi rõ: chạy gì, sẽ thấy gì,
nói gì khi trình bày, và xử lý ra sao nếu hỏng.

Toàn bộ demo chạy được **không cần máy CAPE** — phần sandbox đã có bản giả lập nói đúng
REST API thật của CAPEv2. Máy CAPE chỉ cần cho Màn 4 (tuỳ chọn).

> **Demo ngay trên máy CAPE:** hệ thống đã cài sẵn ở đó (`/opt/amp`), chạy như một
> dịch vụ systemd và gọi CAPE qua `127.0.0.1:8000`. Xem
> [12 — Cài lên máy CAPE](12-cai-len-may-cape.md). Trước khi quay, chạy
> `make check-ready` để biết máy đã đủ điều kiện chưa.

---

## Chuẩn bị (làm trước buổi demo 15 phút)

```bash
cd ~/study/UIT/NT534/DoAn/NT534DoAn

# 1. Cài đặt — chọn MỘT trong hai
make install-ml        # bản CÓ Machine Learning (đồ án môn học)
make install           # bản KHÔNG ML (đồ án thực hành)

# 2. Kiểm tra mọi thứ còn xanh
make test              # phải thấy "415 passed"
make info              # in cấu hình đang dùng
```

Nếu `make test` đỏ thì dừng lại, đừng demo — xem phần [Khi có sự cố](#khi-có-sự-cố).

**Mở sẵn 3 cửa sổ terminal** (hoặc 3 tab), đặt tên trong đầu:

| Cửa sổ | Dùng để | Chuẩn bị sẵn |
|---|---|---|
| A | Chạy demo và các lệnh đo | `cd` vào thư mục đồ án |
| B | Chạy proxy (Màn 3) | `cd` vào thư mục đồ án |
| C | Dự phòng, xem log | `cd` vào thư mục đồ án |

**Mở sẵn bảng trình bày** trong trình duyệt:

```bash
make dashboard         # rồi mở http://127.0.0.1:8899
```

Hoặc mở file tĩnh `bang-trinh-bay.html` bằng cách nhấp đúp — không cần chạy gì.

> **Mẹo quay video:** phóng to chữ terminal (`Ctrl` + `+`) lên ít nhất 16pt. Chữ nhỏ
> là lỗi thường gặp nhất khiến video không xem được.

---

## Màn 0 — Kiểm trước khi demo (2 phút, làm trước mặt thầy cũng được)

Ba lệnh này trả lời được hầu hết câu hỏi hoài nghi, nên chạy ngay đầu buổi:

```bash
make usecases          # 9/9 use case, thu bằng chứng vào demo_evidence/
make verify-usecases   # 7/7 KIỂM NGƯỢC - phá từng tính năng, use case phải HỎNG
make repeat-usecases   # chạy lại nhiều lượt, xem có chập chờn không
```

**Vì sao `verify-usecases` đáng chạy nhất:** một use case báo "ĐẠT" chưa chắc
chứng minh được điều nó nói. Lệnh này cố ý **tắt từng tính năng** rồi bắt use
case tương ứng phải hỏng — bịt mắt MISP thì UC2c phải hỏng, bịt mắt VirusTotal
thì UC2a/UC2b/UC11 phải hỏng. Nếu phá mà vẫn đạt thì phép kiểm đó vô giá trị.

Chính lệnh này đã bắt được UC11 ban đầu **vẫn đạt** dù đã bịt mắt threat intel —
xem [docs/13](13-bo-use-case.md).

Chi tiết chín use case, kể cả **giới hạn của UC5 và UC6**:
[13 — Bộ use case](13-bo-use-case.md).

---

## Màn 1 — Vấn đề của hệ thống cũ (2 phút)

**Chạy (cửa sổ A):**

```bash
make benchmark
```

**Sẽ thấy:** bảng đối chiếu 3 mẫu thật của đồ án cũ, kết thúc bằng hai dòng:

```
  he thong CU    bat dung 1/3 ma doc, chan nham 0/0 file lanh, bo lot 2
  he thong MOI   bat dung 3/3 ma doc, chan nham 0/0 file lanh, bo lot 0
```

**Nói gì:**

> "Đây là 3 mẫu lấy từ chính đồ án cũ của nhóm. Hệ thống cũ chỉ bắt được 1, bỏ lọt 2.
> Đáng nói hơn: với 2 mẫu kia, luật cũ **ném ngoại lệ**. Trong bản gốc, ngoại lệ đó làm
> chết hàm `response()` của mitmproxy — nghĩa là file về tay người dùng mà không qua
> bước quét nào. Đây không phải lỗi nhận diện, mà là lỗi mở toang cổng."

**Chỉ vào màn hình:** dòng `Luat cu nem ngoai le tren 2/3 mau`.

---

## Màn 2 — 14 kịch bản tự động (5 phút)

**Chạy (cửa sổ A):**

```bash
make demo
```

**Sẽ thấy:** proxy thật khởi động, rồi 14 kịch bản chạy lần lượt. Mỗi kịch bản in tiêu đề,
mã HTTP trả về, và lý do quyết định.

**Bốn kịch bản đáng dừng lại giải thích:**

| Số | Tên | Nói gì |
|---|---|---|
| 3 | File .exe độc hại | "Chặn 403, kèm tên họ mã độc, địa chỉ C2 trích từ bộ nhớ, và mã kỹ thuật MITRE ATT&CK" |
| 5 | ZIP có mật khẩu | "Đây là cải tiến 2. Proxy đọc header, thấy file bị mã hoá, trả về trang hỏi mật khẩu thay vì cho qua" |
| 9 | ZIP nén bằng `infected` | "Mật khẩu phổ biến thì hệ thống tự mở, không làm phiền người dùng" |
| 13 | File quá lớn | "Không được im lặng cho qua. Hệ thống cũ cho qua, đó là lỗ hổng" |

Muốn chạy riêng vài kịch bản:

```bash
make demo-list                        # xem danh sách
python3 scripts/demo.py --only 3 5 8  # chỉ chạy 3 kịch bản này
```

**Sau đó chạy lại với Machine Learning:**

```bash
make demo-ml
```

**Nói gì:**

> "Cùng 14 kịch bản, giờ bật tầng Machine Learning. Khác biệt nằm ở phần lý do: thay vì
> chỉ có luật, giờ có thêm điểm xác suất từ hai mô hình. Quan trọng là **tắt ML đi hệ
> thống vẫn chạy đầy đủ** — đó là yêu cầu tách bản thực hành và bản môn học."

---

## Màn 3 — Demo qua trình duyệt, nhìn đúng giao diện người dùng (7 phút)

Đây là màn quan trọng nhất: người xem thấy **giao diện thật**, không phải log.

### Bước 1 — Bật proxy (cửa sổ B)

```bash
make run
```

Để nguyên cửa sổ này chạy. Proxy lắng nghe ở cổng `8080`.

### Bước 2 — Trỏ trình duyệt qua proxy

Dùng Firefox cho dễ (không ảnh hưởng toàn hệ thống):

1. Mở Firefox → Settings → tìm "proxy" → **Network Settings** → Settings…
2. Chọn **Manual proxy configuration**
3. HTTP Proxy: `127.0.0.1`, Port: `8080`
4. Tích **Also use this proxy for HTTPS**
5. OK

### Bước 3 — Cài chứng chỉ (bắt buộc, nếu không HTTPS sẽ báo lỗi)

1. Vào `http://mitm.it`
2. Bấm nút **Firefox** để tải chứng chỉ
3. Firefox → Settings → Privacy & Security → **View Certificates** → Import
4. Chọn file vừa tải, tích **Trust this CA to identify websites**

> Làm bước này **trước buổi demo**, đừng làm lúc đang trình bày.

### Bước 4 — Diễn

Chuẩn bị sẵn vài file để tải. Tạo nhanh:

```bash
# cửa sổ C
mkdir -p /tmp/demo-files && cd /tmp/demo-files
echo "day la tai lieu binh thuong" > tailieu.txt
zip -P 123456 tailieu-co-matkhau.zip tailieu.txt     # ZIP có mật khẩu
python3 -m http.server 9000                           # phục vụ ở cổng 9000
```

Giờ trong trình duyệt (đã qua proxy), tải lần lượt:

| Tải gì | Người xem sẽ thấy | Nói gì |
|---|---|---|
| `http://localhost:9000/tailieu.txt` | File về bình thường | "File sạch đi qua, người dùng không thấy gì khác lạ" |
| `http://localhost:9000/tailieu-co-matkhau.zip` | **Trang hỏi mật khẩu** | "Đây là cải tiến 2. Hệ thống cũ gửi thẳng file này vào Cuckoo, sandbox không mở được, không có hành vi, nên cho qua" |
| Nhập sai mật khẩu | Trang báo còn mấy lần thử | "Có đếm số lần, chống dò mật khẩu" |
| Nhập đúng `123456` | File gốc trả về nguyên vẹn | "Giải nén trong khu cách ly, quét xong mới trả lại" |

**Nhấn mạnh khi trình bày:** trang hỏi mật khẩu hiện **đúng tên file**, và phiên làm việc
chỉ dùng được một lần.

### Bước 5 — Tắt proxy

Về cửa sổ B, nhấn `Ctrl+C`. **Nhớ gỡ cấu hình proxy trong Firefox** sau khi demo xong.

---

## Màn 4 — Sandbox thật (tuỳ chọn, 5 phút)

Màn này cần máy CAPE đang bật. Nếu máy tắt thì **bỏ qua**, đã có Màn 5 thay thế bằng số liệu.

**Kiểm tra máy còn sống:**

```bash
curl -s -m 5 http://100.104.117.21:8000/ >/dev/null && echo "CAPE song" || echo "CAPE tat"
```

Nếu sống, mở trình duyệt vào `http://100.104.117.21:8000`:

1. Vào mục **Submit**, chọn một file `.exe` bất kỳ (ví dụ `data/external/benign/putty.exe`)
2. Chờ khoảng 4–5 phút
3. Vào **Recent**, mở báo cáo

**Chỉ cho người xem:**

- Tab **Behavioral Analysis** — danh sách lời gọi API thật. Với `putty.exe` là **1 647 lời gọi**
- Tab **Signatures** — 17 signature kích hoạt
- **Malscore** — 7.0

**Nói gì:**

> "Đây là putty — phần mềm SSH hợp pháp, ai cũng dùng. Vậy mà điểm nguy hiểm 7.0,
> trong khi ngưỡng chặn của luật là 6.0. Nghĩa là hệ thống sẽ chặn nhầm nó. Con số này
> dẫn thẳng sang màn tiếp theo."

**Nếu máy CAPE tắt:** nói thẳng "máy sandbox đặt ở máy bạn cùng nhóm, hiện không bật,
nhưng kết quả đã đo và lưu lại" rồi chuyển sang Màn 5. Đừng cố sửa giữa buổi.

---

## Màn 5 — Số liệu, và điểm nhấn của cả đồ án (5 phút)

**Chạy (cửa sổ A):**

```bash
make tc4     # 150 báo cáo CAPEv2 thật
```

**Sẽ thấy:** cả ba bộ quyết định đều chặn 150/150, rồi bảng tách từng tín hiệu.

**Nói gì:**

> "Ba bộ luật đều đạt 100%. Nhưng con số này **không chứng minh được gì** — bộ dữ liệu
> này chỉ có mã độc, nên một bộ luật chặn tất cả cũng đạt 100%."

Chỉ vào bảng tín hiệu:

> "Tách ra mới thấy: tín hiệu 'có signature mức 3' một mình bắt cả 150 mẫu, và 33 mẫu
> bị chặn **chỉ** nhờ nó. Đây là tín hiệu dễ dãi nhất."

**Rồi chạy:**

```bash
make tc5     # tỷ lệ chặn nhầm
```

**Sẽ thấy:**

```
  Luat MOI  (AMP_ML_ENABLED=0)                37.5%               100.0%

  Phan mem LANH TINH bi luat moi chan oan:
    ADExplorer64.exe             malscore=8.0
    AccessEnum.exe               malscore=8.0
    Autologon64.exe              malscore=8.0
```

**Nói gì — đây là điểm nhấn của cả bài:**

> "Đây là con số thật. Hệ thống bắt 100% mã độc, nhưng chặn nhầm 37,5% phần mềm hợp pháp.
> Ba cái bị chặn oan đều là công cụ **của chính Microsoft**, tải từ trang chính thức.
>
> Vì sao? Vì chúng đọc bộ nhớ tiến trình khác, liệt kê handle, truy vấn registry hệ thống —
> đúng những hành vi mà bộ luật coi là đáng ngờ. Nhóm cố tình chọn Sysinternals vào bộ mẫu
> vì lý do đó: nó là phép thử khó nhất.
>
> Bài học: **100% phát hiện không miễn phí.** Và đó chính là lý do tầng Machine Learning
> được tách ra bật tắt được — để đo được phần nào do luật, phần nào do mô hình."

**Thêm nếu còn thời gian:**

```bash
make tc3     # EMBER2024 — mã độc né tránh
```

> "Cùng một mô hình: 96,1% trên mẫu thường, nhưng chỉ 54,1% trên mẫu né tránh.
> Mất gần một nửa. Đó là lý do ML tĩnh không được tự quyết, file vẫn phải qua sandbox."

---

## Màn 6 — Kết (1 phút)

Mở lại bảng trình bày (`bang-trinh-bay.html` hoặc `make dashboard`), để nguyên trên màn hình
khi trả lời câu hỏi. Ba con số đầu trang tóm tắt cả bài.

---

## Bản rút gọn 5 phút

Khi chỉ có 5 phút:

```bash
make benchmark      # 1 phút — hệ thống cũ hỏng ở đâu
make demo-list      # bỏ qua, chỉ nói miệng
python3 scripts/demo.py --only 5 7 8    # 2 phút — luồng ZIP mật khẩu
make tc5            # 2 phút — điểm nhấn: 100% phát hiện, 37,5% chặn nhầm
```

---

## Khi có sự cố

| Triệu chứng | Nguyên nhân | Xử lý |
|---|---|---|
| `make demo` báo không tìm thấy `mitmdump` | Chưa cài phụ thuộc | `make install` rồi thử lại |
| `make test` đỏ ở các test ML | Thiếu scikit-learn | `make install-ml` |
| Trình duyệt báo lỗi chứng chỉ | Chưa cài CA của mitmproxy | Vào `http://mitm.it`, cài lại, **khởi động lại trình duyệt** |
| Trình duyệt không vào được mạng sau demo | Quên gỡ proxy | Firefox → Settings → Network Settings → **No proxy** |
| `make tc3`/`tc4` báo thiếu dữ liệu | Chưa tải dữ liệu ngoài | `make tc3-fetch` / `make tc4-fetch` (xem [docs/08](08-testcase-du-lieu-ngoai.md)) |
| `make tc5` báo không thấy `labels.csv` | Chưa chạy mẫu lành tính qua CAPE | Cần máy CAPE; nếu không có, dùng số liệu đã lưu trong `bang-trinh-bay.html` |
| CAPE không phản hồi | Máy bạn cùng nhóm đã tắt | Bỏ Màn 4, dùng Màn 5 |
| Cổng 8080 đã bị chiếm | Tiến trình proxy cũ còn chạy | `pkill -f mitmdump` rồi chạy lại |

**Nguyên tắc khi demo:** nếu một màn hỏng, **đừng sửa trực tiếp trước mặt người xem**.
Nói "phần này đã đo và lưu kết quả", mở bảng trình bày, đi tiếp. Sửa sau buổi.

---

## Câu hỏi thầy có thể hỏi, và trả lời

**"Sao chỉ có 8 mẫu lành tính? Ít quá."**
> Đúng, đó là hạn chế. Mỗi mẫu phải chạy thật trong máy ảo mất 4–5 phút, và máy sandbox
> đặt nhờ máy bạn cùng nhóm nên thời gian có hạn. Con số 37,5% vì vậy chỉ là ước lượng
> sơ bộ, cần nhiều mẫu hơn để kết luận chắc chắn. Nhưng chiều hướng thì rõ: hệ thống
> đang chặn nhầm phần mềm hợp pháp ở mức không chấp nhận được trong thực tế.

**"Tại sao mô hình động lại yếu trên báo cáo CAPE?"**
> Vì nó học trên báo cáo Cuckoo (bộ MalBehavD), còn khi chạy thì đọc báo cáo CAPE.
> Hai sandbox hook tập API khác nhau: mỗi báo cáo CAPE chỉ chứa khoảng 31% từ vựng API
> mà mô hình đã học. Nhóm đã kiểm tra việc chuẩn hoá tên API nhưng không giải quyết được —
> CAPE hook tập API khác hẳn chứ không phải gọi khác tên. Hướng sửa đúng là huấn luyện lại
> trên chính báo cáo CAPE, và công cụ thu thập dữ liệu đó đã viết sẵn (`scripts/cape_batch.py`).

**"Làm sao biết ML thật sự đóng góp gì?"**
> Tắt nó đi rồi đo lại — đó là lý do có `AMP_ML_ENABLED`. Trên 150 báo cáo thật, ML động
> một mình đạt ngưỡng chặn ở 56/150 mẫu, nhưng không mẫu nào bị chặn **chỉ** nhờ ML.
> Nghĩa là ở bộ dữ liệu này ML chưa đóng góp thêm ngoài phần luật đã bắt được.
> Nhóm báo cáo đúng như vậy thay vì tô vẽ.

**"Sandbox có bị mã độc phát hiện không?"**
> Có phòng chống: che dấu vết KVM trong CPUID, giả SMBIOS thành máy Dell thật,
> tắt các dịch vụ lộ máy ảo. Nhưng không có gì tuyệt đối — mã độc tinh vi vẫn phát hiện được.
> Đó là lý do hệ thống không chỉ dựa vào sandbox mà kết hợp threat intel và ML tĩnh.
