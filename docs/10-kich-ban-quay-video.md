# 10 — Kịch bản quay video (bám theo use case)

Tài liệu này viết để **đọc trong lúc quay**. Mỗi cảnh ghi rõ: gõ lệnh gì, màn hình sẽ hiện gì,
và nói gì. Lời thoại viết sẵn để bạn đọc thẳng hoặc diễn đạt lại.

Tổng thời lượng: **12–14 phút**. Rút gọn còn 6 phút thì bỏ cảnh 4 và 6.

---

## Chuẩn bị (làm trước khi bấm Record)

```bash
cd ~/study/UIT/NT534/DoAn/NT534DoAn
make test                  # phải thấy "414 passed" — đừng quay nếu đỏ
python3 scripts/demo_dashboard.py --once bang-trinh-bay.html
```

**Phóng to chữ terminal lên ít nhất 16pt.** Chữ nhỏ là lỗi khiến video không xem được — lỗi
thường gặp nhất.

Mở sẵn, chưa cần hiện ra:
- Một cửa sổ terminal ở thư mục đồ án
- `bang-trinh-bay.html` trong một tab trình duyệt
- Firefox đã cài sẵn chứng chỉ mitmproxy (xem [docs/09](09-huong-dan-demo.md) mục Màn 3)

> **Nếu máy CAPE không bật được:** vẫn quay bình thường. Sandbox chạy bản giả lập nói đúng
> REST API thật của CAPEv2, và `summary.json` ghi rõ điều đó. Đừng giấu — nói thẳng khi quay.

---

## Cảnh 1 — Vấn đề (1 phút 30)

**Gõ:**
```bash
make benchmark
```

**Màn hình hiện:** bảng đối chiếu 3 mẫu thật của đồ án cũ.

**Nói:**

> "Đây là ba mẫu lấy từ chính đồ án gốc của nhóm. Hệ thống cũ chỉ bắt được một, bỏ lọt hai.
>
> Nhưng điều đáng nói hơn nằm ở dòng cuối: với hai mẫu bị bỏ lọt, bộ luật cũ **ném ngoại lệ**.
> Trong bản gốc, ngoại lệ đó làm chết hàm `response()` của mitmproxy — nghĩa là file về thẳng
> tay người dùng mà không qua bất kỳ bước quét nào. Đây không phải lỗi nhận diện sai, mà là
> lỗ hổng mở toang cổng."

**Chỉ chuột vào:** dòng `Luat cu nem ngoai le tren 2/3 mau`.

---

## Cảnh 2 — Năm use case chạy tự động (3 phút)

Đây là xương sống của video.

**Gõ:**
```bash
make usecases
```

**Màn hình hiện:** phần đầu in ra môi trường — thành phần nào thật, nào giả lập. Rồi 9 use case
chạy lần lượt.

**Nói khi phần môi trường hiện ra:**

> "Trước khi chạy, hệ thống tự khai báo: proxy, pipeline và phần giải nén đều là thật. Chỉ
> threat intel và sandbox là giả lập — và chúng nói đúng REST API thật, nên đường đi của dữ
> liệu không thay đổi. Mọi con số lát nữa đều kiểm chứng lại được."

**Nói ở UC1:**

> "Use case 1: người dùng tải một file nén có mật khẩu. Proxy đọc header, thấy cờ mã hoá, và
> thay vì cho qua thì nó giữ file lại rồi trả về trang hỏi mật khẩu. Nhập sai thì hỏi lại,
> nhập đúng thì trả lại nguyên vẹn file gốc.
>
> Đây chính là lỗ hổng của hệ thống cũ: nó gửi thẳng file này vào Cuckoo, sandbox không mở
> được nên không thấy hành vi gì, và kết luận là sạch."

**Nói ở UC2a — dừng lại nhấn mạnh:**

> "Use case 2 là phần tôi muốn các bạn chú ý. File này có mã băm đã bị tố cáo trên threat
> intel. Hệ thống chặn nó trong **0,01 giây**.
>
> Và dòng này quan trọng: *sandbox không được dùng tới*. Script tự kiểm chứng bằng cách so số
> task của sandbox trước và sau — không tăng. Tiết kiệm trọn 5 phút chạy máy ảo.
>
> Thêm nữa, file dùng cho use case này **cố ý không chứa dấu hiệu mã độc nào**. Nên nếu nó vẫn
> bị chặn thì chắc chắn nhờ threat intel, không thể nhờ sandbox."

**Nói ở UC4a và UC4b:**

> "Use case 4: mẫu chưa ai biết, không trùng threat intel, nên phải cho nổ trong sandbox. Hệ
> thống đọc báo cáo và chặn, kèm lý do cụ thể: tên họ mã độc, địa chỉ máy chủ điều khiển trích
> từ bộ nhớ, và mã kỹ thuật MITRE ATT&CK.
>
> UC4b là đường đi dài nhất: mã độc mới nằm trong file nén có mật khẩu. Hỏi mật khẩu, giải nén,
> tra threat intel, không trúng, đẩy sang sandbox, rồi mới chặn."

**Kết cảnh:** bảng tổng kết 5/5.

---

## Cảnh 3 — Bằng chứng thu được (1 phút)

**Gõ:**
```bash
ls demo_evidence/
cat demo_evidence/summary.json
```

**Nói:**

> "Mỗi lần chạy đều để lại bằng chứng: log có dấu thời gian, log của proxy, và trang HTML thật
> mà người dùng nhận được. File `summary.json` ghi lại thành phần nào thật, nào giả lập — để
> người đọc báo cáo tự đánh giá, không phải tin lời chúng tôi."

**Mở file** `demo_evidence/UC1_1_trang_hoi_mat_khau.html` bằng trình duyệt.

> "Đây là giao diện người dùng thật sự nhìn thấy."

---

## Cảnh 4 — Demo sống qua trình duyệt (3 phút)

Cảnh thuyết phục nhất, vì không còn là log nữa.

**Cửa sổ 1 — gõ:**
```bash
make run
```

**Cửa sổ 2 — gõ:**
```bash
mkdir -p /tmp/demo && cd /tmp/demo
echo "day la tai lieu noi bo" > tailieu.txt
zip -P 123456 tailieu-mat.zip tailieu.txt
python3 -m http.server 9000
```

**Trong Firefox** (đã trỏ proxy `127.0.0.1:8080`), tải lần lượt:

| Tải gì | Người xem thấy | Nói |
|---|---|---|
| `http://localhost:9000/tailieu.txt` | File về bình thường | "File sạch đi qua, người dùng không thấy gì khác lạ" |
| `http://localhost:9000/tailieu-mat.zip` | **Trang hỏi mật khẩu** | "Đây là cải tiến thứ hai của nhóm" |
| Nhập sai mật khẩu | Trang báo còn mấy lần thử | "Có đếm số lần, chống dò mật khẩu" |
| Nhập `123456` | File gốc trả về | "Giải nén trong khu cách ly, quét xong mới trả lại" |

**Nhấn mạnh:** trang hỏi mật khẩu hiện **đúng tên file**, và phiên làm việc chỉ dùng được một lần.

**Nhớ gỡ cấu hình proxy trong Firefox sau khi quay xong.**

---

## Cảnh 5 — Số liệu, và điểm nhấn của cả đồ án (3 phút)

**Gõ:**
```bash
make tc4
```

**Nói:**

> "150 báo cáo CAPEv2 thật, tải từ một bộ dữ liệu công khai. Cả ba bộ luật đều chặn 150 trên 150.
>
> Nhưng con số 100% này **không chứng minh được gì** — bộ dữ liệu chỉ có mã độc, nên một bộ
> luật chặn tất cả cũng đạt 100%."

**Chỉ vào bảng tín hiệu:**

> "Tách từng tín hiệu ra mới thấy: riêng tín hiệu 'có signature mức 3' đã bắt cả 150 mẫu, và
> 33 mẫu bị chặn **chỉ** nhờ nó. Đây là tín hiệu dễ dãi nhất."

**Gõ:**
```bash
make tc5
```

**Nói — đây là điểm nhấn của cả bài:**

> "Và đây là con số thật. Hệ thống bắt 100% mã độc, nhưng chặn nhầm 37,5% phần mềm hợp pháp.
>
> Ba cái bị chặn oan đều là công cụ **của chính Microsoft** — ADExplorer, AccessEnum, Autologon —
> tải từ trang chính thức. Vì sao? Vì chúng đọc bộ nhớ tiến trình khác, liệt kê handle, truy vấn
> registry hệ thống. Đúng những hành vi mà bộ luật coi là đáng ngờ.
>
> Nhóm cố tình chọn Sysinternals vào bộ mẫu vì lý do đó: nó là phép thử khó nhất.
>
> Bài học: **100% phát hiện không miễn phí.** Và đó chính là lý do tầng Machine Learning được
> tách ra để bật tắt được — để đo được phần nào do luật, phần nào do mô hình."

---

## Cảnh 6 — Machine Learning (2 phút, bỏ được nếu thiếu giờ)

**Gõ:**
```bash
make demo-ml
```

**Nói:**

> "Cùng các kịch bản đó, giờ bật tầng Machine Learning. Khác biệt nằm ở phần lý do: có thêm
> điểm xác suất từ hai mô hình.
>
> Điều quan trọng là **tắt ML đi hệ thống vẫn chạy đầy đủ** — không cần cài scikit-learn. Đó là
> yêu cầu tách bản thực hành và bản môn học."

**Nếu bị hỏi ML tốt đến đâu, trả lời thẳng:**

> "Mô hình động phân biệt tốt trên dữ liệu thật — ROC-AUC 0,99. Nhưng ở ngưỡng đang dùng nó chỉ
> bắt 47%, và không bắt thêm mẫu nào ngoài phần bộ luật đã bắt. Nguyên nhân: dữ liệu huấn luyện
> nhỏ hơn chuẩn ngành 614 lần, và chuỗi API bị cắt còn 1,4% độ dài thật.
>
> Nhóm cũng kiểm chứng rằng ngay mô hình chuẩn ngành EMBER2024 cũng chỉ đạt 54% trước mã độc né
> tránh. Kết luận: ML là lớp bổ sung, không thay được sandbox và luật."

---

## Cảnh 7 — Kết (30 giây)

Mở `bang-trinh-bay.html`, để nguyên trên màn hình khi trả lời câu hỏi.

> "Ba con số đầu trang tóm tắt cả bài: bắt được 100% mã độc, chặn nhầm 37,5% phần mềm thật, và
> chỉ còn 54% khi gặp mã độc biết né tránh. Cảm ơn thầy và các bạn."

---

## Quay tự động — không cần quay tay

Toàn bộ video ở trên đã được quay sẵn bằng máy. Một lệnh duy nhất:

```bash
make video
```

Sinh ra trong `demo_video/`:

| File | Nội dung | Dài |
|---|---|---|
| `day-du.mp4` | **Cả hai phần, ghép sẵn** — nộp được luôn | ~4 phút |
| `usecases.mp4` / `.gif` / `.cast` | Phần terminal | ~2 phút |
| `browser.mp4` / `.webm` | Phần trình duyệt | ~2 phút |
| `screens/NN_*.png` | Ảnh từng màn hình, chèn vào slide | 16 ảnh |
| `downloads/` | File trình duyệt tải về thật, để đối chiếu byte | |
| `browser_summary.json` | Thành phần nào thật, nào giả lập + kết quả tự kiểm | |

Chạy riêng từng phần: `make video-terminal`, `make video-browser`.

### Phần trình duyệt quay bằng gì

`scripts/record_browser.py` điều khiển một **Chromium thật** qua Playwright, cho nó đi qua
**proxy mitmproxy thật**. Trình duyệt tự mở trang, tự gõ mật khẩu vào form, tự bấm nút —
không phải ảnh dựng lại.

Script **tự kiểm 17 điểm** ngay trong lúc quay, không đọc từ log:

- mỗi trang kết quả phải gọi **đúng tên file** vừa bị chặn,
- file sạch tải về phải **khớp sha256** với bản máy chủ phát ra,
- use case 2 phải chặn mà **số task của sandbox không tăng**,
- quay xong còn soi lại ảnh: **không có ảnh trắng** (đo độ lệch chuẩn điểm ảnh) và
  **không có hai ảnh trùng nhau** (so mã băm) — ảnh trùng nghĩa là một bước không
  chứng minh được gì.

Thoát với mã khác 0 nếu có điểm nào hỏng, nên chạy được trong CI.

Tuỳ chọn hay dùng:

```bash
make video-browser                                   # mặc định, CAPE giả lập
python3 scripts/record_browser.py --dwell 2          # nhanh hơn
python3 scripts/record_browser.py --ml               # bật tầng ML
python3 scripts/record_browser.py \
    --real-cape http://127.0.0.1:18000 \
    --real-cape-label "cape-ubuntu @ 100.104.117.21:8000 (Tailscale)"
```

Tuỳ chọn `--real-cape` thêm một cảnh: tải **báo cáo thật** từ máy CAPEv2 của phòng lab qua
mạng, chấm bằng đúng bộ luật, rồi hiện kết quả. Cảnh này tự bỏ qua nếu không liên lạc được —
không bịa ra kết quả không đo được.

Đổi tốc độ phần terminal bằng `PAUSE=6 make video-terminal`; chọn cảnh bằng
`SCENES="test usecases tc5" make video-terminal`.

### Còn thiếu gì

Giao diện **web của CAPE** (trang Django ở cổng 8000) chưa quay được tự động vì cần đăng nhập
phiên thật. Nếu thầy hỏi, mở trực tiếp trong buổi, hoặc dùng cảnh `--real-cape` ở trên — nó đã
chứng minh kết nối tới CAPE thật.

---

## Khi có sự cố giữa buổi

| Hỏng gì | Làm gì |
|---|---|
| Một use case báo HỎNG | Đi tiếp, nói "phần này đã đo và lưu kết quả", mở `demo_evidence/` |
| Trình duyệt lỗi chứng chỉ | Bỏ cảnh 4, chuyển sang mở file HTML trong `demo_evidence/` |
| Cổng 8080 bị chiếm | `pkill -f mitmdump` rồi chạy lại |
| Máy CAPE không bật được | Không sao — bản giả lập đã lo, chỉ cần nói rõ |

**Nguyên tắc:** đang quay mà hỏng thì **đừng sửa trước ống kính**. Nói một câu rồi đi tiếp, sửa
sau và quay lại đoạn đó.
