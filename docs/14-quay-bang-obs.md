# 14 — Quay video demo bằng OBS Studio

Tài liệu này viết cho **người tự quay bằng tay bằng OBS**, không phải bản quay tự động
(bản tự động xem [10 — Kịch bản quay video](10-kich-ban-quay-video.md)).

Người đọc ngồi ở **máy Windows**, ghi hình hai cửa sổ: một terminal SSH vào máy CAPE,
và một trình duyệt trỏ proxy vào gateway. Máy CAPE **không có giao diện đồ hoạ** nên
không chạy OBS trên đó được.

---

## ⚠ Đọc phần này trước, đừng bỏ qua

Trên máy lab hiện tại, **nộp một file nhị phân cho CAPEv2 thật sẽ làm cả máy khởi động lại.**

Nguyên nhân: CAPE cố bật máy ảo phân tích `cuckoo1`, mà máy đang chạy ảo hoá lồng
(Windows → VirtualBox → KVM), nên host sập. Đây **không phải phỏng đoán** — đã đo ngày
21/12/2026:

| Lần thử | Kết quả |
|---|---|
| Nộp `malware.exe` qua gateway (chế độ CAPE thật) | máy reboot, `uptime` về 6 phút |
| Thử lại lần hai | máy reboot, `uptime` về 7 phút |
| Task `#95` sinh ra | kẹt `pending`, không bao giờ xong |

Lịch sử task trên máy: phần lớn là `failed_analysis`. Vài task `reported` nhưng báo cáo
có **0 tiến trình, 0 lời gọi API, malscore 0.0** — máy ảo chưa hề chạy mẫu lần nào.

**Vì vậy: bật chế độ an toàn trước khi quay.** Một lệnh:

```bash
make demo-safe
```

Nó bật hai dịch vụ trên máy CAPE:

| Dịch vụ | Địa chỉ | Là gì |
|---|---|---|
| `amp-cape-stub` | `127.0.0.1:8900` | CAPEv2 **giả lập** — nói đúng REST API thật, cùng đường đi dữ liệu, cùng mã `src/amp/sandbox/cape.py`. Khác đúng một điểm: không có máy ảo nào chạy mẫu |
| `amp-demo-files` | `100.104.117.21:9000` | Kho 10 file demo kèm trang chủ. Chỉ việc bấm chuột, không phải gõ lệnh tạo file |

Xem đang ở chế độ nào: `make demo-status`. Quay về CAPE thật: `make demo-real` (có cảnh báo).

**Phải nói rõ trong video rằng sandbox đang là bản giả lập.** Đừng trình bày nó như
sandbox thật — thầy hỏi một câu là lộ, và mất nhiều hơn là được.

---

## Cảnh nào mới thật sự rủi ro

Tài liệu này nhắc kiểm `make demo-status` ở nhiều chỗ. Thận trọng thì không hại, nhưng
nên biết chính xác chỗ nào mới nguy hiểm để khỏi hoang mang:

| Nhóm lệnh | Có đụng CAPE thật không | Vì sao |
|---|---|---|
| **Demo qua trình duyệt** | **CÓ — đây là chỗ duy nhất nguy hiểm** | Đi qua gateway `amp-gateway`, mà gateway đọc `AMP_CAPE_URL` trong `/opt/amp/.env` |
| `make usecases`, `make demo`, `make demo-ml` | **không** | Tự dựng proxy riêng và sandbox giả lập riêng, không dùng gateway lẫn `.env` |
| `make verify-usecases`, `make repeat-usecases` | **không** | Gọi lại `demo_usecases.py`, cùng cơ chế trên |
| `make test`, `make benchmark`, `make tc4`, `make tc5`, `make nessus-diff` | **không** | Chỉ đọc file báo cáo có sẵn trên đĩa, không nộp mẫu đi đâu |

**Đã kiểm:** đặt `AMP_CAPE_URL` trỏ vào một cổng chết rồi chạy `make usecases` — nó vẫn
dùng sandbox giả lập nội bộ và use case vẫn đạt. Tức là các lệnh `make` không bị ảnh
hưởng bởi chế độ của gateway.

Nói ngắn: **bật `make demo-safe` một lần đầu buổi là đủ**, và điều thật sự quan trọng là
**đừng tải file qua trình duyệt khi đang ở chế độ CAPE thật**.

---

## Trạng thái máy đã kiểm (21/12/2026)

| Hạng mục | Giá trị |
|---|---|
| Máy CAPE | Ubuntu 22.04.5, 4 nhân, 12 GB RAM, trống 46 GB, **không có GUI** |
| Địa chỉ | `100.104.117.21` (Tailscale) — máy Windows phải cùng tailnet |
| Gateway | `amp-gateway.service` active + enabled, nghe `100.104.117.21:8080` |
| Kho file demo | `http://100.104.117.21:9000/` |
| Chứng chỉ CA | `/opt/amp/data/mitm/mitmproxy-ca-cert.pem`, quyền 644, hạn 2036 |
| Thư mục ứng dụng | `/opt/amp` (môi trường Python: `/opt/amp/.venv`) |
| Cổng mở từ Windows | 22, 8080, 9000 |
| Windows có sẵn | `ssh.exe`, `scp.exe` (OpenSSH 9.5p2) |

## Mười file trong kho demo — đã đo kết quả thật

Gọi **từ chính máy Windows** qua proxy, ở chế độ an toàn:

| File | Kết quả | Tầng chặn |
|---|---|---|
| *(trang chủ)* | 200 — đi qua, **không bị quét** | — |
| `tailieu.txt` | 200, **khớp từng byte** | — |
| `clean.pdf` | 200, về nguyên vẹn | — |
| `malware.exe` | **403 tức thì** | `rules` |
| `nested.zip` | **403** (bóc nhiều lớp rồi mới quét) | `rules` |
| `infected.zip` | **403** (tự mở bằng mật khẩu phổ biến, không hỏi) | `rules` |
| `slip.zip` | **403** (zip-slip, chặn trước cả sandbox) | `archive` |
| `locked-clean.zip` | trang hỏi mật khẩu → sai: *"còn 4 lần thử"* → đúng: **trả ZIP gốc khớp từng byte** | — |
| `locked-malware.zip` | trang hỏi mật khẩu → nhập đúng rồi mới chặn | — |
| `locked.7z` | trang hỏi mật khẩu (định dạng 7z) | — |
| `huge.bin` | **200, tải về bình thường** | — |

Mật khẩu cho các gói nén: `BiMat@2026`

> **`huge.bin` không ra trang "file quá lớn"** — và đó là **đúng**. Ngưỡng thật trong
> cấu hình là `AMP_MAX_ARCHIVE_MB=100`, mà file chỉ 3 MB. Bản demo tự động hạ ngưỡng
> xuống 2 MB mới hiện được trang đó. Đừng hứa cảnh này trong video.

Mọi file đều là **mẫu tổng hợp của đồ án** (chuỗi `MZ` + một dấu hiệu dành riêng cho
bản giả lập nhận ra), **không phải mã độc thật**.

---
## Chuẩn bị OBS Studio trên máy Windows

Máy CAPE không có giao diện đồ hoạ nên không chạy được OBS trên đó — toàn bộ việc ghi hình phải làm trên máy Windows của Long, ghi lại cửa sổ terminal SSH và cửa sổ trình duyệt. Phần này hướng dẫn cài và cấu hình OBS Studio trên máy Windows đó, từ con số 0.

### Trước khi bắt đầu: hai điều kiện tiên quyết

**1. Mạng:** Máy Windows của Long phải đang kết nối vào cùng mạng Tailscale với máy CAPE thì mới SSH được vào `cape@100.104.117.21` (cổng 22) và cấu hình proxy trỏ vào `100.104.117.21:8080` được — đây là địa chỉ Tailscale nội bộ, không phải địa chỉ mở ra Internet. Nếu chưa cài/đăng nhập Tailscale trên máy Windows, SSH và proxy ở các bước Scene/Source bên dưới sẽ không kết nối được.

**2. An toàn sandbox — kiểm tra TRƯỚC khi bấm Record ở cảnh "Terminal - CAPE":** Nộp file nhị phân qua gateway AMP khi máy đang ở chế độ CAPE THẬT đã từng làm cả máy CAPE bị khởi động lại — thực tế đã xảy ra 2 lần, mỗi lần task kẹt ở trạng thái "pending" và không bao giờ xong. Nếu cảnh quay có chạy các lệnh đụng tới sandbox (`make usecases`, `make demo`, hoặc các bước liên quan UC4a/UC4b), phải kiểm tra trạng thái trước bằng:

```
bash /opt/amp/scripts/demo_mode.sh trang-thai
```

Nếu chưa ở chế độ an toàn, chuyển sang bằng:

```
sudo bash /opt/amp/scripts/demo_mode.sh an-toan
```

Đây là bước nằm ngoài phạm vi cấu hình OBS, nhưng là điều kiện bắt buộc trước khi ghi hình bất kỳ cảnh nào chạm tới sandbox — bỏ qua bước này có rủi ro lặp lại đúng sự cố reboot đã xảy ra trước đó.

### Tải và cài đặt

Tải OBS Studio từ trang chính thức **obsproject.com** (mục Download), chọn bản cho Windows. Không tải từ các trang mirror hay tổng hợp phần mềm khác — bản cài đặt sửa đổi có thể kèm theo phần mềm rác, và với một đồ án về malware thì càng không nên tự đưa phần mềm không rõ nguồn gốc vào máy đang dùng để demo.

Chạy file cài đặt với cấu hình mặc định là đủ. Lần đầu mở OBS, phần mềm sẽ hỏi có muốn chạy "Auto-Configuration Wizard" (trình hướng dẫn tự động dò cấu hình) không — bỏ qua, vì trình này tối ưu cho livestream (ưu tiên bitrate thấp, ổn định mạng), trong khi nhu cầu ở đây là ghi file cục bộ, cần cấu hình riêng như bên dưới.

### Output — encoder, bitrate, định dạng file

Vào **Settings → Output**, đổi **Output Mode** từ "Simple" sang **"Advanced"**. Bản Simple chỉ cho chọn vài mức chất lượng dựng sẵn; bản Advanced mới cho chỉnh được encoder, chế độ bitrate và định dạng — ba thứ cần kiểm soát để chữ trong terminal không bị vỡ khi nén.

Sang tab **Recording** trong Output:

| Mục | Giá trị | Vì sao |
|---|---|---|
| Type | Standard | Không cần ghép luồng, không streaming |
| Encoder | NVENC H.264 nếu máy có card NVIDIA; nếu không thì x264 | NVENC chạy trên chip riêng của GPU, không giành CPU với terminal/trình duyệt đang mở → ít giật hơn. Kiểm có NVIDIA không bằng Task Manager → tab Performance → xem có mục GPU ghi NVIDIA |
| Rate Control | **CRF** (x264) hoặc **CQP** (NVENC) | Hai chế độ này giữ **chất lượng cố định**, bitrate tự co giãn theo nội dung — cảnh terminal đứng yên thì tốn ít dung lượng, cảnh cuộn màn hình nhanh thì tự tăng bitrate. Dùng CBR (bitrate cố định) sẽ phí dung lượng lúc đứng yên và thiếu bitrate lúc động, dễ vỡ chữ đúng lúc cần đọc nhất |
| CRF / CQP | **16–18** | Chữ terminal là các cạnh sắc, tương phản cao (chữ trắng/xanh trên nền đen) — khác hẳn video quay cảnh thật vốn có nhiễu hạt che bớt lỗi nén. Giá trị mặc định 23 vẫn ra hình "được" với cảnh quay thường, nhưng ở cỡ chữ terminal sẽ thấy viền chữ bị mờ, số 0 và số 8 dễ lẫn. 16–18 giữ chữ sắc nét, đổi lại là file nặng hơn — chấp nhận được vì video demo chỉ vài phút |
| Preset (chỉ x264) | veryfast | Preset chỉ ảnh hưởng tốc độ mã hoá, không phải trần chất lượng — CRF vẫn ép đạt đúng mức chất lượng đã chọn, preset nhanh chỉ tốn thêm bitrate một chút để bù. Đổi lại máy có CPU rảnh hơn để chạy đồng thời SSH + trình duyệt mà không giật |
| Keyframe Interval | 2 | Giá trị mặc định 0 để OBS tự chọn cũng được; đặt 2 giây cho ổn định nếu sau này cần cắt/dựng video |
| Format | **MKV** | MKV ghi theo kiểu an toàn — nếu OBS hay máy đứng giữa chừng, file quay dở vẫn mở được và xem lại được phần đã quay. MP4 ghi theo kiểu phải "chốt" lúc kết thúc; nếu bị ngắt giữa chừng (crash, mất điện) file MP4 coi như hỏng, không mở được |
| Path | Một ổ đĩa còn trống nhiều (ít nhất vài GB) | Ở CRF 16–18, một video vài phút có thể nặng vài trăm MB đến hơn 1 GB |

Quay xong, vào **File → Remux Recordings** để đổi .mkv sang .mp4 — lúc này không còn rủi ro bị ngắt giữa chừng nữa nên đổi sang MP4 cho dễ mở bằng trình phát video thông thường và dễ nộp bài.

### Video — độ phân giải canvas/output và FPS

Vào **Settings → Video**:

- **Base (Canvas) Resolution**: đặt đúng bằng độ phân giải màn hình thật của máy Windows (xem ở Windows Settings → System → Display). Thường là 1920x1080, nhưng Long cần tự kiểm tra máy mình, không mặc định theo số có sẵn.
- **Output (Scaled) Resolution**: đặt **bằng với Base**, tức là **không scale**.

Đây là điểm dễ bị bỏ qua nhất nhưng ảnh hưởng trực tiếp đến việc đọc được chữ hay không: nếu để Output thấp hơn Base, OBS phải scale hình xuống trước khi nén. Việc scale (dù chọn bộ lọc Lanczos là bộ lọc nét nhất trong ba lựa chọn) vẫn làm mềm viền chữ một lớp, rồi bộ nén H.264 lại làm mờ thêm một lớp nữa trên nền đã mềm sẵn — hai lớp mờ cộng lại thì chữ trong cửa sổ terminal nhỏ (dòng lệnh, log) gần như không đọc được khi xem lại. Giữ Output = Base để chỉ chịu đúng một lớp nén, không chịu thêm lớp scale.

Nếu sau này buộc phải hạ Output vì máy yếu không tải nổi khi ghi, chọn bộ lọc downscale **Lanczos**, không chọn Bilinear/Bicubic — Lanczos giữ cạnh nét hơn hai bộ còn lại, dù cả ba đều chậm hơn nhau không đáng kể.

**FPS**: chọn **30** trong "Common FPS Values". Nội dung quay ở đây là terminal gõ lệnh và trình duyệt — không có chuyển động nhanh kiểu game hay thể thao, nên 60fps không mang lại gì hơn 30fps về mặt đọc được chữ, mà lại tăng gấp đôi khối lượng mã hoá mỗi giây — đúng vào lúc cần dành CPU/GPU cho việc giữ chữ nét ở bước trên. 30fps vẫn đủ mượt cho con trỏ nhấp nháy và cuộn trang.

### Audio — micro, mức âm, lọc tiếng ồn

Vào **Settings → Audio**:

- **Desktop Audio**: đặt **Disabled**, trừ khi có lý do cụ thể cần ghi âm thanh hệ thống (ví dụ âm báo từ trình duyệt). Không cần âm thanh desktop trong video này — bật lên chỉ thêm rủi ro lẫn tạp âm hoặc tiếng vọng.
- **Mic/Auxiliary Audio**: chọn đúng thiết bị micro đang dùng (tên thiết bị thật hiện trong danh sách dropdown — không đoán được tên cụ thể vì tuỳ máy của Long).
- **Sample Rate**: giữ mặc định 48kHz — chuẩn chung cho video, không cần đổi.

Sau khi chọn micro, mở khung **Audio Mixer** ở màn hình chính OBS, nói thử vài câu ở âm lượng bình thường như lúc thuyết trình, quan sát thanh mức âm:

- Mức nói chuyện bình thường nên nằm quanh **-20dB đến -12dB** (vùng xanh/vàng).
- Tuyệt đối không để chạm **0dB** (vạch đỏ) — chạm đỏ nghĩa là bị clipping, âm thanh rè/vỡ tiếng và **không sửa được sau khi đã quay**, phải quay lại cảnh đó.
- Nếu mức quá thấp (dưới -40dB dù đã nói to), tăng độ nhạy micro trong Windows Sound Settings trước, rồi mới chỉnh thêm trong OBS — đừng chỉ tăng gain trong OBS vì gain khuếch đại luôn cả tiếng ồn nền theo cùng tỉ lệ.

Thêm hai filter vào nguồn Mic (chuột phải vào nguồn Mic trong Audio Mixer → Filters → dấu +):

1. **Noise Suppression**, method **RNNoise** — lọc tiếng ồn nền liên tục (quạt tản nhiệt máy, tiếng ù phòng) dựa trên mô hình huấn luyện sẵn, chạy trên CPU chứ không cần GPU riêng, chất lượng tốt hơn phương pháp Speex cũ.
2. **Noise Gate**, dùng mức mặc định của OBS (Close threshold khoảng -32dB, Open threshold khoảng -26dB, Attack 25ms, Hold 200ms, Release 150ms) — filter này tự tắt hẳn đường mic khi không ai nói, chặn tiếng gõ phím hoặc tiếng ồn nhỏ lọt vào giữa các câu thoại.

Thứ tự hai filter này cũng nên đúng như trên (Noise Suppression trước, Noise Gate sau) vì Gate quyết định "có tiếng hay im" dựa trên tín hiệu đã được lọc sạch, nếu đảo ngược thì Gate có thể đọc nhầm tạp âm là giọng nói.

### Hotkeys — phím bật/dừng ghi

Vào **Settings → Hotkeys**, tìm hai dòng **Start Recording** và **Stop Recording**, gán:

- Start Recording: **F9**
- Stop Recording: **F10**

Lý do chọn F9/F10 thay vì phím khác: đây là hai phím gần như không ai gán sẵn chức năng gì trong Windows Terminal hay trình duyệt, khác với F5 (refresh trang), F11 (toàn màn hình trình duyệt), hay F1 (trợ giúp) — những phím này bấm nhầm trong lúc quay sẽ làm gián đoạn chính cửa sổ đang ghi. Hotkey của OBS hoạt động toàn cục (global), nghĩa là bấm được ngay cả khi cửa sổ đang focus là Windows Terminal hay trình duyệt chứ không phải cửa sổ OBS — nhờ vậy Long không phải Alt+Tab quay lại OBS để bấm Record, tránh vừa làm lộ cửa sổ OBS vào khung hình (nếu đang dùng Display Capture) vừa làm đứt mạch demo.

Nhớ **bấm thử Start/Stop vài lần trước khi quay thật** để chắc hai phím này không bị phần mềm khác trên máy chiếm mất — nếu trùng, đổi sang tổ hợp khác (ví dụ Ctrl+F9/Ctrl+F10) ngay trong màn hình Hotkeys này.

### Scene và Source: Display Capture, Window Capture, Audio Input

Ba loại nguồn hay dùng nhất, và khi nào nên chọn loại nào:

| Loại Source | Bắt gì | Dùng khi | Rủi ro |
|---|---|---|---|
| **Display Capture** | Toàn bộ một màn hình vật lý, kể cả taskbar, thông báo popup, con trỏ chuột | Cần cho thấy việc chuyển qua lại giữa nhiều cửa sổ, hoặc thao tác trên desktop (mở file, xem Explorer) | Dễ vô tình lộ thông báo Windows, cửa sổ khác đang mở, hoặc chính cửa sổ OBS nếu nó đang hiện trên màn hình đó |
| **Window Capture** | Đúng một cửa sổ ứng dụng, khung hình cố định bất kể cửa sổ đó di chuyển | Cần quay riêng cửa sổ Windows Terminal (SSH vào máy CAPE) hoặc riêng cửa sổ trình duyệt, không muốn lẫn gì khác | Một số ứng dụng tăng tốc phần cứng có thể hiện màn hình đen nếu chọn sai "Capture Method" (xem phần lỗi hay gặp bên dưới) |
| **Audio Input Capture** | Một thiết bị âm thanh, gắn trực tiếp vào một Scene cụ thể | Chỉ cần khi muốn mic tự tắt/bật riêng theo từng Scene (ví dụ Scene giới thiệu có nhạc nền, các Scene sau thì không) | Dễ nhầm với mic đã khai báo sẵn ở Settings → Audio, gây ra hai nguồn mic cùng lúc → tiếng bị vọng/lặp |

Với video này, vì cần giọng thuyết minh chạy liên tục xuyên suốt mọi cảnh, **không cần thêm Audio Input Capture riêng** — chỉ cần khai báo mic một lần ở Settings → Audio (mục trên) là nó tự có mặt trong Audio Mixer ở mọi Scene.

Giữa Display Capture và Window Capture: chọn **Window Capture** cho cả hai nội dung chính (cửa sổ SSH và cửa sổ trình duyệt). Lý do: Long đang quay trên chính máy làm việc hằng ngày của mình, Display Capture sẽ quay luôn mọi thứ khác đang mở trên cùng màn hình đó (các tab khác, thông báo, file khác) — Window Capture cắt gọn đúng nội dung cần trình bày, không phải dọn dẹp desktop trước mỗi lần quay, và khung hình luôn nhất quán giữa các lần quay thử.

### Tạo scene và chuyển cảnh

Tạo tối thiểu ba Scene (khung **Scenes** ở góc dưới trái OBS, bấm dấu + để thêm):

1. **"Terminal - CAPE"**
   - Thêm Source → **Window Capture**, trỏ vào cửa sổ Windows Terminal/PowerShell đang SSH vào `cape@100.104.117.21`.
   - Dùng cho các đoạn chạy lệnh `make` trên máy CAPE qua SSH.
   - **Trước khi bấm Record ở Scene này**, nếu lệnh sắp chạy có đụng tới sandbox (`make usecases`, `make demo`, UC4a/UC4b), xem lại mục "An toàn sandbox" ở đầu bài — xác nhận `demo_mode.sh` đang ở trạng thái `an-toan`.
2. **"Trinh duyet - Proxy"**
   - Thêm Source → **Window Capture**, trỏ vào cửa sổ trình duyệt đã cấu hình proxy trỏ vào `100.104.117.21:8080` (cổng này đã mở sẵn từ máy Windows sang máy CAPE).
   - Dùng cho đoạn minh hoạ qua gateway AMP, ví dụ các UC chạy qua proxy.
3. **"Terminal + Trinh duyet"**
   - Thêm cả hai Window Capture ở trên vào cùng một Scene, kéo nhỏ một cái lại đặt góc màn hình (kiểu picture-in-picture) — dùng cho đoạn cần vừa gõ lệnh vừa cho thấy kết quả hiện ra ở trình duyệt gần như đồng thời, ví dụ lúc tổng hợp kết quả cuối (UC6).

Cách chuyển cảnh: bấm trực tiếp vào tên Scene trong khung Scenes, hoặc gán Hotkey riêng cho từng Scene (**Settings → Hotkeys**, kéo xuống sẽ thấy từng Scene có dòng riêng, ví dụ gán Ctrl+1, Ctrl+2, Ctrl+3) để chuyển cảnh bằng phím mà không cần rời tay khỏi bàn phím đang gõ lệnh.

Về kiểu chuyển cảnh (**Scene Transitions**, góc dưới giữa OBS): để mặc định **Cut** (chuyển ngay lập tức, không hiệu ứng). Đây là video kỹ thuật minh hoạ thao tác thật, không phải video quảng cáo — hiệu ứng mờ dần (Fade) sẽ tạo ra một khoảng khung hình trộn lẫn giữa cảnh terminal và cảnh trình duyệt, nhìn như lỗi hình chứ không có giá trị trình bày gì thêm. Nếu vẫn muốn mềm hơn một chút, Fade khoảng 200–300ms là đủ, không nên để lâu hơn.

### Lỗi hay gặp với OBS

**Màn hình đen khi dùng Display Capture (hoặc cả Window Capture với một số ứng dụng):**
Nguyên nhân phổ biến nhất là sai phương thức bắt hình so với cách ứng dụng đó vẽ lên màn hình (một số ứng dụng hiện đại dùng tăng tốc phần cứng mà phương thức bắt hình kiểu cũ không đọc được). Cách xử lý: mở thuộc tính của Source đó (chuột phải → Properties), tìm mục **Capture Method** (hoặc **Window Capture Method**), thử đổi giữa các lựa chọn có sẵn trong dropdown đó (ví dụ phương thức dùng API bắt hình riêng của Windows 10/11 so với phương thức cũ hơn) cho tới khi hình hiện ra bình thường. Nếu máy có cả card đồ hoạ tích hợp lẫn card rời, cũng nên kiểm trong Windows Settings xem OBS đang được gán chạy bằng card nào, đổi thử sang card còn lại.

**Tiếng vọng / tiếng lặp:**
Thường do vừa bật loa ngoài vừa bật mic cùng lúc — mic bắt lại chính âm thanh phát ra từ loa, tạo vòng lặp. Khắc phục đơn giản nhất: **dùng tai nghe thay vì loa ngoài** trong lúc quay. Nếu vẫn nghe vọng dù đã đeo tai nghe, kiểm tra mục **Monitoring** của nguồn mic trong Audio Mixer (chuột phải vào nguồn mic → Advanced Audio Properties → Audio Monitoring) — nếu đang để "Monitor and Output" thì đổi về "Monitor Off" hoặc "Monitor Only", vì chế độ đó cho phát lại chính tiếng mic ra loa/tai nghe ngay khi đang thu, dễ gây một lớp vọng nữa nếu độ trễ phần cứng lớn.

**Video giật / khựng khi xem lại:**
Mở **View → Stats** trong lúc đang ghi để xem có cảnh báo "Encoding overloaded" hay số "Dropped Frames" tăng không — đây là dấu hiệu máy không theo kịp tốc độ mã hoá đã đặt. Thứ tự xử lý từ dễ đến khó:
1. Đóng bớt ứng dụng nền không cần thiết trong lúc quay.
2. Nếu đang dùng x264 (không có GPU NVIDIA), hạ CRF xuống (tăng số, ví dụ từ 16 lên 20) hoặc đổi preset nhanh hơn — đổi lại chữ sẽ kém nét hơn một chút, nhưng đỡ giật còn quan trọng hơn vì giật thì cả video phải quay lại.
3. Kiểm ổ đĩa đang ghi vào có phải ổ phụ gắn ngoài qua USB tốc độ chậm không — đổi sang ổ cứng/SSD trong của máy.
4. Nếu máy có GPU NVIDIA mà vẫn đang chọn encoder x264, đổi sang NVENC — việc mã hoá chuyển hẳn sang chip riêng của GPU, giải phóng CPU cho chính các ứng dụng đang được quay (terminal, trình duyệt).

---

## Chuẩn bị terminal SSH và trình duyệt trên Windows

Hai cửa sổ này là toàn bộ nội dung hình ảnh của video. Máy CAPE không có giao diện đồ hoạ nên không quay được gì trực tiếp trên đó — mọi thứ người xem thấy đều đi qua terminal SSH và trình duyệt trên máy Windows của Long. Vì vậy hai cửa sổ này phải đọc được rõ ràng ngay từ lần xem đầu tiên, không cần dừng video để nhìn kỹ.

Từ máy Windows, cổng 22 và 8080 đã được xác nhận mở sang `100.104.117.21` — đây là địa chỉ **Tailscale** của máy CAPE, không phải địa chỉ mạng thường. Tailscale bản thân nó là một mạng VPN overlay, nên điều kiện cần trước mọi lệnh dưới đây là: máy Windows của Long đã cài Tailscale, đã đăng nhập, và nằm chung tailnet với máy CAPE (việc kiểm tra cổng 22/8000/8080 ở trên vốn đã được thực hiện từ chính máy Windows đó, nghĩa là Tailscale đã sẵn sàng). Với điều kiện đó, các lệnh ssh/scp bên dưới chạy thẳng, không cần cài thêm VPN phụ hay máy trung gian (jump host) nào khác.

### Cửa sổ 1 — Terminal SSH vào máy CAPE

**Dùng Windows Terminal, không dùng cửa sổ PowerShell/cmd cổ điển.** Lý do không phải là thẩm mỹ: cửa sổ console cổ điển có "QuickEdit Mode" bật sẵn — chỉ cần lỡ tay bấm chuột vào trong lúc đang quay là phiên SSH **đứng hình** (Windows coi đó là đang "chọn văn bản" và tạm dừng luồng dữ liệu), rồi phải bấm phím bất kỳ mới chạy tiếp. Windows Terminal không có vấn đề này, lại chỉnh được cỡ chữ và bảng màu theo từng hồ sơ (profile) dễ hơn.

Mở Windows Terminal, kiểm tra kết nối trước khi quay:

```powershell
ssh cape@100.104.117.21
```

Nếu hệ thống hỏi mật khẩu: gõ bình thường (màn hình sẽ không hiện ký tự nào khi gõ mật khẩu — đó là hành vi mặc định của SSH, không phải lỗi) rồi Enter. Cách này dùng được để kiểm tra, nhưng **không nên dùng khi quay chính thức**: gõ sai một ký tự giữa lúc đang ghi hình là phải dừng, xoá, quay lại — rất dễ lộ trong video cuối cùng. Nên đổi sang khoá SSH trước buổi quay:

```powershell
ssh-keygen -t ed25519
```

Bấm Enter qua hết các câu hỏi (dùng đường dẫn mặc định, có thể để trống passphrase nếu muốn đăng nhập không hỏi gì thêm). Sau đó chép khoá công khai sang máy CAPE. Windows không có sẵn `ssh-copy-id` như Linux, nên làm thủ công. Trước tiên đảm bảo thư mục `~/.ssh` đã tồn tại và có quyền đúng trên máy cape — nếu bỏ qua bước này, `cat >>` bên dưới sẽ báo lỗi "No such file or directory" khi `~/.ssh` chưa có, hoặc sshd sẽ âm thầm bỏ qua khoá nếu quyền thư mục/file không phải 700/600:

```powershell
ssh cape@100.104.117.21 "mkdir -p ~/.ssh && chmod 700 ~/.ssh"
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh cape@100.104.117.21 "cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Hai lệnh này sẽ hỏi mật khẩu — nhập xong thì từ lần sau `ssh cape@100.104.117.21` vào thẳng, không hỏi gì nữa. Kiểm tra lại bằng cách gõ đúng lệnh `ssh cape@100.104.117.21` ở trên lần nữa; nếu vào thẳng không hỏi mật khẩu là xong.

*(Windows 10/11 bản mới thường có sẵn client OpenSSH tích hợp trong PowerShell — nhưng điều này chưa được xác nhận cụ thể trên máy Windows của Long, nên cần kiểm tra lại bằng cách chạy thử `ssh` trong PowerShell trước buổi quay; nếu báo "not recognized", phải bật tính năng OpenSSH Client qua Settings → Apps → Optional Features trước.)*

Trước khi bấm Record, chỉnh ba thứ sau trên cửa sổ Windows Terminal (vào biểu tượng mũi tên xuống cạnh tab mới → **Settings**, hoặc `Ctrl+,`):

| Thứ cần chỉnh | Vì sao quan trọng |
|---|---|
| **Cỡ chữ** — tăng lên ít nhất 18–20pt (Settings → Profiles → PowerShell → Appearance → Text size, hoặc giữ `Ctrl` và lăn chuột/bấm `+` ngay trong cửa sổ) | Đây là lỗi hay gặp nhất khiến video vô dụng. Chữ đủ to để đọc được khi video bị YouTube/Zoom nén lại — nén video luôn làm mờ chi tiết nhỏ trước tiên. Cách kiểm nhanh: phóng to tới mức dòng lệnh dài nhất dự kiến gõ vẫn không bị xuống dòng xấu, rồi lùi lại xa màn hình xem có đọc được không |
| **Bảng màu** — chọn scheme nền tối, chữ sáng, tương phản cao (ví dụ "Campbell" hoặc "One Half Dark" có sẵn trong Windows Terminal); tránh scheme nhiều màu bão hoà hoặc chữ xám nhạt trên nền xám | Tương phản thấp cộng với việc nén video làm chữ nhoè thêm lần nữa — hai lỗi cộng dồn |
| **Tắt hiệu ứng trong suốt (acrylic)** — Settings → Profiles → PowerShell → Appearance → bỏ tích "Enable acrylic material in the background" | Nền trong suốt để lộ hình ảnh phía sau cửa sổ; khi OBS quay theo kiểu "Window Capture" hoặc "Display Capture", phần nền lộ ra đó làm chữ khó đọc hơn và nhìn lộn xộn trên video |

**Đặt kích thước cửa sổ cố định trước khi bấm Record, không resize giữa chừng.** Chọn một kích thước khớp với độ phân giải canvas của OBS (ví dụ 1280×720 hoặc khớp tỉ lệ 16:9 OBS đang dùng) rồi để nguyên suốt buổi quay. Nếu OBS phải co giãn một cửa sổ kích thước lệch để vừa khung hình, chữ sẽ bị mờ thêm một lớp nữa ngoài phần mờ do nén video.

### Cửa sổ 2 — Trình duyệt trỏ proxy vào `100.104.117.21:8080`

> **Cảnh báo an toàn trước khi làm bất kỳ bước nào dưới đây:** gateway AMP chỉ được phép test/quay khi đang ở chế độ giả lập an toàn. Trên máy CAPE, chạy `bash /opt/amp/scripts/demo_mode.sh trang-thai` để xác nhận; nếu không chắc là đang ở chế độ an toàn, chạy `sudo bash /opt/amp/scripts/demo_mode.sh an-toan` trước. Trong suốt quá trình cấu hình và test proxy/chứng chỉ ở phần này, **chỉ mở các trang HTML thông thường để kiểm tra kết nối, tuyệt đối không tải bất kỳ file .exe hay file nhị phân nào qua proxy này** — nộp một file nhị phân qua gateway khi đang ở chế độ CAPE thật là nguyên nhân đã làm máy CAPE khởi động lại 2 lần trong thực tế.

Firefox và Chrome/Edge xử lý proxy khác hẳn nhau trên Windows — chọn nhầm cách có thể làm proxy ảnh hưởng tới toàn bộ máy thay vì chỉ một cửa sổ:

| | Firefox | Chrome / Edge |
|---|---|---|
| Nơi lưu cấu hình proxy | Trong hồ sơ (profile) của riêng Firefox | Cài đặt proxy **của Windows** (Settings → Network & Internet → Proxy) — Chrome và Edge đều đọc chung chỗ này |
| Ảnh hưởng | Chỉ cửa sổ Firefox đi qua proxy, các ứng dụng khác trên Windows không bị ảnh hưởng | **Toàn bộ máy** đi qua proxy — mọi app, mọi tab khác, kể cả lúc không demo — cho tới khi tắt lại |
| Khuyến nghị | Dùng cái này để quay, rủi ro thấp hơn | Chỉ dùng nếu thật sự cần minh hoạ Chrome/Edge; nhớ tắt ngay sau khi quay |

**Cấu hình Firefox** (an toàn hơn, nên dùng cho buổi quay chính):

1. Vào `about:preferences` → cuộn xuống **Network Settings** → **Settings…**
2. Chọn **Manual proxy configuration**
3. HTTP Proxy: `100.104.117.21`, Port: `8080`
4. Tích **Also use this proxy for HTTPS** (bản Firefox mới có thể ghi là "Use this proxy server for all protocols")
5. OK

**Cấu hình Chrome/Edge** (đổi proxy của cả Windows, chỉ làm khi thật sự cần):

1. Settings của Windows → **Network & Internet** → **Proxy**
2. Bật **Manual proxy setup**
3. Address: `100.104.117.21`, Port: `8080`
4. Save

Cài chứng chỉ CA để quét được HTTPS (bỏ qua bước này thì chỉ demo được HTTP — mọi trang HTTPS sẽ báo lỗi chứng chỉ không tin cậy, vì trình duyệt thấy proxy đang "đứng giữa" và không nhận ra chứng chỉ giả lập của nó). Lấy file chứng chỉ về máy Windows bằng `scp` — Windows 10/11 bản có sẵn client OpenSSH thì lệnh này chạy thẳng trong PowerShell (xem ghi chú "cần kiểm tra lại" ở Cửa sổ 1 nếu `ssh`/`scp` báo not recognized):

```powershell
scp cape@100.104.117.21:/opt/amp/data/mitm/mitmproxy-ca-cert.pem .
```

Cài chứng chỉ vừa tải, cách cài khác nhau theo trình duyệt vì hai trình duyệt đọc kho chứng chỉ khác nhau (giống sự khác biệt về proxy ở trên):

- **Firefox**: `about:preferences#privacy` → cuộn xuống **Certificates** → **View Certificates…** → tab **Authorities** → **Import…** → chọn file `mitmproxy-ca-cert.pem` → tích **Trust this CA to identify websites**.
- **Chrome/Edge**: hai trình duyệt này không giữ kho chứng chỉ riêng mà dùng kho chứng chỉ của Windows, nên cài bằng lệnh `certutil` trong PowerShell (chạy tại thư mục vừa `scp` file về):

  ```powershell
  certutil -addstore -user Root mitmproxy-ca-cert.pem
  ```

  Lệnh này thêm chứng chỉ vào kho "Trusted Root" của riêng tài khoản Windows đang đăng nhập (`-user`), không cần quyền quản trị máy và không ảnh hưởng tài khoản khác.

Làm xong hai bước cấu hình proxy và cài chứng chỉ, cùng với việc xác nhận gateway đang ở chế độ an toàn, **trước** khi bấm Record, không làm giữa buổi quay — vừa mất thời gian vừa không có gì hay để xem.

> **Bắt buộc gỡ bỏ ngay sau khi quay xong:** nếu dùng Firefox, vào lại Network Settings, đổi về **No proxy**. Nếu đã đổi proxy của Windows cho Chrome/Edge, vào lại Settings → Network & Internet → Proxy, **tắt Manual proxy setup**. Quên bước này nghĩa là mọi kết nối mạng sau đó (hoặc toàn bộ máy, nếu đã đổi proxy hệ thống) vẫn bị buộc đi qua gateway AMP, trong khi gateway đó không phải dịch vụ dùng hàng ngày.

---

## Kiểm tra trước khi bấm Record

Làm đúng thứ tự dưới đây, đừng nhảy cóc. Bước đầu tiên quyết định máy CAPE có còn sống sót qua buổi quay hay không — nếu bỏ qua nó, mọi bước sau đều vô nghĩa.

### 1. Bật chế độ an toàn — bắt buộc, làm trước tiên

Đây là bước quan trọng nhất trong toàn bộ danh sách này. Lý do: máy CAPE thật đã bị crash **hai lần** khi nộp file nhị phân thật qua gateway ở chế độ CAPE thật. CAPEv2 thật sẽ cố khởi động máy ảo phân tích (cuckoo1), nhưng vì máy đang chạy ảo hóa lồng (Windows → VirtualBox → KVM), việc khởi động máy ảo đó làm sập luôn máy CAPE — cả hai lần đều reboot (uptime tụt về 6-7 phút), và task đứng ở trạng thái "pending" vĩnh viễn, không bao giờ xong. Nói cách khác: quay bằng CAPE thật không phải là "chậm", mà là **có xác suất mất trắng buổi quay vì máy tự khởi động lại giữa chừng**.

Giải pháp là chuyển sang bản giả lập (stub) trước khi làm bất cứ điều gì khác.

Lệnh dưới đây chạy trên chính máy CAPE, nên cần một phiên SSH đang mở vào `cape@100.104.117.21` (phiên này có thể là một cửa sổ tạm để thao tác, khác với cửa sổ SSH sẽ xuất hiện trong video ở bước 5 — nếu từ trước đến giờ chưa từng SSH vào máy CAPE lần nào, mở được kết nối đó trước đã theo cách làm ở bước 5, rồi quay lại đây):

```bash
sudo bash /opt/amp/scripts/demo_mode.sh an-toan
```

Lệnh này cài và bật dịch vụ systemd `amp-cape-stub` (CAPEv2 giả lập, nghe ở `127.0.0.1:8900`), rồi đổi `AMP_CAPE_URL` sang địa chỉ đó và khởi động lại `amp-gateway`. Bản giả lập trả đúng REST API của CAPEv2 thật và đi qua đúng đoạn code `src/amp/sandbox/cape.py` — khác duy nhất là không có máy ảo nào thật sự chạy mẫu, nên không có gì để crash.

Nếu lệnh báo lỗi (ví dụ không cài được dịch vụ, hoặc gateway không khởi động lại được): **dừng lại, đừng quay.** Nội dung thông báo lỗi cụ thể cần kiểm tra trực tiếp trên máy thật vì không nằm trong danh sách sự thật đã có sẵn ở đây.

### 2. Xác nhận lại chế độ an toàn đã thật sự bật

Đừng tin bằng mắt là lệnh ở bước 1 chạy xong là xong — kiểm tra lại cho chắc:

```bash
bash /opt/amp/scripts/demo_mode.sh trang-thai
```

Kết quả đúng phải cho thấy gateway đang trỏ tới bản giả lập ở `127.0.0.1:8900`, **không phải** `127.0.0.1:8000` (địa chỉ CAPE thật). Nhìn kỹ đúng dòng địa chỉ này — nếu còn thấy `127.0.0.1:8000`, nghĩa là chế độ an toàn chưa có hiệu lực thật sự, dù lệnh ở bước 1 có vẻ chạy thành công.

Nếu vẫn thấy CAPE thật: chạy lại lệnh ở bước 1. Nếu chạy lại vẫn không đổi, dừng hẳn việc quay cho tới khi xử lý xong — tuyệt đối không nộp file nhị phân qua gateway khi chưa chắc chắn đang ở bản giả lập.

### 3. Chạy `make check-ready`

```bash
cd /opt/amp && make check-ready
```

Lệnh này kiểm tra máy đã đủ điều kiện để quay chưa (đây là mục đích chính thức của lệnh, theo danh sách lệnh `make` có thật trên `/opt/amp`). Kết quả đúng là lệnh chạy xong không có dòng báo lỗi nào. Nội dung chi tiết từng dòng kiểm tra in ra màn hình thì cần xem trực tiếp lúc chạy — việc đó cần kiểm lại trên máy thật, không đoán trước ở đây.

Nếu lệnh báo thiếu điều kiện gì đó: xử lý đúng theo thông báo đó trước, đừng quay khi `check-ready` chưa sạch.

### 4. Chạy `make test` — đảm bảo mọi thứ còn xanh

```bash
cd /opt/amp && make test
```

Bộ test có 415 test (348 unit + 27 tích hợp + 40 e2e), chạy khoảng 70 giây. Chạy lại ngay trước khi quay để chắc chắn không có gì vừa bị hỏng kể từ lần test gần nhất — quay một đoạn demo rồi phát hiện ra lúc dựng video là có test đỏ thì phải quay lại từ đầu, mất công hơn nhiều so với tốn thêm 70 giây ở đây.

Kết quả đúng: toàn bộ 415 test pass, không có test nào fail hay bị skip ngoài ý muốn. Nếu có test đỏ: dừng lại, không quay. Sửa xong, chạy lại `make test` tới khi xanh hết rồi mới quay tiếp.

### 5. Kiểm tra SSH vào được máy CAPE

Cửa sổ terminal là một trong hai thứ sẽ xuất hiện trong video, nên phải chắc kết nối ổn trước khi bấm Record, từ máy Windows:

```
ssh cape@100.104.117.21
```

Cổng 22 từ máy Windows tới máy CAPE đã được xác nhận là mở, nên nếu lệnh này không vào được, vấn đề nhiều khả năng nằm ở Tailscale trên máy Windows (chưa bật, chưa kết nối) chứ không phải ở cổng mạng. Kết quả đúng: đăng nhập thành công, ra được prompt của user `cape`.

Nếu không vào được: kiểm tra Tailscale trên máy Windows đang chạy và đã kết nối vào mạng Tailscale chưa, rồi thử lại. Nếu vẫn không được, cần kiểm lại trực tiếp — nguyên nhân cụ thể hơn không nằm trong danh sách sự thật đã có.

### 6. Kiểm tra gateway đang thật sự nghe

Từ phiên SSH vừa mở ở bước 5, kiểm tra dịch vụ gateway:

```bash
sudo systemctl status amp-gateway
```

Kết quả đúng: trạng thái `active (running)` và `enabled`. Gateway chỉ nghe ở địa chỉ Tailscale `100.104.117.21:8080`, không mở ra Internet — đây là lý do máy quay (Windows) và máy CAPE bắt buộc phải cùng nằm trong mạng Tailscale thì trình duyệt mới trỏ proxy vào được.

Nếu dịch vụ không active: `sudo systemctl restart amp-gateway`, sau đó quay lại bước 2 để xác nhận chế độ an toàn vẫn còn hiệu lực (khởi động lại gateway không tự ý đổi lại CAPE thật, nhưng kiểm tra lại cho chắc không thừa).

### 7. Kiểm tra trình duyệt trên Windows vào được qua proxy

Đây là cửa sổ thứ hai sẽ xuất hiện trong video. Trên máy Windows, trỏ proxy của trình duyệt (hoặc hệ thống) vào:

```
100.104.117.21:8080
```

Cổng 8080 từ máy Windows đã được xác nhận là mở. Vì gateway chặn và giải mã HTTPS để phân tích (mitmproxy), trình duyệt cần tin tưởng chứng chỉ CA của gateway thì mới load được trang HTTPS mà không báo lỗi chứng chỉ. Chứng chỉ nằm ở:

```
/opt/amp/data/mitm/mitmproxy-ca-cert.pem
```

Copy file này về máy Windows (ví dụ bằng `scp` qua kết nối SSH ở bước 5) rồi import vào kho chứng chỉ tin cậy của trình duyệt hoặc hệ điều hành Windows.

Kết quả đúng: mở một trang HTTPS bất kỳ qua proxy, trang load bình thường, không có cảnh báo chứng chỉ không hợp lệ.

Nếu vẫn báo lỗi chứng chỉ: kiểm tra lại đã import đúng file `.pem` ở trên chưa, và đã import vào đúng trình duyệt/đúng kho tin cậy chưa. Nếu trang không load được gì cả (không phải lỗi chứng chỉ mà là không kết nối được): kiểm tra lại địa chỉ proxy đã gõ đúng `100.104.117.21:8080` chưa, và gateway ở bước 6 có đang active không.

### 8. Chuẩn bị sẵn những điều phải nói rõ trong video (giới hạn thật của hệ thống)

Không phải lệnh, nhưng là việc phải chốt trước khi bấm Record: có **ba** điều phải nói rõ trong video, đừng để người xem hiểu lầm là hệ thống đang chạy 100% thật hoặc hoàn hảo tuyệt đối.

- **Sandbox là bản giả lập.** Phải nói rõ phần sandbox đang chạy ở chế độ giả lập (CAPEv2 stub), không được trình bày như một sandbox thật đang chạy mẫu. Soạn sẵn một câu ngắn kiểu "phần sandbox ở đây đang chạy ở chế độ giả lập, không phải CAPE thật" để nói đúng lúc demo chạm tới phần sandbox (UC4a, UC4b), tránh quên nói rồi để người xem hiểu lầm.
- **UC5 không phải là phát hiện nhiễm thành công.** Kết quả thật của UC5 là: đối chiếu Nessus trước/sau quét ra **0 lỗ hổng mới ở mọi mức rủi ro** — nghĩa là Nessus **không** phát hiện ra việc nhiễm. Đây là một kết quả thật, phản ánh đúng giới hạn của quét lỗ hổng truyền thống so với phân tích hành vi, không phải điều cần giấu hay nói tránh đi.
- **UC6 có một bước chỉ là bản mẫu.** Bước tổng hợp 4 báo cáo thành khuyến nghị khắc phục ở UC6 là xử lý thật, nhưng bước gọi mô hình để sinh khuyến nghị cuối chỉ là **bản mẫu** (cờ `đã_gọi_mô_hình=false`), chưa phải một lệnh gọi mô hình thật tại chỗ. Phải nói rõ điều này khi demo chạm tới UC6, tránh để người xem hiểu nhầm đó là văn bản do mô hình thật sinh ra.

Nếu lỡ quên nói một trong ba điều trên đúng lúc trong lúc quay: dừng lại và nói bổ sung ngay khi nhớ ra, thay vì để sót rồi mới sửa lúc dựng video — sửa lời thoại sau khi dựng xong mất công hơn nhiều so với nói thêm một câu ngay lúc quay.

### 9. Dọn dẹp màn hình trước khi bấm Record

- Tắt thông báo trên Windows (thông báo hệ thống, email, Slack, Teams...) — thông báo bật lên giữa lúc quay vừa gây nhiễu vừa có thể lộ thông tin không liên quan.
- Đóng các tab trình duyệt riêng tư hoặc không liên quan tới demo, đặc biệt tab nào có thông tin cá nhân hoặc tài khoản khác.
- Chỉ để mở đúng hai thứ cần quay: cửa sổ terminal đã SSH sẵn vào máy CAPE (bước 5), và cửa sổ trình duyệt đã set proxy sẵn (bước 7).

Máy CAPE không có giao diện đồ họa, nên không có gì để quay trực tiếp trên đó — tất cả những gì người xem thấy đều đi qua hai cửa sổ này trên máy Windows. Nếu một trong hai cửa sổ chưa sẵn sàng, bấm Record lúc này chỉ tạo ra video phải cắt bỏ phần đầu hoặc quay lại từ đầu.

---

## Kịch bản quay từng cảnh

### Trước khi bấm Record (không tính vào thời lượng video)

Phần này làm **off-camera**, trước khi OBS bắt đầu ghi. Nếu bỏ qua, bạn có rủi ro lặp lại đúng sự cố đã xảy ra hai lần trước đó (máy CAPE tự reboot).

> **Trước khi bắt đầu:** đảm bảo bạn đã có sẵn cách đăng nhập được vào `cape@100.104.117.21` (mật khẩu hay khoá riêng) và đã thử kết nối thành công ít nhất một lần off-camera. Tư liệu hiện có không ghi rõ phương thức xác thực, nên đừng để tới lúc đang quay mới phát hiện mình chưa đăng nhập được.

1. Mở Windows Terminal / PowerShell, SSH vào máy CAPE:

```bash
ssh cape@100.104.117.21
```

2. Vào thư mục dự án (từ đây về sau trong toàn bộ kịch bản, mặc định bạn vẫn đang đứng trong thư mục này — không cần `cd` lại trừ khi mình nói rõ):

```bash
cd /opt/amp
```

3. Bật chế độ an toàn — tức là chuyển CAPE thật sang bản giả lập `amp-cape-stub`, để nếu lỡ có file nhị phân nào đi qua gateway trong lúc quay thì không có máy ảo thật nào bị khởi động:

```bash
sudo bash /opt/amp/scripts/demo_mode.sh an-toan
```

4. Kiểm tra lại trạng thái, đừng tin bằng mắt là "chắc chạy rồi" — đọc đúng dòng kết quả:

```bash
bash /opt/amp/scripts/demo_mode.sh trang-thai
```

Màn hình phải xác nhận dịch vụ `amp-cape-stub` đang chạy và `AMP_CAPE_URL` đang trỏ về `127.0.0.1:8900` (không còn là `127.0.0.1:8000` của CAPE thật). Nếu kết quả không rõ ràng như vậy — **dừng lại, không quay tiếp**, kiểm tra lại trước.

5. Kiểm tra máy đã đủ điều kiện quay chưa:

```bash
make check-ready
```

> Nếu `make check-ready` báo bất kỳ mục nào không đạt: **dừng lại**, đừng vừa quay vừa vá lỗi. Tư liệu hiện có không ghi rõ cách xử lý từng loại lỗi của lệnh này, nên cần tìm hiểu đúng nguyên nhân cụ thể trước khi tiếp tục — đừng đoán.

> **Vì sao bước 3–4 là bắt buộc, không phải tùy chọn:** nộp một file nhị phân thật cho CAPEv2 thật đã làm máy CAPE tự reboot hai lần (vì máy đang ảo hoá lồng nhau: Windows → VirtualBox → KVM, CAPEv2 thật sẽ cố bật máy ảo phân tích `cuckoo1`, và việc đó đánh sập chính máy CAPE). Task bị kẹt ở "pending", quay mãi không xong. Bản giả lập `amp-cape-stub` nói đúng REST API của CAPEv2 thật, cùng đường đi dữ liệu, cùng code xử lý (`src/amp/sandbox/cape.py`) — chỉ khác là không có máy ảo nào thật sự chạy mẫu. Vì vậy mọi cảnh có khả năng đụng tới sandbox trong video này đều phải quay ở chế độ này — và vì nguy cơ này nghiêm trọng (đã xảy ra thật hai lần), bước kiểm tra trạng thái ở trên **không chỉ làm một lần đầu buổi quay**: kịch bản dưới đây sẽ nhắc kiểm tra lại trước mỗi cảnh có chạm sandbox, không riêng gì cảnh demo trình duyệt.

> **Một điểm dễ nhầm:** từ máy Windows của bạn, cổng 8000 cũng đang mở. Khả năng cao đây là cổng API của CAPE **thật** (giá trị mặc định của `AMP_CAPE_URL` là `127.0.0.1:8000`), nhưng mình chưa có xác nhận chắc chắn hai thứ này là cùng một cổng dịch vụ — nên **cần kiểm lại** trước khi khẳng định với Long, đừng nói như đinh đóng cột trên video. Dù vậy, chỉ thị hành động thì rõ ràng và không đổi: trong toàn bộ video, chỉ trỏ bất cứ thứ gì (proxy, trình duyệt) vào **cổng 8080**. Đừng chạm vào 8000, bất kể nó là gì.

---

### Tổng quan thời lượng các cảnh

| # | Cảnh | Bản đầy đủ | Bản rút gọn |
|---|------|-----------|-------------|
| 1 | Mở đầu | 0:45 | 0:20 |
| 2 | Vấn đề hệ thống cũ (`benchmark`) | 1:30 | 0:30 |
| 3 | Kiểm thử (`test`) | 1:30 | 0:30 |
| 4 | 9 use case (`usecases`) | 3:00 | 1:30 |
| 5 | Kiểm ngược (`verify-usecases`) | 2:00 | cắt — chỉ nhắc 1 câu ở cảnh 4 |
| 6 | Demo trực tiếp qua trình duyệt (`demo`) | 3:00 | 1:30 |
| 7 | Số liệu thật (`tc4`, `tc5`) | 2:00 | 1:00 |
| 8 | Kết | 0:45 | 0:20 |
| | **Tổng** | **~14:30** | **~5:40** |

---

### Cảnh 1 — Mở đầu

**Thời lượng:** 0:45 (đầy đủ) / 0:20 (rút gọn)
**Gõ lệnh:** không, chỉ nói trước camera (có thể để cửa sổ terminal đã SSH sẵn làm nền).
**Màn hình hiện:** terminal đã kết nối tới `cape@...`, con trỏ đứng trong `/opt/amp`.

**Lời thoại:**
> "Đây là video demo đồ án AMP Gateway — một gateway chặn và phân tích file nghi ngờ, triển khai trên một máy Ubuntu có tích hợp CAPEv2, kết nối qua Tailscale. Trong video này mình sẽ đi qua: kiểm thử tự động, chín use case thực tế, bước tự phá để kiểm chứng ngược, rồi demo trực tiếp qua trình duyệt. Có một điều cần nói rõ ngay từ đầu để không ai hiểu nhầm: phần sandbox phân tích mã độc trong video này đang chạy ở **chế độ giả lập**, không phải CAPEv2 thật. Lý do thì mình sẽ giải thích kỹ hơn ở phần sau."

> **Vì sao phải nói ngay từ đầu chứ không để cuối video:** nếu người xem thấy "sandbox" chạy mượt mà không biết nó là bản giả lập, họ sẽ hiểu sai năng lực hệ thống. Nói trước giúp toàn bộ phần còn lại được hiểu đúng ngữ cảnh ngay từ đầu. Cũng vì vậy, câu mở đầu cố tình tránh nói máy "đang chạy CAPEv2" — dùng chữ "có tích hợp CAPEv2" để không mâu thuẫn với chính câu nói ngay sau đó.

---

### Cảnh 2 — Vấn đề hệ thống cũ (`benchmark`)

**Thời lượng:** 1:30 / 0:30
**Gõ lệnh (trên máy CAPE):**

```bash
make benchmark
```

**Màn hình hiện:** lệnh đối chiếu bộ luật hệ thống CŨ với bộ luật MỚI, chạy trên 3 mẫu thật.

**Lời thoại:**
> "Trước khi vào phần mới, mình chạy thử đối chiếu giữa bộ luật cũ và bộ luật mới trên đúng ba mẫu thật. Đây là cách để các bạn thấy bằng mắt lý do vì sao tụi mình phải viết lại luật, thay vì chỉ nghe mình nói miệng."

> **Lưu ý khi quay:** số liệu cụ thể của phép đối chiếu này sẽ hiện ra trực tiếp trên màn hình lúc chạy — hãy đọc đúng con số đang hiện ra, đừng đọc theo trí nhớ hay đoán trước, vì mình không có sẵn con số chính xác ở đây để ghi vào kịch bản.

---

### Cảnh 3 — Kiểm thử (`test`)

**Thời lượng:** 1:30 / 0:30
**Gõ lệnh:**

```bash
make test
```

**Màn hình hiện:** bộ test chạy khoảng 70 giây, gồm 348 unit test, 27 test tích hợp và 40 test e2e (tổng 415 test), kết thúc bằng con số độ bao phủ.

**Lời thoại:**
> "Lệnh này chạy toàn bộ 415 test — 348 unit, 27 tích hợp, 40 end-to-end — mất khoảng 70 giây. Đây không phải để khoe số lượng test, mà vì mỗi tầng test kiểm một thứ khác nhau: unit test kiểm từng hàm riêng lẻ, tích hợp kiểm các thành phần ghép với nhau, e2e kiểm cả luồng như người dùng thật sẽ gặp. Độ bao phủ đang ở 87%, nghĩa là vẫn còn khoảng 13% code chưa có test đụng tới — mình nói thật chứ không làm tròn lên 100%."

---

### Cảnh 4 — Chín use case (`usecases`)

**Thời lượng:** 3:00 / 1:30

> **Trước khi gõ lệnh của cảnh này, chạy nhanh (có thể off-camera, hoặc quay luôn vài giây để minh hoạ sự cẩn thận):**
> ```bash
> bash /opt/amp/scripts/demo_mode.sh trang-thai
> ```
> Đây là cảnh đầu tiên sau phần chuẩn bị thực sự cho sandbox chạy (UC4a, UC4b), nên đừng chỉ tin vào lần kiểm tra ở đầu buổi quay — kiểm lại cho chắc trước khi chạy tiếp.

**Gõ lệnh:**

```bash
make usecases
```

**Màn hình hiện:** lệnh chạy lần lượt 9 use case, lưu bằng chứng vào thư mục `demo_evidence/`.

**Lời thoại mở cảnh:**
> "Lệnh này chạy chín use case đại diện cho các tình huống thật mà gateway phải xử lý, và lưu lại bằng chứng của từng use case vào thư mục `demo_evidence/` — để ai muốn kiểm tra lại sau này đều có dữ liệu, không chỉ có lời nói trên video."

| Mã | Nội dung | Điều cần nói đúng khi đọc trên video |
|----|----------|----------------------------------------|
| UC1 | File ZIP có mật khẩu | — |
| UC2a | Tra cứu VirusTotal | — |
| UC2b | Hash nằm trong ZIP | — |
| UC2c | Tra cứu MISP | — |
| UC4a | Phân tích sandbox | Nhắc lại ngắn gọn: sandbox ở đây vẫn là `amp-cape-stub`, không phải CAPE thật |
| UC4b | Mã độc mới nằm trong ZIP | Cũng đi qua sandbox giả lập như UC4a |
| UC5 | Nessus quét trước/sau khi nhiễm | Nói đúng: Nessus **không phát hiện** ra việc máy đã nhiễm — 0 lỗ hổng mới ở mọi mức rủi ro |
| UC6 | Tổng hợp 4 báo cáo thành khuyến nghị khắc phục | Bước tổng hợp là thật; bước gọi mô hình đang là **bản mẫu** (`da_goi_mo_hinh=false`), chưa gọi mô hình thật |
| UC11 | Đổi một byte trong file | — |

**Lời thoại khi tới UC5 và UC6 (đọc đúng, không bỏ qua):**
> "Riêng UC5, cần nói thẳng: Nessus quét trước và sau khi máy nhiễm cho kết quả giống nhau — không phát hiện thêm lỗ hổng nào ở bất kỳ mức rủi ro nào. Đây là một giới hạn thật của Nessus trong kịch bản này, không phải lỗi của gateway, nhưng mình không giấu điều đó.
>
> Còn UC6, bước tổng hợp bốn báo cáo thành một bộ khuyến nghị là xử lý thật. Nhưng bước gọi mô hình để sinh khuyến nghị, trong bản demo này đang dùng kết quả mẫu dựng sẵn, cờ `da_goi_mo_hinh` đang là `false` — nghĩa là mô hình chưa thực sự được gọi ở bước này."

**Kết cảnh:**
> "Kết quả chung: chín trên chín use case đều đạt."

---

### Cảnh 5 — Kiểm ngược (`verify-usecases`)

**Thời lượng:** 2:00 / cắt bỏ trong bản rút gọn (chỉ cần một câu lồng vào cuối cảnh 4: *"chín use case này còn được kiểm ngược bằng cách phá từng tính năng một — toàn bộ đều hỏng đúng như kỳ vọng."*)

> **Trước khi gõ lệnh của cảnh này:** lệnh này cũng chạy lại UC4a/UC4b lúc cố tình phá tính năng, tức là lại chạm sandbox một lần nữa. Kiểm tra lại trạng thái giả lập trước khi quay, cùng cách làm như cảnh 4:
> ```bash
> bash /opt/amp/scripts/demo_mode.sh trang-thai
> ```

**Gõ lệnh:**

```bash
make verify-usecases
```

**Màn hình hiện:** từng tính năng bị cố tình phá một lần, rồi chạy lại use case tương ứng, mong đợi use case đó phải **hỏng**.

**Lời thoại:**
> "Phần này hay bị bỏ qua nhưng lại quan trọng không kém chín use case ở trên: lệnh này cố tình phá từng tính năng một — ví dụ tắt bước kiểm tra hash, hoặc chặn kết nối VirusTotal — rồi chạy lại đúng use case liên quan, và kỳ vọng use case đó phải báo lỗi. Nếu use case vẫn báo 'đạt' dù tính năng đã bị phá, thì rõ ràng use case đó chỉ đang trả về kết quả dựng sẵn chứ không thật sự kiểm tra gì cả. Kết quả ở đây là bảy trên bảy phép kiểm ngược đều đúng như kỳ vọng — tức là các use case trước đó không phải 'diễn'."

**Tùy chọn nếu bản đầy đủ còn dư thời gian** (không bắt buộc, có thể cắt lúc edit nếu chạy lâu):

```bash
make repeat-usecases LUOT=5
```

> "Lệnh này chạy lại bộ use case nhiều lượt để kiểm độ ổn định. Nhóm mình đã kiểm trước: máy phát triển ổn định 3 trên 3 lượt, máy CAPE này ổn định 5 trên 5 lượt."

---

### Cảnh 6 — Demo trực tiếp qua trình duyệt

**Thời lượng:** 3:00 / 1:30

**Chuẩn bị — làm OFF-CAMERA, trước khi bấm Record cho cảnh này (không tính vào thời lượng ở trên; nếu quay luôn phần cài đặt này gần như chắc chắn sẽ vỡ 3:00/1:30 đã định):**

1. Lấy chứng chỉ CA của gateway về máy Windows (để trình duyệt tin tưởng được HTTPS mà gateway chặn và giải mã):

```bash
scp cape@100.104.117.21:/opt/amp/data/mitm/mitmproxy-ca-cert.pem .
```

2. Cài chứng chỉ này vào Windows (Install Certificate, đặt vào Trusted Root Certification Authorities) hoặc import thủ công vào trình duyệt nếu trình duyệt dùng kho chứng chỉ riêng — các bước menu cụ thể lệch nhau một chút giữa các phiên bản Windows/trình duyệt, nên bạn canh theo đúng hộp thoại đang hiện ra trên máy mình, không theo rập khuôn từng cú click.
3. Vào phần cài đặt proxy của Windows (hoặc của trình duyệt, nếu trình duyệt đó có proxy riêng tách khỏi hệ thống), bật proxy thủ công, nhập địa chỉ `100.104.117.21`, cổng `8080` cho cả HTTP và HTTPS.

> **Trước khi quay cảnh này (vẫn off-camera), chạy lại một lần nữa:**
> ```bash
> bash /opt/amp/scripts/demo_mode.sh trang-thai
> ```
> Đây là cảnh có khả năng cao nhất có file thật đi qua gateway khi đang quay, nên cần chắc chắn 100% vẫn ở chế độ giả lập trước khi bắt đầu ghi hình.

**Gõ lệnh (trên máy CAPE, song song với cửa sổ trình duyệt):**

```bash
make demo
```

**Màn hình hiện:** terminal chạy 14 kịch bản trực tiếp đi qua gateway thật (ML đang tắt), cửa sổ trình duyệt Windows hiển thị kết quả tương ứng khi request đi qua proxy.

**Lời thoại:**
> "Giờ mình chuyển sang trình duyệt trên máy Windows, đã trỏ proxy vào gateway ở địa chỉ 100.104.117.21, cổng 8080. Cần nói rõ một điều: gateway ở đây là **thật** — cái đang giả lập chỉ là CAPE sandbox phía sau nó thôi, còn việc chặn và phân tích traffic qua proxy này là xử lý thật, không phải dàn dựng.
>
> Bên cửa sổ terminal, mình chạy `make demo`, lệnh này sẽ phát 14 kịch bản trực tiếp qua proxy thật, với ML đang tắt."

> **Cần kiểm tra lại trước khi quay:** danh sách cụ thể tên miền/loại file trong 14 kịch bản của `make demo` không có trong tư liệu mình đang có, nên trước khi quay, bạn mở nội dung script demo đó ra xem trước (hoặc chạy thử một lần không quay) để biết chính xác mình sẽ thấy gì trên màn hình, tránh nói sai trên video. Đừng tự đoán tên file hay tên trang để đọc.

**Nếu bản đầy đủ muốn so sánh thêm lúc bật ML:**

```bash
make demo-ml
```

> "Đây là đúng 14 kịch bản y hệt, chỉ khác là lần này bật ML lên, để các bạn so sánh hành vi."

---

### Cảnh 7 — Số liệu thật (`tc4`, `tc5`)

**Thời lượng:** 2:00 / 1:00

**Gõ lệnh:**

```bash
make tc4
```

```bash
make tc5
```

**Màn hình hiện:** tc4 chạy đối chiếu trên 150 báo cáo CAPEv2 thật lấy từ HuggingFace; tc5 chạy đo tỷ lệ chặn nhầm trên phần mềm thật.

> **Cần kiểm lại trước khi quay `make tc5`:** tư liệu hiện có không nói rõ testcase này có đẩy phần mềm thật qua nhánh sandbox hay không (khác với tc4, vốn chỉ đối chiếu trên báo cáo CAPEv2 có sẵn, không phải chạy mẫu mới). Nếu chưa chắc, hãy chạy lại `bash /opt/amp/scripts/demo_mode.sh trang-thai` trước khi quay cảnh này, giống cách đã làm ở cảnh 6, thay vì mặc định là an toàn.

**Lời thoại:**
> "Hai testcase này không dùng dữ liệu dựng, mà dùng dữ liệu thật. Testcase 4 chạy đối chiếu trên 150 báo cáo CAPEv2 thật lấy từ HuggingFace, và cả 150 trên 150 đều được xử lý đúng.
>
> Testcase 5 đo tỷ lệ chặn nhầm trên phần mềm thật — không phải phần mềm giả định. Kết quả: tỷ lệ chặn nhầm là 37,5%, cụ thể là ba công cụ của Microsoft Sysinternals bị chặn oan. Đồng thời tỷ lệ phát hiện đúng là 100%. Mình nói rõ cả hai con số, kể cả con số không đẹp, vì 37,5% chặn nhầm là một hạn chế thật của hệ thống hiện tại."

**Tổng hợp số liệu (tuỳ chọn, có thể hiện bảng này trên màn hình bằng `make dashboard-html`):**

```bash
make dashboard-html
```

> Lệnh này xuất ra file `bang-trinh-bay.html`. Vì máy CAPE không có giao diện đồ hoạ, muốn mở file này trong trình duyệt thật thì cần `scp` nó về Windows trước, giống cách đã lấy chứng chỉ CA ở cảnh 6.

| Hạng mục | Kết quả |
|---|---|
| Test tự động | 415 test đạt, bao phủ 87% |
| 9 use case | 9/9 đạt |
| Kiểm ngược | 7/7 đạt |
| Độ ổn định | máy phát triển 3/3 lượt, máy CAPE 5/5 lượt |
| Testcase 4 | 150/150 báo cáo CAPEv2 thật |
| Testcase 5 | chặn nhầm 37,5% (3 công cụ Sysinternals), phát hiện đúng 100% |

---

### Cảnh 8 — Kết

**Thời lượng:** 0:45 / 0:20

**Lời thoại:**
> "Tóm lại: hệ thống đạt 415 test với độ bao phủ 87%, chín trên chín use case, bảy trên bảy phép kiểm ngược, và đã kiểm trên dữ liệu thật ở cả hai testcase 4 và 5. Nhưng mình cũng nói thẳng ba giới hạn đã nhắc ở trên: sandbox trong video này là bản giả lập `amp-cape-stub`, không phải CAPEv2 thật; Nessus không phát hiện ra việc máy đã nhiễm ở UC5; và bước gọi mô hình trong UC6 hiện vẫn đang dùng bản mẫu, chưa gọi mô hình thật. Cảm ơn mọi người đã theo dõi."

---

### Sau khi quay xong

Nếu máy CAPE còn cần dùng cho việc khác (hoặc cho lần kiểm thử CAPE thật tiếp theo trong điều kiện an toàn hơn — ví dụ tắt lồng ảo hoá), nhớ đưa về trạng thái gốc:

```bash
sudo bash /opt/amp/scripts/demo_mode.sh that
```

Đừng để máy ở chế độ giả lập mà quên, vì lần sau có ai đó tưởng đang test CAPE thật thì kết quả sẽ sai hoàn toàn.

---

## Xử lý sự cố và việc sau khi quay

Quay demo qua hai máy (Windows của Long + máy CAPE qua Tailscale) nghĩa là có nhiều điểm có thể hỏng cùng lúc: OBS, mạng, trình duyệt, và bản thân hệ thống AMP. Nguyên tắc chung: **đừng cố diễn tiếp khi có lỗi lạ trên màn hình** — dừng lại, xác định đang ở trạng thái nào, xử lý xong rồi quay tiếp đoạn đó như một lần quay mới. Cắt ghép ở hậu kỳ dễ hơn nhiều so với phải quay lại từ đầu.

### Sự cố phía OBS / máy Windows

| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Cửa sổ Terminal/PowerShell bị quay ra toàn màu đen trong OBS | Lỗi hay gặp khi dùng nguồn "Window Capture" với các terminal có tăng tốc đồ hoạ bằng GPU — OBS không chụp được nội dung cửa sổ đó | Đổi nguồn capture sang "Display Capture" (quay cả màn hình hoặc một vùng màn hình) thay vì "Window Capture" riêng cho cửa sổ terminal |
| OBS báo "Dropped frames" liên tục khi đang quay | Cấu hình bitrate/độ phân giải ghi hình đang đặt cao hơn khả năng xử lý của máy Windows tại thời điểm đó | Giảm bitrate hoặc độ phân giải trong *Settings → Output*. Cấu hình phần cứng cụ thể của máy Windows không có trong tài liệu này — cần tự kiểm tra encoder đang dùng (phần mềm hay phần cứng) và điều chỉnh theo máy thực tế |
| Quay xong không thấy file, hoặc OBS báo lỗi khi ghi | Sai đường dẫn lưu, hoặc ổ đĩa đích hết dung lượng | Kiểm tra *Settings → Output → Recording Path* **trước khi** bấm quay, và đảm bảo ổ đó còn đủ dung lượng trống — quay terminal + trình duyệt liên tục nhiều phút có thể tốn vài GB |

### Sự cố phía hệ thống (máy CAPE / gateway)

| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Máy CAPE ngừng phản hồi hoàn toàn giữa lúc quay (SSH treo, không ping được qua Tailscale) | Khả năng cao nhất: có file nhị phân vừa được nộp qua gateway trong khi hệ thống đang ở chế độ CAPE **thật** — CAPEv2 bật máy ảo phân tích, mà đang chạy ảo hoá lồng (Windows → VirtualBox → KVM) nên toàn bộ máy CAPE bị khởi động lại. Đây là lỗi đã gặp 2/2 lần thử trước đó | Không thử lại ngay lập tức. Chờ vài phút rồi thử ping/SSH lại — trong 2 lần gặp trước, lúc kiểm tra lại thì `uptime` đã ở mức 6-7 phút, nên đó là mốc tham khảo gần đúng, **thời gian chính xác máy sẵn sàng trở lại thì cần kiểm lại vì chưa đo chi tiết**. Dịch vụ `amp-gateway` đang ở trạng thái *enabled* nên tự khởi động cùng hệ thống, không cần tay tự bật lại. Nhưng **bắt buộc** kiểm tra lại chế độ CAPE bằng lệnh trạng thái trước khi làm bất cứ gì tiếp, vì chưa có gì xác nhận cấu hình có giữ nguyên qua một lần reboot hay không |
| Phiên SSH đang quay bỗng rớt ("Connection closed"/"Broken pipe") | Máy CAPE vừa reboot (xem dòng trên), Tailscale chập chờn, hoặc mạng phía Windows | Kiểm tra máy còn sống không, rồi mở lại phiên SSH bình thường và quay tiếp — đoạn rớt kết nối cắt bỏ ở hậu kỳ, không cần quay lại từ đầu |
| Trình duyệt báo chứng chỉ không tin cậy/không an toàn khi vào trang qua proxy | Gateway giải mã HTTPS kiểu MITM bằng chứng chỉ CA riêng; nếu máy Windows chưa tin cậy chứng chỉ này thì mọi trang HTTPS đều bị cảnh báo | Copy file `/opt/amp/data/mitm/mitmproxy-ca-cert.pem` (1172 byte) từ máy CAPE về Windows qua cổng 22, import vào kho "Trusted Root Certification Authorities" trên Windows, khởi động lại trình duyệt. Làm bước này **trước** khi quay, không phải lúc đang quay |
| Gateway không phản hồi (trình duyệt/terminal gọi tới `100.104.117.21:8080` bị treo hoặc từ chối kết nối) | Dịch vụ `amp-gateway` dừng, máy vừa reboot, hoặc proxy trỏ sai địa chỉ/cổng ở phía trình duyệt | Kiểm tra chế độ đang chạy trước (`demo_mode.sh trang-thai`), sau đó kiểm tra dịch vụ `amp-gateway` trên máy CAPE bằng công cụ quản lý dịch vụ thông thường (ví dụ `systemctl status amp-gateway` — tên dịch vụ là thật, nhưng cú pháp lệnh kiểm tra chính xác cần tự xác nhận trên máy vì tài liệu này chưa đo lệnh đó). Nếu máy vừa reboot thì xử lý như dòng đầu bảng này |
| Một use case trong `make usecases` báo hỏng/không như kỳ vọng ngay giữa lúc quay | Chưa có nguyên nhân cố định đã đo được cho trường hợp này — **cần kiểm lại tại chỗ**. Vài hướng kiểm tra hợp lý: cấu hình hiện tại có đúng không, hệ thống đang ở chế độ CAPE nào, và với UC2a/UC2c (gọi VirusTotal/MISP) thì kết nối ra ngoài của máy CAPE có vấn đề không | Không cố sửa rồi quay tiếp ngay khi chưa rõ nguyên nhân. Dừng quay, xác định nguyên nhân. **Trước khi chạy lại `make usecases`, luôn chạy `bash /opt/amp/scripts/demo_mode.sh trang-thai` để xác nhận: nếu hệ thống đang ở chế độ CAPE thật (không còn ở chế độ an toàn đã bật trước khi quay), phải chạy `sudo bash /opt/amp/scripts/demo_mode.sh an-toan` trước tiên** — vì `make usecases` có UC4a/UC4b nộp mẫu vào sandbox, chạy lại khi còn ở chế độ CAPE thật sẽ lặp lại đúng sự cố reboot đã gặp 2 lần trước đó. Chỉ sau khi chắc chắn đang ở chế độ an toàn mới chạy lại `make usecases` để xác nhận ổn định, rồi quay lại đoạn đó |

Lệnh kiểm tra chế độ CAPE hiện tại (dùng ở nhiều dòng trong bảng trên):

```bash
bash /opt/amp/scripts/demo_mode.sh trang-thai
```

Kết nối lại SSH vào máy CAPE:

```bash
ssh cape@100.104.117.21
```

Tải chứng chỉ CA về máy Windows (chạy từ PowerShell trên máy Windows):

```bash
scp cape@100.104.117.21:/opt/amp/data/mitm/mitmproxy-ca-cert.pem .
```

### Nguyên tắc khi đang quay mà hỏng

- Dừng lại ngay khi thấy lỗi, đừng cố nói tiếp cho qua chuyện — việc này gây khó cho cắt dựng hơn là cứ dừng hẳn và quay lại đoạn đó.
- Ghi lại mốc thời gian (giờ:phút) lúc sự cố xảy ra, để biết chính xác đoạn nào cần cắt khi edit.
- Sau **bất kỳ** lần máy CAPE khởi động lại hoặc có ai đó đụng vào dịch vụ, luôn kiểm tra lại chế độ CAPE bằng lệnh `trang-thai` trước khi quay tiếp — đừng mặc định mọi thứ vẫn như cũ, vì chưa có gì xác nhận cấu hình có sống sót qua reboot hay không.
- Tuyệt đối không nộp file nhị phân thật qua gateway khi còn nghi ngờ hệ thống đang ở chế độ CAPE thật — đây chính xác là nguyên nhân gây máy reboot đã gặp 2 lần trước đó. Nguyên tắc này áp dụng cho **mọi** thao tác có thể đụng tới sandbox, kể cả việc chạy lại `make usecases` khi đang xử lý sự cố, không chỉ lúc nộp file thủ công.

## Sau khi quay

### File OBS lưu ở đâu

OBS lưu file ghi theo đường dẫn cấu hình ở *Settings → Output → Recording Path*. Đường dẫn mặc định tuỳ vào cách OBS được cài trên máy Windows của Long, nên **cần tự kiểm tra trong OBS**, tài liệu này không có đường dẫn cụ thể của máy đó. Nên kiểm tra và ghi nhớ đường dẫn này trước khi quay, tránh tình trạng quay xong không biết file nằm đâu.

### Nên cắt gì

- Khoảng thời gian chết lúc chờ máy CAPE phản hồi, chờ reboot, hoặc chờ SSH kết nối lại.
- Các đoạn phải làm lại do sự cố (SSH rớt, chứng chỉ lỗi, gateway không phản hồi) — chỉ giữ lại lần chạy thành công.
- Khoảng chờ các lệnh chạy lâu như `make test` (~70 giây) hoặc `make usecases` — có thể tua nhanh (time-lapse) thay vì cắt hẳn, để người xem vẫn thấy tiến trình đang chạy chứ không bị cắt đột ngột.
- **Không cắt mất** đoạn hiển thị kết quả số liệu quan trọng (415 test pass, độ bao phủ 87%, 9/9 use case đạt, 7/7 phép kiểm ngược đạt...) — đây là phần chứng minh hệ thống hoạt động, là trọng tâm của video.
- **Không cắt mất** các đoạn nói rõ giới hạn thật của hệ thống — đây là phần dễ bị biên tập bỏ nhầm vì tưởng là "chi tiết thừa", nhưng thiếu nó video sẽ thành phóng đại:
  - lời xác nhận sandbox đang dùng để quay là **bản giả lập** (`amp-cape-stub`), không phải CAPEv2 thật;
  - kết quả thật của UC5: **Nessus không phát hiện ra việc nhiễm** — 0 lỗ hổng mới ở mọi mức rủi ro;
  - bước gọi mô hình trong UC6 hiện **mới dùng bản mẫu** (`da_goi_mo_hinh=false`), chưa phải gọi mô hình thật.

### Xuất thế nào

OBS mặc định có thể ghi ở định dạng MKV (bền hơn khi OBS/máy bị crash giữa chừng, vì file MKV không hỏng toàn bộ nếu quá trình ghi bị ngắt đột ngột). Nếu ghi ở MKV, dùng chức năng có sẵn *File → Remux Recordings* trong OBS để chuyển sang MP4 mà không cần mã hoá lại (nhanh, không mất chất lượng). Các video mẫu có sẵn trong dự án (`day-du.mp4`, `usecases.mp4`, `browser.mp4`) đều ở định dạng `.mp4`, nên xuất file nộp cuối cùng cũng ở `.mp4` cho nhất quán và dễ mở trên mọi máy.

### Kiểm video trước khi nộp

- Mở lại file từ đầu đến cuối, xem hết một lượt (không tua) để chắc hình và tiếng không bị lỗi ở đoạn nào.
- Kiểm tra file có bị hỏng dữ liệu (lỗi decode) hay không bằng ffmpeg — lệnh này chỉ đọc qua toàn bộ file và báo lỗi nếu có, không tạo ra file mới:

```bash
ffmpeg -v error -i video-cuoi.mp4 -f null -
```

Nếu lệnh chạy xong mà không in ra dòng lỗi nào, file đọc được trọn vẹn.

- Kiểm thêm thời lượng thực tế của file, để chắc video không bị cắt cụt giữa chừng so với dự kiến:

```bash
ffprobe -v error -show_entries format=duration -of default=noprint_wrappers=1 video-cuoi.mp4
```

### Dọn dẹp sau khi quay

- Gỡ cấu hình proxy trỏ tới `100.104.117.21:8080` khỏi trình duyệt trên máy Windows ngay sau khi quay xong — để quên proxy này bật sẽ khiến mọi phiên duyệt web sau đó đi qua gateway của máy CAPE một cách không chủ ý.
- Cân nhắc gỡ luôn chứng chỉ CA đã tin cậy (`mitmproxy-ca-cert.pem`) nếu không còn dùng tới nữa — chứng chỉ này cho phép giải mã HTTPS, để nó nằm trong kho chứng chỉ tin cậy của máy lâu dài là một rủi ro bảo mật không cần thiết.
- Quyết định có đưa máy CAPE về lại chế độ CAPE thật hay không:
  - Nếu máy CAPE từ giờ chỉ dùng để quay demo, không cần phân tích mẫu thật nữa, có thể cứ để nguyên ở chế độ an toàn (ít rủi ro hơn, không còn nguy cơ reboot).
  - Nếu cần dùng lại CAPE thật cho việc khác sau khi quay xong, chạy:

```bash
sudo bash /opt/amp/scripts/demo_mode.sh that
```

  rồi xác nhận lại bằng lệnh trạng thái, đừng tin vào trí nhớ:

```bash
bash /opt/amp/scripts/demo_mode.sh trang-thai
```

  Dù chọn hướng nào, đừng để chế độ ở trạng thái mơ hồ — luôn kiểm tra lại bằng lệnh trạng thái trước khi rời máy, để lần sau (hoặc người khác dùng máy) biết chắc đang ở chế độ nào.
---

## Máy lab không ổn định — chuẩn bị tinh thần

Trong lúc chuẩn bị tài liệu này, máy CAPE **mất kết nối nhiều lần**. Hai lần xác định
được nguyên nhân (nộp mẫu cho CAPE thật). Những lần còn lại **không xác định được** —
có thể do tải nặng, có thể do chính chủ máy đang dùng. Không có bằng chứng để kết luận.

Điều này nghĩa là:

- **Đừng quay một mạch 15 phút.** Quay theo từng cảnh, mỗi cảnh một file. Mất một cảnh
  còn hơn mất cả buổi.
- **Kiểm `make demo-status` trước mỗi cảnh** chạm tới sandbox.
- Máy rụng thì chờ 2–3 phút rồi SSH lại. Gateway có `enabled` nên **tự chạy lại** sau
  khi máy khởi động — nhưng hãy xác nhận bằng `make demo-status` chứ đừng tin suông.
- Phòng hờ: trong `/opt/amp/demo_video/` đã có sẵn bản quay tự động (`day-du.mp4`,
  281 giây). Nếu buổi quay hỏng hoàn toàn, vẫn còn cái đó để nộp.

## Ba điều phải nói trung thực trong video

Nói ra thì mất vài giây. Giấu đi mà bị hỏi thì mất nhiều hơn.

1. **Sandbox đang là bản giả lập.** Nó nói đúng REST API của CAPEv2 và đi đúng đường dữ
   liệu, nhưng không có máy ảo nào chạy mẫu.
2. **UC5 — Nessus không phát hiện ra việc nhiễm.** Hai bản quét đều 243 phát hiện, **0
   lỗ hổng mới** ở mọi mức rủi ro. Quét lỗ hổng đo cấu hình và bản vá, không đo hành vi.
   Đừng nói "Nessus bắt được mã độc".
3. **UC6 — bước gọi mô hình dùng bản mẫu.** Bước tổng hợp 4 nguồn là thật, chạy trong
   chính lần chạy đó; nhưng `summary.json` ghi rõ `da_goi_mo_hinh: false`.

Và con số đáng nói nhất của cả đồ án: **chặn nhầm 37,5%** — ba công cụ thật của Microsoft
Sysinternals bị chặn oan. Đó là cái giá của việc phát hiện 100%.

## Liên quan

- [13 — Bộ use case](13-bo-use-case.md) — chín use case, cách kiểm ngược, giới hạn UC5/UC6
- [12 — Cài lên máy CAPE](12-cai-len-may-cape.md) — cài đặt, dịch vụ, khắc phục
- [09 — Hướng dẫn demo](09-huong-dan-demo.md) — kịch bản trình bày trước lớp
- [10 — Kịch bản quay video](10-kich-ban-quay-video.md) — bản quay **tự động**
