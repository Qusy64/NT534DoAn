# 13 — Bộ use case và cách kiểm chứng

> Chạy tất cả: `make usecases` · Kiểm ngược: `make verify-usecases`

## Chín use case

| Mã | Chứng minh điều gì | Tầng ra quyết định |
|---|---|---|
| **UC1** | ZIP có mật khẩu → hỏi người dùng, đếm số lần thử, giải nén rồi mới quét | `archive` |
| **UC2a** | Mã băm có trên **VirusTotal** → chặn ngay, **không đụng sandbox** | `threat_intel` |
| **UC2b** | Mã băm đã biết nhưng **nằm trong ZIP mật khẩu** → UC1 rồi mới tới UC2 | `threat_intel` |
| **UC2c** | Mã băm chỉ có trên **MISP**, không có trên VirusTotal | `threat_intel` |
| **UC4a** | Mẫu chưa ai biết → **CAPEv2** cho nổ, chặn theo hành vi | `rules` |
| **UC4b** | Mã độc mới trong ZIP mật khẩu — đường đi dài nhất | `rules` |
| **UC5** | Đối chiếu hai bản quét **Nessus** trước/sau khi nhiễm | — |
| **UC6** | Gom 4 báo cáo → sinh khuyến nghị khắc phục | — |
| **UC11** | Đổi **một byte** → threat intel trượt, hành vi vẫn bắt | `rules` |

UC2a và UC2c tách đôi có chủ ý: mẫu UC2c **chỉ** đăng ký bên MISP, nên chặn được
nó chứng minh đường MISP thật sự chạy, không phải nhờ nguồn khác.

## Kiểm ngược — phần quan trọng nhất

Một use case báo "ĐẠT" **chưa chắc chứng minh được điều nó nói**. Phép kiểm thật
là: *tắt tính năng đó đi thì nó có HỎNG không?* Nếu vẫn đạt thì nó đang đo một
thứ khác.

```bash
make verify-usecases
```

| Phép phá | Use case bắt buộc phải HỎNG |
|---|---|
| MISP không còn biết mã băm nào | UC2c |
| VirusTotal không còn biết mã băm nào | UC2a, UC2b, UC11 |
| So một bản quét Nessus với **chính nó** | phải ra 0 thay đổi |
| Xoá dữ liệu Nessus | UC6 |
| Có `GITHUB_TOKEN` nhưng chưa bật `AMP_UC6_CALL_MODEL` | phải **không** gọi dịch vụ ngoài |

Kết quả hiện tại: **7/7 đạt**.

Phép kiểm này đã bắt được một lỗ hổng thật: UC11 ban đầu **vẫn đạt** khi bịt mắt
VirusTotal, vì nó chỉ kiểm "cả hai bản đều bị chặn" mà không kiểm bản gốc bị chặn
**bởi tầng nào**. Giờ nó phải thấy bản gốc dừng ở `threat_intel` và bản đổi byte
dừng ở tầng khác — đúng sự tương phản mà nó tuyên bố.

## Đo độ ổn định

"Đạt một lần" khác "lần nào cũng đạt". Một use case chập chờn còn tệ hơn một
use case hỏng: nó làm cả bộ kết quả mất tin cậy mà không ai biết lúc nào thì sai.

```bash
make repeat-usecases          # 3 lượt
LUOT=5 make repeat-usecases
```

Kết quả đã đo:

| Máy | Số lượt | Kết quả |
|---|---|---|
| Máy phát triển (Python 3.13) | 3 | cả 9 use case `DDD` |
| Máy CAPE (Python 3.10) | 5 | cả 9 use case `DDDDD` |

## Kiểm máy có quay được video không

```bash
make check-ready
```

Nó kiểm từng thứ: gói Python, `mitmdump`, ffmpeg, asciinema, agg, Pillow,
Chromium của Playwright, và dữ liệu cho từng cảnh. Thiếu gì nói rõ cái đó và
cảnh nào phải bỏ. Phép kiểm này đã bắt được hai lỗi thật:

- `deploy_gateway.sh` dùng `rsync --delete` mà không loại trừ `data/`, nên mỗi
  lần triển khai lại **xoá mất Chromium (131 MB) và chứng chỉ CA của
  mitmproxy**. Mất CA thì máy nào đã cài chứng chỉ cũ đều hỏng HTTPS — lỗi im
  lặng, rất khó truy.
- `playwright` trong `.venv` thiếu bản Chromium riêng, nên `make video-browser`
  hỏng dù chạy tay bằng python hệ thống thì được.

## UC5 — nói thẳng kết quả

Hai bản quét đều **243 phát hiện**. Sau khi nhiễm:

- **0 lỗ hổng mới** ở bất kỳ mức rủi ro nào
- 6 mục xuất hiện, 6 mục biến mất — phần lớn là cổng tạm thời
- Đáng chú ý nhất: **UDP 51850 mở, do `svchost.exe` (pid 4224) giữ**

Kết luận trung thực: **Nessus không phát hiện ra việc nhiễm.** Quét lỗ hổng đo
cấu hình và bản vá, không đo hành vi tiến trình đang chạy. Đừng trình bày UC5 như
"Nessus bắt được mã độc".

## UC6 — nói thẳng giới hạn

Bước **tổng hợp 4 nguồn là thật**, chạy trong chính lần chạy đó. Bước **gọi mô
hình thì không**: mặc định dùng bản mẫu có sẵn trong `legacy/openai_remediation/`,
và `summary.json` ghi rõ `da_goi_mo_hinh: false` kèm lý do.

Muốn gọi thật (gửi dữ liệu **ra ngoài máy**):

```bash
GITHUB_TOKEN=<token có quyền GitHub Models> AMP_UC6_CALL_MODEL=1 make usecases
```

Hai điều kiện, cố ý. Chỉ có token thôi thì **không** gọi — token có thể đang nằm
sẵn trong môi trường vì việc khác, không phải vì bạn muốn gửi dữ liệu đi.
