# `legacy/` — mã nguồn và dữ liệu gốc của đồ án

Thư mục này **không tham gia vào hệ thống đang chạy**. Nó được giữ lại để:

1. đối chiếu "trước / sau" trong báo cáo,
2. chạy lại kịch bản demo cũ khi cần so sánh kết quả.

## Nội dung

| Đường dẫn | Là gì | Được thay bằng |
|---|---|---|
| `cuckoo_socket_server.py` | `cuckoo.txt` gốc — server socket TCP :9999 trên máy Cuckoo, `cuckoo submit` + đọc `cuckoo.log`, luật `severity > 2` | `src/amp/sandbox/cape.py` + `src/amp/verdict/` |
| `misp_mitmproxy.py` | `misp_mitmproxy.txt` gốc — addon mitmproxy, giải nén bằng mật khẩu cứng `infected`, tra MISP | `src/amp/proxy/addon.py` + `src/amp/archive/` |
| `report_overall_cuckoo.py` | Script rút gọn báo cáo Cuckoo | `src/amp/ml/features_dynamic.py` |
| `openai_remediation/` | Script sinh báo cáo khắc phục bằng OpenAI + dữ liệu mẫu | giữ nguyên (chưa thuộc phạm vi 3 cải tiến) |
| `data/` | Báo cáo Cuckoo, kết quả VirusTotal, CSV Nessus của đợt demo | dùng làm dữ liệu đối chiếu |
| `slides/` | Slide và video demo của bản nộp trước | — |

## ⚠️ Khoá API đã bị lộ

Hai file gốc chứa khoá thật nằm cứng trong mã:

* `misp_mitmproxy.py` — MISP API key (2 chỗ)
* `cuckoo_socket_server.py` — Cuckoo API Bearer token

Trong bản này chúng đã được thay bằng `<<REDACTED_...>>`, **nhưng khoá gốc phải
được coi là đã lộ và cần thu hồi, cấp lại ngay**. Xem
[`../docs/06-kiem-thu-va-ket-qua.md`](../docs/06-kiem-thu-va-ket-qua.md) §5.

## Những gì không đưa lên repo

`OpenAIFunction/data/trojan.json` (130 MB — báo cáo Cuckoo đầy đủ của mẫu
trojan) quá lớn so với một repo mã nguồn. Bản rút gọn giữ nguyên cấu trúc được
dùng làm fixture kiểm thử tại
[`../tests/fixtures/cuckoo_report_trojan.json`](../tests/fixtures/cuckoo_report_trojan.json).
