# 01 — Kiến trúc

## 1. Nguyên tắc thiết kế

| Nguyên tắc | Thể hiện trong mã nguồn |
|---|---|
| **ML là một lớp tháo lắp được** | `amp.verdict.factory.build_verdict_engine()` là nơi *duy nhất* biết đến sự tồn tại của ML. Tắt ML thì `amp.ml` không hề được import. |
| **Sandbox là một adapter** | `amp.sandbox.base.Sandbox` (Protocol) — CAPEv2 và Cuckoo là hai hiện thực. Đổi sandbox = đổi một dòng config. |
| **Dữ liệu bất biến** | Mọi kiểu trong `amp.models` đều `frozen=True`; tầng sau không sửa kết quả tầng trước mà tạo bản sao. |
| **Hỏng từng phần, không sập toàn bộ** | Thiếu model, mất mạng MISP, CAPE chết — mỗi trường hợp chỉ làm *một* `ScoreCard` bị `enabled=False` kèm lý do; pipeline chạy tiếp. |
| **Không tin dữ liệu bên ngoài** | Tên file, đường dẫn trong archive, mã phiên — tất cả đều được kiểm tra/khử trùng trước khi dùng. |

## 2. Cấu trúc gói

```
src/amp/
├── config.py            Settings.from_env() — mọi biến môi trường, gồm công tắc ML
├── models.py            Kiểu bất biến dùng chung (Decision, ScoreCard, AnalysisResult...)
├── pipeline.py          Bộ điều phối: ghép các tầng thành một luồng
├── cli.py               Quét một file từ dòng lệnh (dùng để demo / chấm bài)
│
├── archive/             ── CẢI TIẾN 2 ──
│   ├── detect.py        Đọc header: zip/rar/7z, có mã hoá hay không
│   ├── extract.py       Giải nén an toàn (zip-slip, bomb, sai mật khẩu)
│   └── quarantine.py    Kho cách ly: giữ file trong lúc chờ mật khẩu
│
├── intel/               MISP, VirusTotal (tra cứu theo SHA256)
│
├── sandbox/             ── CẢI TIẾN 1 ──
│   ├── base.py          Protocol Sandbox
│   ├── cape.py          CAPEv2 REST /apiv2/...
│   ├── cuckoo_legacy.py Cuckoo 2.0.7 (giữ để đối chiếu)
│   └── factory.py       Chọn backend theo config
│
├── ml/                  ── CẢI TIẾN 3 (chỉ nạp khi bật ML) ──
│   ├── schema.py        Danh sách đặc trưng — hợp đồng giữa train và serve
│   ├── features_static.py   66 đặc trưng PE header
│   ├── features_dynamic.py  44 đặc trưng hành vi
│   ├── dataset.py       Dựng tập dữ liệu (thật / mô phỏng)
│   ├── train_static.py  Huấn luyện tầng 1
│   ├── train_dynamic.py Huấn luyện tầng 2
│   ├── model_store.py   Lưu/nạp model kèm metadata, chống lệch schema
│   └── predict.py       Suy luận lúc chạy
│
├── verdict/             ── CÔNG TẮC ML NẰM Ở ĐÂY ──
│   ├── base.py          Protocol VerdictEngine
│   ├── rules.py         RuleBasedEngine  (ML tắt)
│   ├── ml_engine.py     MLVerdictEngine  (ML bật)
│   └── factory.py       Chọn engine theo AMP_ML_ENABLED
│
└── proxy/
    ├── addon.py         Addon mitmproxy
    ├── pages.py         HTML: hỏi mật khẩu / chặn / cảnh báo
    └── mitm_entry.py    Điểm nạp cho `mitmdump -s`
```

## 3. Luồng dữ liệu đầy đủ

```
            ┌──────────────────────────── mitmproxy response() ────────────────────────────┐
            │                                                                              │
 bytes ───► looks_like_download()? ──no──► cho đi tiếp                                      │
            │ yes                                                                          │
            ▼                                                                              │
     inspect_archive(bytes)          ← chỉ đọc header, không giải nén                       │
            │                                                                              │
    ┌───────┴────────┬──────────────────────┐                                              │
    │ không phải nén │ nén, không mật khẩu  │ nén, CÓ mật khẩu                             │
    ▼                ▼                      ▼                                              │
 file đơn      extract_archive()      quarantine.hold()                                     │
    │                │                      │                                              │
    │                │                      ├─ thử các mật khẩu phổ biến (infected, ...)    │
    │                │                      └─ không được → trang HTML hỏi mật khẩu ────────┼──►
    │                │                                        │                             │
    │                │                         POST /amp/unlock (request() hook)            │
    │                │                                        ▼                             │
    │                │                         resume_with_password()                       │
    └────────┬───────┴────────────────────────────────────────┘                             │
             ▼                                                                              │
      với mỗi FileArtifact:                                                                 │
             │                                                                              │
             ├─① MISP / VirusTotal (SHA256) ── trùng ──► BLOCK (bỏ qua sandbox)              │
             ├─② engine.score_static(artifact)       [ML tĩnh, ~10 ms]                       │
             ├─③ engine.should_skip_sandbox()? ── có ──► bỏ qua bước ④                      │
             ├─④ sandbox.analyze()  → SandboxReport (CAPEv2 hoặc Cuckoo)                     │
             ├─⑤ engine.score_report(report) → (thẻ ML động, thẻ luật)                       │
             └─⑥ engine.decide(intel, cards) → Decision + độ tin cậy + lý do                 │
             ▼                                                                              │
   ALLOW: trả file gốc · WARN: trang cảnh báo + nút tải · BLOCK: trang 403 kèm lý do        │
            └──────────────────────────────────────────────────────────────────────────────┘
```

## 4. Vì sao bỏ socket TCP :9999 của bản gốc

Bản gốc phải mở một server socket trên máy Cuckoo vì script điều phối nằm ở máy
khác. Cách đó có ba vấn đề:

1. **Giao thức tự chế, không xác thực** — ai trong mạng lab cũng gửi được tên file vào cổng 9999.
2. **Chỉ chạy tuần tự một mẫu** — biến `report_id` tăng dần trong bộ nhớ, hai lượt tải cùng lúc là lệch báo cáo.
3. **Biết task xong bằng cách đọc file log** — `while True: open(cuckoo.log).read()`, phụ thuộc định dạng log, không có timeout.

CAPEv2 đã có sẵn REST API đầy đủ (`create` → `status` → `report`) nên lớp socket
này bị bỏ hẳn: proxy gọi thẳng CAPE. Xem [`amp/sandbox/cape.py`](../src/amp/sandbox/cape.py).

## 5. Ma trận quyết định

| Bằng chứng | Rule-based (ML tắt) | ML engine (ML bật) |
|---|---|---|
| Trùng MISP/VT | BLOCK ngay | BLOCK ngay (ưu tiên cao nhất) |
| CAPE bóc tách được C2 / tên họ mã độc | BLOCK | BLOCK (lưới an toàn, bất kể điểm ML) |
| `severity ≥ 3` hoặc đếm(`severity==2`) > 2 | BLOCK | là một tín hiệu của bộ luật |
| malscore ≥ 6.0 | BLOCK | là một đặc trưng đầu vào của mô hình |
| Điểm hợp nhất `0.35·p_tĩnh + 0.65·p_động` | — | ≥ 0.80 BLOCK · ≥ 0.45 WARN · còn lại ALLOW |
