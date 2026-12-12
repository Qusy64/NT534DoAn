# 12 — Đưa toàn bộ hệ thống lên máy CAPE

Mục tiêu: **không có gì chạy trên máy cá nhân.** Proxy, pipeline, ML đều nằm trên
máy CAPE; máy người dùng chỉ còn trình duyệt trỏ proxy vào đó.

## Vì sao đặt gateway ngay trên máy CAPE

- Gateway gọi CAPE qua `127.0.0.1:8000` — **bỏ được relay** và một chặng mạng.
- File tải về **không bao giờ đi qua máy cá nhân**.
- Tắt máy cá nhân thì hệ thống vẫn chạy.

## Một lệnh

```bash
make deploy                      # bản KHÔNG ML (đồ án thực hành)
make deploy-ml                   # bản CÓ ML   (đồ án môn học)
make deploy TARGET=cape@100.104.117.21
```

Chuẩn bị một lần cho đỡ gõ mật khẩu mỗi lần:

```bash
ssh-copy-id cape@100.104.117.21
```

Lệnh này sẽ: đóng gói mã nguồn (~10 MB, **bỏ** 3 GB dữ liệu ngoài và video) →
`scp` sang → chạy `deploy_gateway.sh` ở đó → kiểm lại cổng từ xa.

## Nó cài những gì

| | |
|---|---|
| Mã nguồn | `/opt/amp` |
| Môi trường Python | `/opt/amp/.venv` |
| Cấu hình | `/opt/amp/.env` — **không ghi đè nếu đã có** |
| Dịch vụ | `amp-gateway.service`, bật cùng máy |
| Nghe ở | **địa chỉ Tailscale** của máy CAPE, cổng 8080 |

Dịch vụ chạy dưới user thường (không phải root) và bị siết quyền
(`NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome=read-only`) — nó xử lý file
tải từ Internet về nên không được phép làm gì ngoài thư mục của mình.

Mặc định **chỉ nghe trên địa chỉ Tailscale**, không mở ra Internet. Muốn khác thì
`AMP_BIND=0.0.0.0`, nhưng khi đó phải tự lo tường lửa.

## Trên máy người dùng — không cài gì

Đặt proxy HTTP và HTTPS = `<ip-tailscale-máy-CAPE>` cổng `8080`. Hết.

Muốn quét cả HTTPS thì cài chứng chỉ của mitmproxy vào trình duyệt:

```bash
scp cape@100.104.117.21:/opt/amp/data/mitm/mitmproxy-ca-cert.pem .
```

Chỉ demo HTTP thì bỏ qua bước này.

## Khi hỏng

```bash
ssh cape@100.104.117.21 'systemctl status amp-gateway'
ssh cape@100.104.117.21 'journalctl -u amp-gateway -n 50'
```

| Triệu chứng | Nguyên nhân thường gặp |
|---|---|
| `make deploy` báo không vào được cổng 22 | Tailscale trong VM chưa chạy: `sudo systemctl start tailscaled && sudo tailscale up` |
| Dịch vụ chạy nhưng trình duyệt không ra | Đang nghe ở địa chỉ Tailscale mà máy bạn gọi bằng IP khác |
| Mọi file đều bị cảnh báo | CAPE chưa trả lời — sửa `AMP_CAPE_URL` trong `/opt/amp/.env` rồi `systemctl restart amp-gateway` |

Máy CAPE hay offline sau khi VirtualBox crash (ảo hoá lồng). Dùng
`AMP_WAIT=1800 make deploy` để lệnh tự chờ máy lên thay vì phải canh.
