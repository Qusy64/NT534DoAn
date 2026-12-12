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
ssh-copy-id -i ~/.ssh/id_ed25519.pub cape@100.104.117.21
```

Phải có `-i`: không có nó, `ssh-copy-id` lấy khoá từ `ssh-agent` và rất dễ chép
nhầm khoá khác, rồi báo thành công trong khi đăng nhập vẫn hỏi mật khẩu.

### Nếu chạy từ WSL

WSL **không đi thẳng vào tailnet được**, kể cả khi `ip addr` có hiện địa chỉ
`100.x`. Kiểm bằng cách so hai bên: từ Windows thì cổng 22 và 8000 mở, từ WSL
thì đóng. Khi đó bắc một relay TCP bên Windows rồi trỏ qua nó:

```powershell
Start-Process -FilePath 'C:\Python313\python.exe' `
  -ArgumentList 'C:\Users\HUNG\amp-relay\relay.py' -WindowStyle Hidden
```

```bash
AMP_SSH_PORT=18022 bash scripts/push_to_cape.sh cape@127.0.0.1
```

Relay chỉ phục vụ việc triển khai. Trình duyệt của bạn chạy trên Windows nên vào
thẳng được `100.104.117.21:8080`, không cần relay.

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

Đường Tailscale tới máy này đi qua DERP chứ không nối trực tiếp, nên phiên SSH
dài hay bị rớt giữa chừng. Script cài **chạy lại được nhiều lần không sao**;
muốn chắc thì cho chạy tách khỏi phiên:

```bash
ssh cape@... "sudo -v && sudo -n nohup setsid bash ~/amp-src/scripts/deploy_gateway.sh \
    > /tmp/amp-deploy.log 2>&1 < /dev/null &"
```

## ⚠ Không bao giờ chạy `apt --fix-broken install` trên máy CAPE

Hệ thống apt trên máy CAPE **đang gãy phụ thuộc quanh qemu** — hậu quả của việc
cài qemu tuỳ biến cho sandbox. `apt --fix-broken install` rất có thể gỡ hoặc hạ
cấp qemu, tức là **giết luôn máy ảo phân tích**.

Vì vậy `deploy_gateway.sh` **không gọi apt một lần nào**. Ubuntu tách `ensurepip`
ra gói `python3.10-venv` mà máy này không cài được, nên script đi đường vòng:
tạo venv rỗng bằng `python3 -m venv --without-pip` rồi nạp pip từ `get-pip.py`.
Đã kiểm: cho ra pip 26.3.1 trên Python 3.10.12, không đụng gì tới hệ thống.
