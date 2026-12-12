#!/usr/bin/env bash
#
# Cai AMP Gateway LEN CHINH MAY CAPE, chay nhu mot dich vu systemd.
#
#     sudo bash scripts/deploy_gateway.sh            # ban KHONG ML
#     sudo AMP_WITH_ML=1 bash scripts/deploy_gateway.sh
#     sudo AMP_BIND=0.0.0.0 bash scripts/deploy_gateway.sh   # mo rong hon (can nhac)
#
# Sau khi chay xong, may cua nguoi dung KHONG can cai gi - chi tro proxy cua
# trinh duyet vao <ip-tailscale-cua-may-nay>:8080.
#
# Vi sao dat gateway ngay tren may CAPE:
#   * gateway goi CAPE qua 127.0.0.1 - bo duoc relay va mot chang mang,
#   * mau tai ve khong bao gio di qua may ca nhan,
#   * tat may ca nhan di thi he thong van chay.
set -euo pipefail

APP_USER="${AMP_USER:-$(logname 2>/dev/null || echo cape)}"
APP_DIR="${AMP_DIR:-/opt/amp}"
PORT="${AMP_PORT:-8080}"
WITH_ML="${AMP_WITH_ML:-0}"
SERVICE=amp-gateway
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[1m'; O=$'\033[0m'
ok()   { printf '  %s[ok]%s   %s\n' "$G" "$O" "$1"; }
warn() { printf '  %s[canh]%s %s\n' "$Y" "$O" "$1"; }
die()  { printf '  %s[loi]%s  %s\n' "$R" "$O" "$1"; exit 1; }
step() { printf '\n%s== %s ==%s\n' "$B" "$1" "$O"; }

[[ $EUID -eq 0 ]] || die "Chay bang sudo: sudo bash $0"

# ------------------------------------------------------------ 1. kiem tra may
step "Kiem tra may"
command -v python3 >/dev/null || die "Thieu python3"
PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
ok "python3 $PYV"
id "$APP_USER" &>/dev/null || die "Khong co user '$APP_USER' (dat bang AMP_USER=...)"
ok "chay duoi user $APP_USER"

# CAPE phai tra loi NGAY TREN MAY NAY - day la ly do dat gateway o day.
CAPE_URL="${AMP_CAPE_URL:-http://127.0.0.1:8000}"
if curl -fsS -m 10 -o /dev/null "$CAPE_URL/apiv2/tasks/list/1/" 2>/dev/null; then
  ok "CAPEv2 tra loi tai $CAPE_URL"
else
  warn "CAPEv2 chua tra loi tai $CAPE_URL - van cai tiep, sua .env sau"
fi

# Dia chi Tailscale: chi mo cong cho tailnet, khong mo ra ca Internet.
BIND="${AMP_BIND:-}"
if [[ -z "$BIND" ]]; then
  BIND=$(ip -4 -o addr show 2>/dev/null | awk '$4 ~ /^100\./ {split($4,a,"/");print a[1];exit}')
  [[ -n "$BIND" ]] || BIND=0.0.0.0
fi
if [[ "$BIND" == "0.0.0.0" ]]; then
  warn "Khong thay dia chi Tailscale - se nghe tren MOI card mang (0.0.0.0)"
  warn "Neu may nay co mat tren Internet thi dong cong $PORT lai bang tuong lua"
else
  ok "nghe tren $BIND (dia chi Tailscale) - chi tailnet goi duoc"
fi

# -------------------------------------------------------------- 2. chep ma
step "Chep ma nguon vao $APP_DIR"
mkdir -p "$APP_DIR"
# Phai loai tru CA thu muc trang thai luc chay. rsync --delete se xoa moi
# thu khong co ben nguon, va o day no da tung xoa mat:
#   * data/browsers - 131 MB Chromium, phai tai lai tu dau moi lan trien khai
#   * data/mitm     - CHUNG CHI CA cua mitmproxy. Mat la sinh CA moi, va moi
#                     may da cai chung chi cu deu hong HTTPS.
BO=(--exclude='.git' --exclude='.venv' --exclude='__pycache__'
    --exclude='data/external' --exclude='data/reports' --exclude='data/browsers'
    --exclude='data/mitm' --exclude='data/quarantine' --exclude='data/extracted'
    --exclude='demo_video' --exclude='demo_evidence' --exclude='.env')
if command -v rsync >/dev/null; then
  # --delete de lan cai sau khong sot file cu; .env va .venv da bi loai tru.
  rsync -a --delete "${BO[@]}" "$SRC_DIR"/ "$APP_DIR"/
else
  # Ubuntu toi gian khong chac co rsync. tar ghi de duoc file moi nhung
  # KHONG xoa file cu khong con trong nguon - khac rsync --delete.
  warn "khong co rsync, dung tar (file cu khong con se khong bi xoa)"
  tar c "${BO[@]}" -C "$SRC_DIR" . | tar x -C "$APP_DIR"
fi
chown -R "$APP_USER:$APP_USER" "$APP_DIR"
ok "ma nguon o $APP_DIR ($(du -sh "$APP_DIR" | cut -f1))"

# ------------------------------------------------------------- 3. moi truong
step "Cai thu vien"
VENV="$APP_DIR/.venv"
if [[ ! -x "$VENV/bin/pip" ]]; then
  rm -rf "$VENV"
  if sudo -u "$APP_USER" python3 -m venv "$VENV" >/dev/null 2>&1 && [[ -x "$VENV/bin/pip" ]]; then
    ok "tao venv bang python3 -m venv"
  else
    # Ubuntu tach ensurepip ra goi python3.x-venv. Tren may CAPE thuong KHONG
    # cai duoc goi do: apt o day hay gay phu thuoc quanh qemu, ma chay
    # 'apt --fix-broken install' co the go mat qemu - tuc la giet luon may ao
    # sandbox. Vi vay KHONG tu dong dung apt o day. Duong vong an toan: tao
    # venv rong roi nap pip tu get-pip.py.
    warn "thieu ensurepip - nap pip bang get-pip.py, khong dong vao apt"
    rm -rf "$VENV"
    sudo -u "$APP_USER" python3 -m venv --without-pip "$VENV" \
      || die "khong tao duoc venv (thieu ca module venv?)"
    GETPIP=/tmp/get-pip-amp.py
    curl -fsSL https://bootstrap.pypa.io/get-pip.py -o "$GETPIP" \
      || die "khong tai duoc get-pip.py - may co ra Internet khong?"
    chmod 644 "$GETPIP"
    sudo -u "$APP_USER" "$VENV/bin/python" "$GETPIP" -q || die "khong nap duoc pip"
    rm -f "$GETPIP"
    ok "da nap pip ma khong cham vao apt"
  fi
fi
PIP="$VENV/bin/pip"
[[ -x "$PIP" ]] || die "venv o $VENV khong co pip"
sudo -u "$APP_USER" "$PIP" install -q --upgrade pip >/dev/null
sudo -u "$APP_USER" "$PIP" install -q -r "$APP_DIR/requirements.txt"
ok "da cai requirements.txt"
if [[ "$WITH_ML" == "1" ]]; then
  sudo -u "$APP_USER" "$PIP" install -q -r "$APP_DIR/requirements-ml.txt"
  ok "da cai them requirements-ml.txt (ban CO ML)"
else
  ok "bo qua goi ML (ban KHONG ML - dat AMP_WITH_ML=1 neu muon)"
fi

# ---------------------------------------------------------------- 4. cau hinh
step "Cau hinh"
ENV_FILE="$APP_DIR/.env"
if [[ -f "$ENV_FILE" ]]; then
  ok ".env da co san - giu nguyen, khong ghi de"
else
  sed -e "s|^AMP_CAPE_URL=.*|AMP_CAPE_URL=$CAPE_URL|" \
      -e "s|^AMP_ML_ENABLED=.*|AMP_ML_ENABLED=$WITH_ML|" \
      "$APP_DIR/.env.example" > "$ENV_FILE"
  chown "$APP_USER:$APP_USER" "$ENV_FILE"
  ok "tao .env tro vao $CAPE_URL, ML=$WITH_ML"
fi
sudo -u "$APP_USER" mkdir -p "$APP_DIR/data/quarantine" "$APP_DIR/data/extracted" \
                             "$APP_DIR/data/mitm"

# ----------------------------------------------------------------- 5. dich vu
step "Dang ky dich vu systemd"
cat > "/etc/systemd/system/$SERVICE.service" <<UNIT
[Unit]
Description=AMP Gateway (NT534) - proxy quet file tai ve
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
Environment=PYTHONPATH=$APP_DIR/src
# confdir phai nam trong ReadWritePaths: ProtectHome=read-only chan mitmproxy
# tao chung chi CA trong ~/.mitmproxy, va khong co CA thi dich vu chet ngay.
ExecStart=$APP_DIR/.venv/bin/mitmdump -s $APP_DIR/src/amp/proxy/mitm_entry.py \\
          --listen-host $BIND --listen-port $PORT \\
          --set confdir=$APP_DIR/data/mitm
Restart=on-failure
RestartSec=5
# Han che quyen: dich vu nay xu ly file tai tu Internet ve.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=$APP_DIR/data

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now "$SERVICE" >/dev/null 2>&1 || true
sleep 3

if systemctl is-active --quiet "$SERVICE"; then
  ok "dich vu $SERVICE dang chay"
else
  bad_log=$(journalctl -u "$SERVICE" -n 12 --no-pager 2>/dev/null || true)
  printf '%s\n' "$bad_log"
  die "dich vu khong len duoc - xem log o tren"
fi

# ------------------------------------------------------------------ 6. tong ket
CERT="$APP_DIR/data/mitm/mitmproxy-ca-cert.pem"
printf '\n%s== Xong ==%s\n' "$B" "$O"
cat <<INFO

  Gateway   : $BIND:$PORT
  Ma nguon  : $APP_DIR
  Cau hinh  : $ENV_FILE
  Dich vu   : systemctl status $SERVICE
  Nhat ky   : journalctl -u $SERVICE -f

  TREN MAY NGUOI DUNG - khong can cai gi, chi dat proxy:
     HTTP  proxy : $BIND   cong $PORT
     HTTPS proxy : $BIND   cong $PORT

  Muon quet ca HTTPS thi cai chung chi cua mitmproxy vao trinh duyet:
     scp $APP_USER@$BIND:$CERT .
  (Chi HTTP thi khong can buoc nay.)

INFO
