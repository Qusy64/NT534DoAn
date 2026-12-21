#!/usr/bin/env bash
#
# Doi che do sandbox cua gateway truoc khi demo.
#
#     sudo bash scripts/demo_mode.sh an-toan    # CAPE GIA LAP - dung khi quay
#     sudo bash scripts/demo_mode.sh that       # CAPEv2 THAT  - CHI khi may ao chay duoc
#     bash scripts/demo_mode.sh trang-thai      # dang o che do nao
#
# VI SAO CO LENH NAY:
#   Tren may lab nay, nop mot mau cho CAPEv2 THAT khien no co khoi dong may
#   ao phan tich. Dang chay ao hoa long (Windows -> VirtualBox -> KVM) nen
#   CA MAY BI KHOI DONG LAI. Da do thuc te: hai lan thu, hai lan reboot,
#   task ket o "pending" va khong bao gio xong.
#
#   Dang quay video ma gap chuyen do la mat ca buoi. Nen truoc khi quay,
#   chuyen sang "an-toan".
set -uo pipefail

APP_DIR="${AMP_DIR:-/opt/amp}"
ENV_FILE="$APP_DIR/.env"
STUB_PORT="${AMP_STUB_PORT:-8900}"
CAPE_THAT="${AMP_CAPE_THAT:-http://127.0.0.1:8000}"
DICH_VU=amp-cape-stub
DICH_VU_FILE=amp-demo-files
FILE_PORT="${AMP_FILES_PORT:-9000}"

G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; B=$'\033[1m'; O=$'\033[0m'
ok()   { printf '  %s[ok]%s   %s\n' "$G" "$O" "$1"; }
warn() { printf '  %s[canh]%s %s\n' "$Y" "$O" "$1"; }
die()  { printf '  %s[loi]%s  %s\n' "$R" "$O" "$1"; exit 1; }

dang_dung() { grep -E '^AMP_CAPE_URL=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- ; }

trang_thai() {
  local url; url=$(dang_dung)
  printf '\n%s== Che do sandbox hien tai ==%s\n' "$B" "$O"
  printf '  AMP_CAPE_URL   : %s\n' "${url:-(chua dat)}"
  if [[ "$url" == *":$STUB_PORT"* ]]; then
    printf '  Che do         : %sAN TOAN (CAPE gia lap)%s\n' "$G" "$O"
    printf '  Y nghia        : demo truc tiep duoc, KHONG lam sap may\n'
    printf '  Phai noi ro    : day la ban gia lap, khong co may ao chay mau\n'
  else
    printf '  Che do         : %sCAPEv2 THAT%s\n' "$Y" "$O"
    printf '  CANH BAO       : nop mau se co bat may ao -> CO THE REBOOT MAY\n'
  fi
  printf '  Dich vu gia lap: %s\n' "$(systemctl is-active $DICH_VU 2>/dev/null || echo 'khong cai')"
  printf '  Kho file demo  : %s' "$(systemctl is-active $DICH_VU_FILE 2>/dev/null || echo 'khong cai')"
  local ip; ip=$(ip -4 -o addr show 2>/dev/null | awk '$4 ~ /^100\./ {split($4,a,"/");print a[1];exit}')
  [[ -n "$ip" ]] && printf '  -> http://%s:%s/\n' "$ip" "$FILE_PORT" || printf '\n' 
  printf '  Gateway        : %s, nghe %s\n\n' \
         "$(systemctl is-active amp-gateway 2>/dev/null)" \
         "$(ss -lnt 2>/dev/null | awk '/:8080/{print $4; exit}')"
}

dat_url() {
  [[ $EUID -eq 0 ]] || die "Can sudo: sudo bash $0 $1"
  local moi="$1"
  if grep -qE '^AMP_CAPE_URL=' "$ENV_FILE"; then
    sed -i "s|^AMP_CAPE_URL=.*|AMP_CAPE_URL=$moi|" "$ENV_FILE"
  else
    printf '\nAMP_CAPE_URL=%s\n' "$moi" >> "$ENV_FILE"
  fi
  ok "AMP_CAPE_URL=$moi"
  systemctl restart amp-gateway
  sleep 2
  systemctl is-active --quiet amp-gateway && ok "gateway da khoi dong lai" \
    || die "gateway khong len duoc - xem: journalctl -u amp-gateway -n 30"
}

cai_dich_vu_stub() {
  cat > "/etc/systemd/system/$DICH_VU.service" <<UNIT
[Unit]
Description=CAPEv2 GIA LAP cho demo (KHONG phai sandbox that)
After=network.target

[Service]
Type=simple
User=$(stat -c '%U' "$APP_DIR")
WorkingDirectory=$APP_DIR
Environment=PYTHONPATH=$APP_DIR/src
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/scripts/cape_stub_service.py --port $STUB_PORT
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable "$DICH_VU" >/dev/null 2>&1
  systemctl restart "$DICH_VU" >/dev/null 2>&1
  sleep 3
  systemctl is-active --quiet "$DICH_VU" || die "dich vu gia lap khong len duoc"
  ok "dich vu $DICH_VU dang chay tren cong $STUB_PORT"
}

cai_dich_vu_file() {
  cat > "/etc/systemd/system/$DICH_VU_FILE.service" <<UNIT
[Unit]
Description=Kho file demo AMP (mau tong hop, khong phai ma doc that)
# Phai doi tailscaled: khong co dia chi 100.x thi dich vu roi ve 0.0.0.0,
# tuc la mo kho file ra moi giao dien thay vi chi tailnet.
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=$(stat -c '%U' "$APP_DIR")
WorkingDirectory=$APP_DIR
Environment=PYTHONPATH=$APP_DIR/src
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/scripts/demo_files_service.py --port $FILE_PORT
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  # "enable --now" KHONG khoi dong lai dich vu dang chay, nen sau khi cap nhat
  # ma nguon thi tien trinh cu van song voi ma cu. Phai restart han.
  systemctl enable "$DICH_VU_FILE" >/dev/null 2>&1
  systemctl restart "$DICH_VU_FILE" >/dev/null 2>&1
  sleep 4
  systemctl is-active --quiet "$DICH_VU_FILE" \
    && ok "kho file demo dang chay tren cong $FILE_PORT" \
    || warn "kho file demo khong len duoc - xem: journalctl -u $DICH_VU_FILE -n 20"
}

case "${1:-trang-thai}" in
  an-toan)
    [[ $EUID -eq 0 ]] || die "Can sudo: sudo bash $0 an-toan"
    cai_dich_vu_stub
    cai_dich_vu_file
    dat_url "http://127.0.0.1:$STUB_PORT"
    warn "Nho noi trong video: sandbox dang la BAN GIA LAP"
    trang_thai
    ;;
  that)
    [[ $EUID -eq 0 ]] || die "Can sudo: sudo bash $0 that"
    warn "CAPEv2 that tren may nay TUNG LAM REBOOT MAY khi nop mau."
    warn "Chi dung che do nay khi da chac may ao cuckoo1 chay duoc."
    systemctl stop "$DICH_VU" 2>/dev/null
    dat_url "$CAPE_THAT"
    trang_thai
    ;;
  trang-thai|*)
    trang_thai
    ;;
esac
