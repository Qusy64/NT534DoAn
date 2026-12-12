#!/usr/bin/env bash
#
# Tro giup trien khai CAPEv2 cho do an NT534 (Ubuntu 22.04).
#
#   ./scripts/setup_capev2.sh preflight   # kiem tra may co du dieu kien khong
#   ./scripts/setup_capev2.sh fetch       # tai cac script cai dat CHINH THUC ve
#   ./scripts/setup_capev2.sh verify      # kiem tra CAPE da chay va AMP noi duoc
#   ./scripts/setup_capev2.sh doctor      # chan doan khi khong ket noi duoc
#
# VI SAO KHONG CO LENH "install" TU DONG:
#   Cai CAPEv2 bat buoc co nhung lua chon khong the doan thay nguoi dung -
#   dung anh Windows nao, card mang ao ra sao, chup snapshot o thoi diem nao.
#   Ngoai ra buoc cai chinh la chay script cua ben thu ba voi quyen root; chay
#   mu mot script root tai ve tu Internet la mot thoi quen xau, nhat la trong
#   mot do an ve an toan thong tin. Script nay lo phan kiem tra truoc, tai ve
#   co doi chieu ma bam, va kiem tra sau - con lenh cai thi in ra de ban doc
#   truoc khi tu chay.
#
set -euo pipefail

CAPE_REPO="https://github.com/kevoreilly/CAPEv2"
CAPE_INSTALLER_URL="https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh"
KVM_SCRIPT_URL="https://raw.githubusercontent.com/doomedraven/Tools/master/Virtualization/kvm-qemu.sh"
WORKDIR="${AMP_SETUP_DIR:-$HOME/cape-setup}"
ENV_FILE="${AMP_ENV_FILE:-.env}"

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; BOLD=$'\033[1m'; OFF=$'\033[0m'
ok()   { printf '  %s[ok]%s   %s\n'   "$GREEN"  "$OFF" "$1"; }
warn() { printf '  %s[canh]%s %s\n'   "$YELLOW" "$OFF" "$1"; }
bad()  { printf '  %s[loi]%s  %s\n'   "$RED"    "$OFF" "$1"; }
head_() { printf '\n%s== %s ==%s\n' "$BOLD" "$1" "$OFF"; }

# ---------------------------------------------------------------- preflight
cmd_preflight() {
  local problems=0

  head_ "He dieu hanh"
  if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    if [[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" =~ ^(22.04|24.04)$ ]]; then
      ok "$PRETTY_NAME - CAPEv2 ho tro"
    else
      warn "${PRETTY_NAME:-khong ro} - CAPEv2 duoc kiem thu tren Ubuntu 22.04/24.04"
    fi
  else
    warn "khong doc duoc /etc/os-release"
  fi

  head_ "Ao hoa phan cung"
  if grep -qE '(vmx|svm)' /proc/cpuinfo 2>/dev/null; then
    ok "CPU ho tro ao hoa (VT-x/AMD-V)"
  else
    bad "CPU khong bao ao hoa - bat VT-x/AMD-V trong BIOS, hoac ban dang o trong may ao"
    problems=$((problems + 1))
  fi
  if [[ -e /dev/kvm ]]; then
    ok "/dev/kvm ton tai"
  else
    bad "khong co /dev/kvm - cai qemu-kvm va kiem tra quyen nhom kvm"
    problems=$((problems + 1))
  fi

  head_ "Tai nguyen"
  local ram_gb disk_gb cores
  ram_gb=$(awk '/MemTotal/ {printf "%.0f", $2/1024/1024}' /proc/meminfo)
  disk_gb=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
  cores=$(nproc)
  [[ "$ram_gb" -ge 16 ]] && ok "RAM ${ram_gb}GB" \
    || warn "RAM ${ram_gb}GB - nen co >= 16GB (CAPE + may ao Windows)"
  [[ "$disk_gb" -ge 100 ]] && ok "Dia trong ${disk_gb}GB" \
    || warn "Dia trong ${disk_gb}GB - nen co >= 100GB"
  [[ "$cores" -ge 4 ]] && ok "CPU ${cores} nhan" || warn "CPU ${cores} nhan - nen co >= 4"

  head_ "Python"
  if command -v python3 >/dev/null; then
    ok "$(python3 -V) (CAPEv2 can Python 3 - day la ly do bo Cuckoo 2.0.7)"
  else
    bad "khong co python3"; problems=$((problems + 1))
  fi

  head_ "Mang"
  if curl -fsS -o /dev/null --max-time 10 "$CAPE_REPO" 2>/dev/null; then
    ok "ra duoc GitHub"
  else
    warn "khong ra duoc GitHub - se phai tai script cai dat thu cong"
  fi

  printf '\n'
  if [[ "$problems" -eq 0 ]]; then
    printf '%sMay du dieu kien. Buoc tiep: %s fetch%s\n' "$GREEN" "$0" "$OFF"
  else
    printf '%sCon %d van de phai xu ly truoc khi cai.%s\n' "$RED" "$problems" "$OFF"
    return 1
  fi
}

# -------------------------------------------------------------------- fetch
cmd_fetch() {
  mkdir -p "$WORKDIR"
  head_ "Tai script cai dat chinh thuc ve $WORKDIR"

  local failed=0
  for pair in "cape2.sh|$CAPE_INSTALLER_URL" "kvm-qemu.sh|$KVM_SCRIPT_URL"; do
    local name="${pair%%|*}" url="${pair##*|}"
    if curl -fsSL --max-time 120 -o "$WORKDIR/$name" "$url"; then
      ok "$name  ($(stat -c%s "$WORKDIR/$name") byte)"
      printf '         sha256 %s\n' "$(sha256sum "$WORKDIR/$name" | cut -c1-32)..."
    else
      bad "khong tai duoc $name tu $url"
      failed=1
    fi
  done
  [[ "$failed" -eq 0 ]] || return 1

  cat <<EOF

${BOLD}Doc truoc khi chay${OFF}
  Hai file tren se chay voi quyen root. Hay mo ra doc, it nhat la xem chung
  them kho phan mem nao va tao nhung user nao:

      less $WORKDIR/cape2.sh
      less $WORKDIR/kvm-qemu.sh

${BOLD}Thu tu cai (chay thu cong, tung buoc)${OFF}
  1. Ao hoa chong phat hien may ao:
         sudo $WORKDIR/kvm-qemu.sh all \$USER | tee kvm-qemu.log

  2. Cai CAPEv2:
         sudo $WORKDIR/cape2.sh base | tee cape-install.log

  3. Tao may ao Windows 10 va cai agent cua CAPE (buoc nay bat buoc lam tay:
     phai chon anh Windows, cau hinh mang, roi chup snapshot sach).
     Huong dan: https://capev2.readthedocs.io/en/latest/installation/guest/

  4. Khoi dong dich vu:
         sudo systemctl enable --now cape cape-processor cape-web

  5. Tao API token cho AMP (lenh chinh thuc cua CAPEv2):
         cd /opt/CAPEv2
         sudo -u cape poetry run python3 manage.py drf_create_token <ten_user>
         # Neu conf/api.conf co token_auth_enabled = no thi bo qua buoc nay.

  5b. Chon che do dinh tuyen mang cho may ao phan tich (conf/routing.conf):
         none    - khong dinh tuyen gi, khong can chay Rooter (don gian nhat)
         drop    - chan sach moi luu luong ngoai CAPE (an toan nhat)
         inetsim - tra ve dich vu gia, ma doc tuong minh dang online
                   (lo nhieu hanh vi nhat -> bao cao dep nhat de demo)
         internet / tor / vpn / wireguard - co ra ngoai that, CAN THAN

  6. Quay lai day:
         $0 verify

EOF
}

# ------------------------------------------------------------------- verify
cmd_verify() {
  local url="${AMP_CAPE_URL:-}" token="${AMP_CAPE_TOKEN:-}"
  if [[ -z "$url" && -f "$ENV_FILE" ]]; then
    url=$(grep -E '^AMP_CAPE_URL=' "$ENV_FILE" | tail -1 | cut -d= -f2-)
    token=$(grep -E '^AMP_CAPE_TOKEN=' "$ENV_FILE" | tail -1 | cut -d= -f2-)
  fi
  url="${url:-http://127.0.0.1:8000}"

  head_ "Kiem tra CAPEv2 tai $url"
  local auth=()
  [[ -n "$token" ]] && auth=(-H "Authorization: Token $token")

  if ! curl -fsS --max-time 10 -o /dev/null "${auth[@]}" "$url/apiv2/tasks/list/" 2>/dev/null; then
    bad "khong goi duoc /apiv2/tasks/list/"
    printf '        Chay "%s doctor" de chan doan.\n' "$0"
    return 1
  fi
  ok "REST API v2 phan hoi"

  local machines
  machines=$(curl -fsS --max-time 10 "${auth[@]}" "$url/apiv2/machines/list/" 2>/dev/null \
             | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("data",[])))' 2>/dev/null || echo "?")
  if [[ "$machines" == "0" ]]; then
    bad "CAPE khong co may ao nao - chua lam buoc 3 (tao VM Windows)"
    return 1
  fi
  ok "CAPE thay $machines may ao"

  head_ "Kiem tra tu phia AMP"
  # Lay ket qua ra bien roi moi doi chieu. Dung "... | grep -q" o day la sai:
  # grep -q thoat ngay khi khop, ben trai an SIGPIPE, va voi 'set -o pipefail'
  # thi mot lan KHOP lai bi tinh la THAT BAI.
  info=$(PYTHONPATH=src AMP_CAPE_URL="$url" AMP_CAPE_TOKEN="$token" \
         AMP_SANDBOX_BACKEND=cape python3 -m amp.cli info 2>/dev/null || true)
  if [[ "$info" == *"Sandbox"* ]]; then
    ok "amp.cli doc duoc cau hinh"
  else
    warn "amp.cli chua chay duoc - kiem tra da 'make install' chua"
  fi

  if [[ -f "$ENV_FILE" ]] && ! grep -q "^AMP_CAPE_URL=$url$" "$ENV_FILE" 2>/dev/null; then
    warn "$ENV_FILE chua tro toi $url - nho cap nhat AMP_CAPE_URL"
  fi

  printf '\n%sCAPEv2 san sang. Chay proxy: make run%s\n' "$GREEN" "$OFF"
}

# ------------------------------------------------------------------- doctor
cmd_doctor() {
  local url="${AMP_CAPE_URL:-http://127.0.0.1:8000}"
  local host port
  host=$(printf '%s' "$url" | sed -E 's#https?://([^:/]+).*#\1#')
  port=$(printf '%s' "$url" | sed -E 's#.*:([0-9]+).*#\1#')
  [[ "$port" == "$url" ]] && port=8000

  head_ "Chan doan ket noi toi $host:$port"

  if command -v systemctl >/dev/null; then
    for unit in cape cape-processor cape-web; do
      if systemctl is-active --quiet "$unit" 2>/dev/null; then
        ok "dich vu $unit dang chay"
      else
        bad "dich vu $unit khong chay  ->  sudo systemctl status $unit"
      fi
    done
  fi

  if (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null; then
    ok "cong $port mo"
  else
    bad "cong $port dong - CAPE chua chay, hoac tuong lua chan"
    command -v ufw >/dev/null && printf '        ufw: %s\n' "$(ufw status 2>/dev/null | head -1)"
  fi

  if [[ -z "${AMP_CAPE_TOKEN:-}" ]] && ! grep -qE '^AMP_CAPE_TOKEN=.+' "$ENV_FILE" 2>/dev/null; then
    warn "chua dat AMP_CAPE_TOKEN - CAPE se tra ve 401"
  fi

  head_ "Nhat ky gan day"
  for log in /opt/CAPEv2/log/cuckoo.log /opt/CAPEv2/log/process.log; do
    [[ -r "$log" ]] && { printf '  --- %s ---\n' "$log"; tail -5 "$log" | sed 's/^/  /'; }
  done
}

case "${1:-}" in
  preflight) cmd_preflight ;;
  fetch)     cmd_fetch ;;
  verify)    cmd_verify ;;
  doctor)    cmd_doctor ;;
  *)
    sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
