#!/usr/bin/env bash
#
# Day toan bo AMP sang may CAPE va cai o do. Khong de lai gi tren may chay lenh.
#
#     bash scripts/push_to_cape.sh                      # dung mac dinh
#     bash scripts/push_to_cape.sh cape@100.104.117.21
#     AMP_WITH_ML=1 bash scripts/push_to_cape.sh        # kem tang ML
#     AMP_WAIT=1800 bash scripts/push_to_cape.sh        # cho may len toi 30 phut
#
# Chuan bi mot lan cho do tu go mat khau moi lan:
#     ssh-copy-id cape@100.104.117.21
set -euo pipefail

TARGET="${1:-${AMP_TARGET:-cape@100.104.117.21}}"
HOST="${TARGET#*@}"
# WSL khong di thang vao tailnet duoc, nen co the phai qua mot relay cuc bo:
#     AMP_SSH_PORT=18022 bash scripts/push_to_cape.sh cape@127.0.0.1
SSH_PORT="${AMP_SSH_PORT:-22}"
SSH=(ssh -p "$SSH_PORT")
WAIT="${AMP_WAIT:-0}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE_DIR="${AMP_REMOTE_DIR:-amp-src}"

R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[1m'; O=$'\033[0m'
ok()   { printf '  %s[ok]%s   %s\n' "$G" "$O" "$1"; }
warn() { printf '  %s[canh]%s %s\n' "$Y" "$O" "$1"; }
die()  { printf '  %s[loi]%s  %s\n' "$R" "$O" "$1"; exit 1; }
step() { printf '\n%s== %s ==%s\n' "$B" "$1" "$O"; }

mo_cong() { timeout 5 bash -c "echo > /dev/tcp/$HOST/$SSH_PORT" 2>/dev/null; }

# ------------------------------------------------------- 1. may co song khong
step "Kiem tra may CAPE ($HOST:$SSH_PORT)"
if mo_cong; then
  ok "cong $SSH_PORT mo"
else
  if [[ "$WAIT" -gt 0 ]]; then
    warn "chua vao duoc - cho toi $WAIT giay, nhan Ctrl-C de thoi"
    het=$((SECONDS + WAIT))
    while (( SECONDS < het )); do
      sleep 10
      if mo_cong; then ok "may da len sau $SECONDS giay"; break; fi
      printf '.'
    done
    mo_cong || die "het $WAIT giay van khong vao duoc"
  else
    printf '\n'
    die "Khong vao duoc $HOST:$SSH_PORT.
       Kiem tra TRONG VM cape-ubuntu:
         sudo systemctl start tailscaled && sudo tailscale up
         tailscale status
       Roi chay lai lenh nay (them AMP_WAIT=1800 de tu doi)."
  fi
fi

# --------------------------------------------------------------- 2. dong goi
step "Dong goi ma nguon"
# Bo cac thu muc nang va khong can tren may CAPE: tap du lieu ngoai (3 GB),
# video, bang chung, lich su git. GIU lai models/ vi tang ML can.
GOI=$(mktemp /tmp/amp-XXXXXX.tar.gz)
trap 'rm -f "$GOI"' EXIT
tar czf "$GOI" -C "$SRC_DIR" \
  --exclude='.git' --exclude='.venv' --exclude='__pycache__' \
  --exclude='data/external' --exclude='data/reports' \
  --exclude='demo_video' --exclude='demo_evidence' --exclude='*.rar' \
  . 2>/dev/null
ok "goi $(du -h "$GOI" | cut -f1)"

# ----------------------------------------------------------------- 3. chuyen
step "Chuyen sang $TARGET"
"${SSH[@]}" -o ConnectTimeout=15 "$TARGET" "rm -rf ~/$REMOTE_DIR && mkdir -p ~/$REMOTE_DIR" \
  || die "khong ssh duoc - da chay ssh-copy-id chua?"
scp -q -P "$SSH_PORT" "$GOI" "$TARGET:$REMOTE_DIR/amp.tar.gz" || die "scp that bai"
"${SSH[@]}" "$TARGET" "tar xzf ~/$REMOTE_DIR/amp.tar.gz -C ~/$REMOTE_DIR && rm ~/$REMOTE_DIR/amp.tar.gz"
ok "da giai nen vao ~/$REMOTE_DIR"

# -------------------------------------------------------------------- 4. cai
step "Cai tren may CAPE"
"${SSH[@]}" -t "$TARGET" "sudo AMP_WITH_ML=${AMP_WITH_ML:-0} bash ~/$REMOTE_DIR/scripts/deploy_gateway.sh"

# ----------------------------------------------------------------- 5. kiem lai
step "Kiem tu xa"
CONG="${AMP_PORT:-8080}"
# Kiem NGAY TREN may CAPE chu khong tu day: neu dang di qua relay thi relay
# khong chuyen tiep cong 8080, kiem tu xa se bao nham la hong.
NGHE=$("${SSH[@]}" "$TARGET" "ss -lnt 2>/dev/null | awk '/:$CONG /{print \$4}' | head -1" 2>/dev/null || true)
if "${SSH[@]}" "$TARGET" "systemctl is-active --quiet amp-gateway" 2>/dev/null && [[ -n "$NGHE" ]]; then
  ok "gateway dang nghe tai $NGHE"
  printf '\n  Tren may ban: dat proxy HTTP va HTTPS = %s\n' "${NGHE:-$HOST:$CONG}"
  printf '  Khong can cai gi khac.\n\n'
else
  warn "dich vu chua len - xem: ssh -p $SSH_PORT $TARGET 'journalctl -u amp-gateway -n 30'"
fi
