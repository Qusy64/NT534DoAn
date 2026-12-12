#!/usr/bin/env bash
#
# Cai bo cong cu QUAY VIDEO len may CAPE - de chu may tu quay duoc.
#
#     sudo bash scripts/setup_demo_tools.sh
#
# KHONG DUNG apt. Apt tren may CAPE dang gay phu thuoc quanh qemu, va
# 'apt --fix-broken install' co the go mat qemu - tuc la giet may ao sandbox.
# Moi thu o day deu lay qua pip hoac ban nhi phan tinh.
#
# Chay lai nhieu lan khong sao: cai gi da co thi bo qua.
set -uo pipefail

APP_DIR="${AMP_DIR:-/opt/amp}"
VENV="$APP_DIR/.venv"
BIN="${AMP_BIN_DIR:-/usr/local/bin}"

G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; B=$'\033[1m'; O=$'\033[0m'
ok()   { printf '  %s[ok]%s   %s\n' "$G" "$O" "$1"; }
warn() { printf '  %s[canh]%s %s\n' "$Y" "$O" "$1"; }
bad()  { printf '  %s[loi]%s  %s\n' "$R" "$O" "$1"; }
step() { printf '\n%s== %s ==%s\n' "$B" "$1" "$O"; }

[[ $EUID -eq 0 ]] || { bad "Chay bang sudo"; exit 1; }
[[ -x "$VENV/bin/pip" ]] || { bad "Chua co $VENV - chay deploy_gateway.sh truoc"; exit 1; }
APP_USER=$(stat -c '%U' "$APP_DIR")

# ------------------------------------------------------------------ 1. pip
step "Goi Python (pytest, asciinema, playwright)"
sudo -u "$APP_USER" "$VENV/bin/pip" install -q \
  -r "$APP_DIR/requirements-dev.txt" asciinema playwright 2>&1 | tail -2
for m in pytest playwright asciinema; do
  sudo -u "$APP_USER" "$VENV/bin/python" -c "import $m" 2>/dev/null \
    && ok "$m" || bad "$m khong import duoc"
done

# -------------------------------------------------------------- 2. ffmpeg
step "ffmpeg / ffprobe"
if command -v ffmpeg >/dev/null && command -v ffprobe >/dev/null; then
  ok "da co: $(ffmpeg -version | head -1 | cut -c1-44)"
else
  T=$(mktemp -d)
  if curl -sSLf --retry 3 --retry-delay 5 -m 900 \
       -o "$T/ff.tar.xz" https://johnvansickle.com/ffmpeg/releases/ffmpeg-release-amd64-static.tar.xz \
     && tar xf "$T/ff.tar.xz" -C "$T"; then
    install -m755 "$T"/ffmpeg-*-static/ffmpeg "$T"/ffmpeg-*-static/ffprobe "$BIN/"
    ok "$(ffmpeg -version | head -1 | cut -c1-44)"
  else
    bad "khong tai duoc ffmpeg - video se khong xuat duoc MP4"
  fi
  rm -rf "$T"
fi

# ----------------------------------------------------------------- 3. agg
step "agg (doi ban ghi asciinema thanh GIF)"
if command -v agg >/dev/null; then
  ok "da co: $(agg --version 2>&1 | head -1)"
else
  T=$(mktemp -d); GOT=""
  for v in 1.5.0 1.4.3 1.4.2; do
    curl -sSLf --retry 2 -m 300 -o "$T/agg" \
      "https://github.com/asciinema/agg/releases/download/v$v/agg-x86_64-unknown-linux-gnu" \
      && [[ -s "$T/agg" ]] && GOT=$v && break
  done
  if [[ -n "$GOT" ]]; then
    install -m755 "$T/agg" "$BIN/"
    ok "agg v$GOT"
  else
    warn "khong tai duoc agg - van quay duoc MP4, chi thieu GIF"
  fi
  rm -rf "$T"
fi

# ------------------------------------------------------------ 4. Chromium
step "Chromium cho Playwright"
# Khong chay 'playwright install-deps': lenh do goi apt.
# Doc danh sach thu vien MOT lan roi doi chieu trong bien - KHONG dung
# "ldconfig -p | grep -q": grep -q thoat ngay khi khop, ldconfig an SIGPIPE
# (141), va voi 'set -o pipefail' thi mot lan KHOP lai bi tinh la THAT BAI.
# Loi nay khong on dinh - tuy luc ma bao nham thu vien nao.
LIBS=$(ldconfig -p 2>/dev/null || true)
THIEU=""
for l in libnss3.so libatk-1.0.so.0 libgbm.so.1 libasound.so.2 libxkbcommon.so.0; do
  case "$LIBS" in *"$l"*) ;; *) THIEU="$THIEU $l" ;; esac
done
if [[ -n "$THIEU" ]]; then
  warn "thieu thu vien he thong:$THIEU"
  warn "khong tu cai bang apt o day - phan quay trinh duyet se bo qua"
else
  ok "du thu vien he thong cho Chromium"
  sudo -u "$APP_USER" env PLAYWRIGHT_BROWSERS_PATH="$APP_DIR/data/browsers" \
    "$VENV/bin/playwright" install chromium 2>&1 | tail -2
  sudo -u "$APP_USER" env PLAYWRIGHT_BROWSERS_PATH="$APP_DIR/data/browsers" \
    "$VENV/bin/python" - <<'PY' 2>&1 | tail -2
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(channel="chromium", chromium_sandbox=False,
                          args=["--no-sandbox", "--disable-dev-shm-usage"])
    print(f"  [ok]   Chromium khoi dong duoc: {b.version}")
    b.close()
PY
fi

step "Tom tat"
for c in ffmpeg ffprobe agg zip unzip; do
  printf '  %-10s ' "$c"; command -v "$c" >/dev/null && echo "co" || echo "THIEU"
done
printf '  %-10s ' "pytest"; [[ -x "$VENV/bin/pytest" ]] && echo "co" || echo "THIEU"
printf '\n  Chu may CAPE quay video bang:\n'
printf '    cd %s && make video-terminal\n' "$APP_DIR"
printf '    cd %s && PLAYWRIGHT_BROWSERS_PATH=%s/data/browsers make video-browser\n\n' \
       "$APP_DIR" "$APP_DIR"
