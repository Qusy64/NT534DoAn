#!/usr/bin/env bash
#
# Kiem may nay co du thu de TU QUAY VIDEO khong. Chay truoc khi quay.
#
#     bash scripts/check_demo_ready.sh
#
# Thoat 0 = quay duoc het. Thoat 1 = con thieu, da in ro thieu gi va canh
# nao phai bo.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
[[ -d "$REPO/.venv/bin" ]] && PATH="$REPO/.venv/bin:$PATH" && export PATH
PY="$([ -x "$REPO/.venv/bin/python" ] && echo "$REPO/.venv/bin/python" || echo python3)"

G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; B=$'\033[1m'; O=$'\033[0m'
THIEU=0
ok()   { printf '  %s[co]%s    %s\n' "$G" "$O" "$1"; }
bad()  { printf '  %s[THIEU]%s %s\n' "$R" "$O" "$1"; THIEU=$((THIEU+1)); }
warn() { printf '  %s[canh]%s  %s\n' "$Y" "$O" "$1"; }
step() { printf '\n%s== %s ==%s\n' "$B" "$1" "$O"; }

co_lenh() { command -v "$1" >/dev/null && ok "$1  ($(command -v "$1"))" || bad "$1 - $2"; }
co_goi()  { "$PY" -c "import $1" 2>/dev/null && ok "python: $1" || bad "python: $1 - $2"; }

step "Trinh thong dich"
printf '  %s\n' "$($PY -V 2>&1)  tai $PY"

step "Chay he thong"
co_goi mitmproxy "pip install -r requirements.txt"
co_goi pyzipper   "pip install -r requirements.txt"
co_goi py7zr      "pip install -r requirements.txt"
co_goi pymisp     "thieu thi UC2c im lang tu tat - pip install pymisp"
co_goi sklearn    "ban CO ML - pip install -r requirements-ml.txt"
MITM="$($PY -c "import sys,shutil;from pathlib import Path;p=Path(sys.executable).parent/'mitmdump';print(p if p.exists() else (shutil.which('mitmdump') or ''))" 2>/dev/null)"
[[ -n "$MITM" ]] && ok "mitmdump ($MITM)" || bad "mitmdump - pip install -r requirements.txt"

step "Quay video"
co_lenh ffmpeg    "khong co thi khong xuat duoc MP4"
co_lenh ffprobe   "khong co thi khong do duoc do dai video"
co_lenh asciinema "khong co thi khong quay duoc terminal"
co_lenh agg       "khong co thi thieu GIF (van co MP4)"
co_goi PIL        "khong co thi bo qua buoc soi lai anh - pip install Pillow"
co_goi pytest     "canh 'test' can pytest"
# Dung ep duong dan: may phat trien de Chromium o cho mac dinh cua Playwright,
# may CAPE thi de trong /opt/amp/data/browsers. Ep mot phia se bao nham la thieu.
if [[ -n "${PLAYWRIGHT_BROWSERS_PATH:-}" ]]; then
  BROWSERS="$PLAYWRIGHT_BROWSERS_PATH"
elif [[ -d "$REPO/data/browsers" ]]; then
  BROWSERS="$REPO/data/browsers"
else
  BROWSERS=""                           # de Playwright dung cho mac dinh
fi
if "$PY" -c "import playwright" 2>/dev/null; then
  if env ${BROWSERS:+PLAYWRIGHT_BROWSERS_PATH="$BROWSERS"} "$PY" - <<'PY' 2>/dev/null
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(channel="chromium", chromium_sandbox=False,
                          args=["--no-sandbox", "--disable-dev-shm-usage"])
    b.close()
PY
  then ok "Chromium day du${BROWSERS:+ (o $BROWSERS)}"
  else bad "Chromium day du - chay: ${BROWSERS:+PLAYWRIGHT_BROWSERS_PATH=$BROWSERS }playwright install chromium"
  fi
else
  bad "python: playwright - pip install playwright"
fi

step "Du lieu cho tung canh"
# Khong duoc boc glob trong nhay: "ls \"data/*.json\"" tim file ten dung la
# "data/*.json" chu khong no ra, nen luc nao cung bao thieu.
dem() { local n=0 f; for f in $1; do [[ -e "$f" ]] && n=$((n+1)); done; echo "$n"; }
[[ -f legacy/data/Nessus_normal.csv && -f legacy/data/Nessus_malicious.csv ]] \
  && ok "UC5: hai ban quet Nessus" || bad "UC5: thieu legacy/data/Nessus_*.csv"
[[ -f legacy/openai_remediation/remediation_reporta205.json ]] \
  && ok "UC6: bao cao khac phuc mau" || bad "UC6: thieu legacy/openai_remediation/"
[[ -f models/static_pe.joblib && -f models/dynamic_behaviour.joblib ]] \
  && ok "mo hinh ML" || warn "thieu models/ - chay duoc ban KHONG ML"
n=$(dem "data/reports/*.json")
[[ "$n" -gt 0 ]] && ok "canh tc5/veto: $n bao cao phong lab" \
  || warn "thieu data/reports/ -> BO canh tc5 va veto"
n=$(dem "data/external/hf_cape/JSON/*")
[[ "$n" -gt 0 ]] && ok "canh tc4: $n bao cao CAPEv2" \
  || warn "thieu data/external/ -> BO canh tc4, hoac chay: make tc4-fetch"

step "Ket qua"
if [[ "$THIEU" -eq 0 ]]; then
  printf '  %sQuay duoc het. Lenh:%s\n' "$G" "$O"
  printf '    make video-terminal\n'
  if [[ -n "$BROWSERS" ]]; then
    printf '    PLAYWRIGHT_BROWSERS_PATH=%s make video-browser\n' "$BROWSERS"
  else
    printf '    make video-browser\n'
  fi
  printf '    bash scripts/make_full_video.sh\n\n'
  exit 0
fi
printf '  %sCon thieu %d thu o tren - cai xong roi hay quay.%s\n\n' "$R" "$THIEU" "$O"
exit 1
