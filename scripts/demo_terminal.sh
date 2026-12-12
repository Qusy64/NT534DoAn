#!/usr/bin/env bash
#
# Kich ban TERMINAL day du de quay video - chay tuan tu tung canh theo
# docs/10-kich-ban-quay-video.md.
#
#     bash scripts/demo_terminal.sh              # chay thang, xem truc tiep
#     PAUSE=5 bash scripts/demo_terminal.sh      # cham hon cho nguoi xem kip doc
#     SCENES="test usecases tc5" bash scripts/demo_terminal.sh   # chi vai canh
#
# Thuong duoc goi gian tiep qua scripts/record_demo.sh de ghi thanh MP4/GIF.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# Cho script thay cac lenh cai trong venv (asciinema, mitmdump, pytest...).
# Khong co dong nay thi tren may chi cai trong venv, "command -v asciinema"
# tra ve rong va script bao "Thieu asciinema" du no da duoc cai.
[[ -d "$REPO/.venv/bin" ]] && PATH="$REPO/.venv/bin:$PATH" && export PATH
cd "$REPO"
PAUSE="${PAUSE:-4}"
SCENES="${SCENES:-test benchmark usecases evidence tc4 tc5 veto ml}"

B=$'\033[1m'; C=$'\033[36m'; D=$'\033[2m'; Y=$'\033[33m'; Z=$'\033[0m'

scene() {
  printf '\n%s%s%s\n' "$D" "$(printf '=%.0s' {1..74})" "$Z"
  printf '%s  %s%s\n' "$B" "$1" "$Z"
  printf '%s       %s%s\n' "$C" "$2" "$Z"
  printf '%s%s%s\n\n' "$D" "$(printf '=%.0s' {1..74})" "$Z"
  sleep 1
}

run() {                       # in ra lenh truoc khi chay, de nguoi xem doi chieu
  printf '%s  $ %s%s\n\n' "$Y" "$*" "$Z"
  "$@"
  sleep "$PAUSE"
}

has() { [[ " $SCENES " == *" $1 "* ]]; }

if has test; then
  scene "Bo kiem thu" "Truoc khi noi bat duoc bao nhieu, phai chung minh code chay dung"
  # Khong dung "-q --no-header": khi dau ra khong phai terminal that, pytest bo
  # luon dong tong ket "N passed" - dung no thi video mat chinh bang chung.
  printf '%s  $ %s%s\n\n' "$Y" "make test" "$Z"
  python3 -m pytest 2>&1 | tail -3
  sleep "$PAUSE"
fi

if has benchmark; then
  scene "Canh 1 - Van de cua he thong cu" "Ba mau lay tu chinh do an goc cua nhom"
  run make benchmark
fi

if has usecases; then
  scene "Canh 2 - Chin use case" "MITMProxy, MISP, VirusTotal, CAPEv2, Nessus, khac phuc"
  run python3 scripts/demo_usecases.py --pause "$PAUSE"
fi

if has evidence; then
  scene "Canh 3 - Bang chung thu duoc" "Moi lan chay deu de lai log, trang HTML va summary.json"
  run ls -1 demo_evidence/
  printf '%s  $ %s%s\n\n' "$Y" "cat demo_evidence/summary.json" "$Z"
  python3 -c "
import json, pathlib
data = json.loads(pathlib.Path('demo_evidence/summary.json').read_text())
for key, value in (data.get('moi_truong') or data).items():
    if isinstance(value, (str, int, float)):
        print(f'    {key:<20} {value}')
" 2>/dev/null || cat demo_evidence/summary.json
  sleep "$PAUSE"
fi

if has tc4; then
  scene "Canh 5a - 150 bao cao CAPEv2 THAT" "Tai tu HuggingFace, khong phai mau tu che"
  run make tc4
fi

if has tc5; then
  scene "Canh 5b - Con so that: ty le CHAN NHAM" "Bon testcase kia chi co ma doc nen khong do duoc"
  run make tc5
fi

if has veto; then
  scene "Canh 6 - Machine Learning dong gop gi" "Bat veto ML: chan nham ve 0%, nhung phat hien tut"
  run env AMP_ML_VETO_THRESHOLD=0.05 \
      python3 scripts/measure_fpr.py --malware-dir data/external/hf_cape/JSON
  printf '%s  Doi lay 0%% chan nham la mat 4%% phat hien. Khong co bua an mien phi.%s\n' "$C" "$Z"
  sleep "$PAUSE"
fi

if has ml; then
  scene "Canh 6b - Tat/bat ML tren cung kich ban" "Tat ML he thong van chay day du, khong can scikit-learn"
  run python3 scripts/demo.py --ml --only 3 5 8
fi

printf '\n%s  Het. Moi con so o tren deu chay lai duoc bang chinh cac lenh da hien.%s\n\n' "$B" "$Z"
