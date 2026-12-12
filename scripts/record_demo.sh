#!/usr/bin/env bash
#
# Ghi lai man hinh terminal khi chay 5 use case, xuat ra GIF va MP4.
#
#     bash scripts/record_demo.sh            # ban gia lap, chay duoc ngay
#     CAPE_URL=http://127.0.0.1:18000 bash scripts/record_demo.sh   # CAPE that
#
# Can: asciinema, agg, ffmpeg.  Ket qua nam trong demo_video/.
#
# Mac dinh quay TOAN BO kich ban terminal (kiem thu, benchmark, use case,
# bang chung, testcase 4, testcase 5, dong gop cua ML). Muon quay ngan gon
# chi 5 use case nhu truoc:
#
#     SCENES=usecases bash scripts/record_demo.sh
#
# Phan trinh duyet KHONG quay o day - dung scripts/record_browser.py, no
# dieu khien mot Chromium that di qua proxy that va tu ghi video.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# Cho script thay cac lenh cai trong venv (asciinema, mitmdump, pytest...).
# Khong co dong nay thi tren may chi cai trong venv, "command -v asciinema"
# tra ve rong va script bao "Thieu asciinema" du no da duoc cai.
[[ -d "$REPO/.venv/bin" ]] && PATH="$REPO/.venv/bin:$PATH" && export PATH
OUT="$REPO/demo_video"
PAUSE="${PAUSE:-4}"          # giay tam dung giua cac use case, de nguoi xem kip doc

for tool in asciinema agg ffmpeg; do
  command -v "$tool" >/dev/null || { echo "Thieu $tool"; exit 1; }
done

mkdir -p "$OUT"
rm -rf "$REPO/demo_evidence"

SCENES="${SCENES:-test benchmark usecases evidence tc4 tc5 veto ml}"
CMD="env PAUSE=$PAUSE SCENES='$SCENES' bash $REPO/scripts/demo_terminal.sh"
[[ -n "${CAPE_URL:-}" ]] && CMD="env AMP_CAPE_URL=$CAPE_URL $CMD"

echo "Dang ghi cac canh: $SCENES"
asciinema rec -q --overwrite --cols 110 --rows 36 --command "$CMD" "$OUT/usecases.cast"

agg --font-size 15 --theme asciinema "$OUT/usecases.cast" "$OUT/usecases.gif"
ffmpeg -y -loglevel error -i "$OUT/usecases.gif" -movflags faststart -pix_fmt yuv420p \
       -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" "$OUT/usecases.mp4"

echo
echo "Xong:"
ls -la "$OUT"/usecases.* | awk '{printf "  %-22s %s byte\n", $9, $5}'
echo "  Bang chung kem theo: demo_evidence/"
