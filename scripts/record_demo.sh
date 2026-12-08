#!/usr/bin/env bash
#
# Ghi lai man hinh terminal khi chay 5 use case, xuat ra GIF va MP4.
#
#     bash scripts/record_demo.sh            # ban gia lap, chay duoc ngay
#     CAPE_URL=http://127.0.0.1:18000 bash scripts/record_demo.sh   # CAPE that
#
# Can: asciinema, agg, ffmpeg.  Ket qua nam trong demo_video/.
#
# Phan nay chi quay duoc TERMINAL. Phan trinh duyet va giao dien web CAPE
# phai quay bang cong cu ghi man hinh (OBS, Win+G, ShareX) - xem docs/09.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO/demo_video"
PAUSE="${PAUSE:-4}"          # giay tam dung giua cac use case, de nguoi xem kip doc

for tool in asciinema agg ffmpeg; do
  command -v "$tool" >/dev/null || { echo "Thieu $tool"; exit 1; }
done

mkdir -p "$OUT"
rm -rf "$REPO/demo_evidence"

CMD="python3 $REPO/scripts/demo_usecases.py --pause $PAUSE"
[[ -n "${CAPE_URL:-}" ]] && CMD="$CMD --cape-url $CAPE_URL"

echo "Dang ghi... (khoang $((PAUSE * 8)) giay)"
asciinema rec -q --overwrite --cols 110 --rows 36 --command "$CMD" "$OUT/usecases.cast"

agg --font-size 15 --theme asciinema "$OUT/usecases.cast" "$OUT/usecases.gif"
ffmpeg -y -loglevel error -i "$OUT/usecases.gif" -movflags faststart -pix_fmt yuv420p \
       -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" "$OUT/usecases.mp4"

echo
echo "Xong:"
ls -la "$OUT"/usecases.* | awk '{printf "  %-22s %s byte\n", $9, $5}'
echo "  Bang chung kem theo: demo_evidence/"
