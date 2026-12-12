#!/usr/bin/env bash
#
# Ghep phan terminal va phan trinh duyet thanh MOT video hoan chinh.
#
#     bash scripts/make_full_video.sh
#
# Can co truoc hai phan:
#     bash scripts/record_demo.sh        -> demo_video/usecases.mp4   (terminal)
#     python3 scripts/record_browser.py  -> demo_video/browser.mp4    (trinh duyet)
#
# Thu tu: terminal truoc (so lieu, kiem thu), trinh duyet sau (nguoi dung thay
# gi) - de video ket thuc dung o man "Cam on thay va cac ban".
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO/demo_video"
W=1280; H=800; FPS=25

command -v ffmpeg >/dev/null || { echo "Thieu ffmpeg"; exit 1; }
for part in usecases.mp4 browser.mp4; do
  [[ -f "$OUT/$part" ]] || { echo "Thieu $OUT/$part - xem phan dau file nay"; exit 1; }
done

# Hai phan co do phan giai khac nhau (terminal 1008x776, trinh duyet 1280x800),
# nen phai dua ve cung khung hinh truoc khi noi, neu khong ffmpeg se tu choi.
fit="scale=$W:$H:force_original_aspect_ratio=decrease,\
pad=$W:$H:(ow-iw)/2:(oh-ih)/2:color=0x0b1220,fps=$FPS,setsar=1"

# Mot lan ghep mot thoi diem. Hai tien trinh ffmpeg cung ghi mot file dau ra
# se de lai file HONG ma kich thuoc van trong binh thuong - da gap that: file
# mo duoc, trich duoc anh, nhung giai ma ra 18.021 dong loi.
KHOA="$OUT/.dang-ghep.lock"
if ! mkdir "$KHOA" 2>/dev/null; then
  echo "Dang co mot lan ghep khac chay (hoac con sot $KHOA). Doi, hoac xoa thu muc do." >&2
  exit 1
fi
trap 'rmdir "$KHOA" 2>/dev/null; rm -f "$OUT/.day-du.tmp.mp4"' EXIT

# Ghi ra file tam roi moi doi ten: dung giua chung thi ban cu van nguyen ven,
# khong bao gio de lai mot day-du.mp4 chay do dang.
ffmpeg -y -loglevel error \
  -i "$OUT/usecases.mp4" -i "$OUT/browser.mp4" \
  -filter_complex "[0:v]$fit[a];[1:v]$fit[b];[a][b]concat=n=2:v=1:a=0[v]" \
  -map "[v]" -c:v libx264 -pix_fmt yuv420p -crf 22 -movflags +faststart \
  "$OUT/.day-du.tmp.mp4"

# Kiem truoc khi nhan: giai ma toan bo, co loi la khong doi ten.
loi=$(ffmpeg -v error -i "$OUT/.day-du.tmp.mp4" -f null - 2>&1 | grep -c . || true)
if [[ "$loi" -gt 0 ]]; then
  echo "File ghep ra bi hong ($loi dong loi khi giai ma) - giu nguyen ban cu." >&2
  exit 1
fi
mv -f "$OUT/.day-du.tmp.mp4" "$OUT/day-du.mp4"

dur() { ffprobe -v error -show_entries format=duration -of csv=p=0 "$1" | cut -d. -f1; }
printf '\nXong: %s\n' "$OUT/day-du.mp4"
printf '  phan terminal    %3s giay\n' "$(dur "$OUT/usecases.mp4")"
printf '  phan trinh duyet %3s giay\n' "$(dur "$OUT/browser.mp4")"
printf '  tong             %3s giay  (%s byte)\n' \
       "$(dur "$OUT/day-du.mp4")" "$(stat -c%s "$OUT/day-du.mp4")"
