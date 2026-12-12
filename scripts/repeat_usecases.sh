#!/usr/bin/env bash
#
# Chay bo use case NHIEU LUOT roi doi chieu - do do ON DINH, khong phai do
# "co dat mot lan khong".
#
#     bash scripts/repeat_usecases.sh          # 3 luot
#     LUOT=5 bash scripts/repeat_usecases.sh
#
# Mot use case chap chon con te hon mot use case hong: no lam ca bo ket qua
# mat tin cay ma khong ai biet luc nao thi sai.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
[[ -d "$REPO/.venv/bin" ]] && PATH="$REPO/.venv/bin:$PATH" && export PATH
PY="$([ -x "$REPO/.venv/bin/python" ] && echo "$REPO/.venv/bin/python" || echo python3)"
LUOT="${LUOT:-3}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

G=$'\033[32m'; R=$'\033[31m'; B=$'\033[1m'; O=$'\033[0m'

printf '\n%s== Chay %d luot ==%s\n' "$B" "$LUOT" "$O"
for i in $(seq 1 "$LUOT"); do
  printf '  luot %d... ' "$i"
  if "$PY" scripts/demo_usecases.py --out "$TMP/l$i" > "$TMP/l$i.log" 2>&1; then
    printf '%sxong%s' "$G" "$O"
  else
    printf '%sloi%s' "$R" "$O"
  fi
  "$PY" - "$TMP/l$i/summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
dat = sum(1 for c in d["use_case"] if c["dat"])
print(f"   {dat}/{len(d['use_case'])} dat")
PY
done

printf '\n%s== Doi chieu tung use case qua cac luot ==%s\n' "$B" "$O"
"$PY" - "$TMP" "$LUOT" <<'PY'
import json, sys
from pathlib import Path

tmp, luot = Path(sys.argv[1]), int(sys.argv[2])
bang: dict[str, list[bool]] = {}
for i in range(1, luot + 1):
    f = tmp / f"l{i}" / "summary.json"
    if not f.is_file():
        continue
    for c in json.loads(f.read_text(encoding="utf-8"))["use_case"]:
        bang.setdefault(c["ma"], []).append(bool(c["dat"]))

G, R, O = "\033[32m", "\033[31m", "\033[0m"
chap_chon = []
for ma, ket in bang.items():
    on_dinh = len(set(ket)) == 1
    dau = "".join("D" if k else "H" for k in ket)
    mau = G if (on_dinh and ket[0]) else R
    print(f"  {mau}{'on dinh ' if on_dinh else 'CHAP CHON'}{O} {ma:<6} {dau}"
          f"   ({sum(ket)}/{len(ket)} luot dat)")
    if not on_dinh or not ket[0]:
        chap_chon.append(ma)

print()
if chap_chon:
    print(f"  {R}Khong on dinh: {', '.join(chap_chon)}{O}")
    sys.exit(1)
print(f"  {G}Ca {len(bang)} use case deu dat o MOI luot.{O}")
PY
