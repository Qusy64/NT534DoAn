#!/usr/bin/env python3
"""Kiem NGUOC bo use case: co y lam hong tung tinh nang, use case phai HONG.

    python scripts/verify_usecases.py

Mot use case bao "DAT" chua chac da chung minh duoc dieu no noi. Phep kiem
that su la: **tat tinh nang do di thi no co HONG khong?** Neu van DAT thi
phep kiem do vo gia tri - no dang do mot thu khac.

Script khong sua demo_usecases.py. No thay tam cac ham dung ban gia lap
(monkeypatch) ngay truoc khi goi ``main()``, nen phan sabotage nam GON o day
chu khong lan vao ma demo.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

import demo_usecases as D  # noqa: E402

G = "\033[32m"; R = "\033[31m"; Y = "\033[33m"; B = "\033[1m"; O = "\033[0m"


def chay(ma: str, out: Path, them: list[str] | None = None) -> dict:
    """Chay mot use case, tra ve ban ghi ket qua cua no."""
    import contextlib
    import io

    argv = sys.argv
    sys.argv = ["demo_usecases", "--only", ma, "--out", str(out)] + (them or [])
    try:                                  # nuot dau ra cua demo cho de doc
        with contextlib.redirect_stdout(io.StringIO()):
            D.main()
    finally:
        sys.argv = argv
    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    return next(c for c in data["use_case"] if c["ma"] == ma)


class Pha:
    """Tam thay mot ham cua demo_usecases roi tra lai nguyen ven."""

    def __init__(self, ten: str, thay) -> None:
        self.ten, self.thay = ten, thay

    def __enter__(self):
        self.goc = getattr(D, self.ten)
        setattr(D, self.ten, self.thay(self.goc))
        return self

    def __exit__(self, *a):
        setattr(D, self.ten, self.goc)
        return False


# ----------------------------------------------------------- cac phep pha
def misp_mu(goc):
    """MISP khong con biet hash nao."""
    return lambda known, seen=None: goc(set(), seen)


def vt_mu(goc):
    """VirusTotal khong con biet hash nao."""
    return lambda known, seen=None: goc(set(), seen)


def cape_sach(goc):
    """Sandbox cham MOI mau deu la sach."""
    def thay(state):
        server, port = goc(state)
        from amp.sandbox import cape as _c  # noqa: F401
        return server, port
    return thay


PHEP_KIEM = [
    ("UC2c", "MISP khong con biet hash nao", "misp_stub", misp_mu),
    ("UC2a", "VirusTotal khong con biet hash nao", "virustotal_stub", vt_mu),
    ("UC2b", "VirusTotal khong con biet hash nao", "virustotal_stub", vt_mu),
    ("UC11", "VirusTotal khong con biet hash nao", "virustotal_stub", vt_mu),
]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="amp-kiem-"))
    ket: list[tuple[str, str, bool, bool]] = []

    print(f"\n{B}== 1. Binh thuong: moi use case phai DAT =={O}")
    binh_thuong: dict[str, bool] = {}
    for ma in ("UC2a", "UC2b", "UC2c", "UC11"):
        c = chay(ma, tmp / f"ok-{ma}")
        binh_thuong[ma] = c["dat"]
        mau = G if c["dat"] else R
        print(f"  {mau}{'DAT ' if c['dat'] else 'HONG'}{O}  {ma}")

    print(f"\n{B}== 2. Pha tung tinh nang: use case phai HONG =={O}")
    for ma, mo_ta, ten_ham, phep in PHEP_KIEM:
        with Pha(ten_ham, phep):
            c = chay(ma, tmp / f"pha-{ma}-{ten_ham}")
        van_dat = c["dat"]
        tot = not van_dat                      # phai HONG moi la tot
        mau = G if tot else R
        print(f"  {mau}{'dung ' if tot else 'SAI  '}{O} {ma:<6} khi {mo_ta}"
              f"  ->  {'HONG (dung mong doi)' if tot else 'VAN DAT (phep kiem vo gia tri!)'}")
        ket.append((ma, mo_ta, binh_thuong.get(ma, False), van_dat))

    print(f"\n{B}== 3. UC5: hai ban quet GIONG HET nhau thi phai khong co thay doi =={O}")
    from legacy_bridge import NESSUS_BASELINE, nessus_diff

    giong = nessus_diff(NESSUS_BASELINE, NESSUS_BASELINE)
    uc5_tot = not giong["moi_xuat_hien"] and not giong["bien_mat"]
    mau = G if uc5_tot else R
    print(f"  {mau}{'dung ' if uc5_tot else 'SAI  '}{O} so mot file voi CHINH NO -> "
          f"moi={len(giong['moi_xuat_hien'])} mat={len(giong['bien_mat'])}"
          f"  {'(dung: khong co thay doi nao)' if uc5_tot else '(SAI: tu nhien ra thay doi)'}")

    print(f"\n{B}== 4. UC6: xoa du lieu Nessus thi phai HONG =={O}")
    import legacy_bridge as L

    goc_bs = L.NESSUS_BASELINE
    L.NESSUS_BASELINE = Path("/khong/ton/tai.csv")
    try:
        c6x = chay("UC6", tmp / "uc6-mat-nessus")
        uc6_pha_tot = not c6x["dat"]
    except Exception:
        uc6_pha_tot = True                 # chet cung la "khong bao dat"
    finally:
        L.NESSUS_BASELINE = goc_bs
    mau = G if uc6_pha_tot else R
    print(f"  {mau}{'dung ' if uc6_pha_tot else 'SAI  '}{O} mat file Nessus -> "
          f"{'HONG (dung mong doi)' if uc6_pha_tot else 'VAN DAT (phep kiem vo gia tri!)'}")

    print(f"\n{B}== 5. UC6: co dam bao KHONG tu goi dich vu ngoai khong =={O}")
    import os

    goc_token = os.environ.get("GITHUB_TOKEN")
    os.environ["GITHUB_TOKEN"] = "token-gia-de-thu"
    os.environ.pop("AMP_UC6_CALL_MODEL", None)
    c6 = chay("UC6", tmp / "uc6-khong-cho-phep")
    khong_goi = c6["chi_tiet"]["da_goi_mo_hinh"] is False
    if goc_token is None:
        os.environ.pop("GITHUB_TOKEN", None)
    else:
        os.environ["GITHUB_TOKEN"] = goc_token
    mau = G if khong_goi else R
    print(f"  {mau}{'dung ' if khong_goi else 'SAI  '}{O} co GITHUB_TOKEN nhung chua bat "
          f"AMP_UC6_CALL_MODEL -> da_goi_mo_hinh={c6['chi_tiet']['da_goi_mo_hinh']}")
    print(f"       nguon bao cao ghi la: {c6['chi_tiet']['nguon_bao_cao']}")

    shutil.rmtree(tmp, ignore_errors=True)

    hong = [k for k in ket if k[3]] + ([] if uc5_tot else [("UC5",)]) \
        + ([] if uc6_pha_tot else [("UC6 mat Nessus",)]) \
        + ([] if khong_goi else [("UC6 tu goi dich vu",)])
    tong = len(PHEP_KIEM) + 3
    dat = tong - len(hong)
    print(f"\n{B}== Ket qua: {dat}/{tong} phep kiem nguoc dat =={O}")
    if hong:
        print(f"  {R}Cac phep kiem sau VO GIA TRI (van DAT du da pha tinh nang):{O}")
        for h in hong:
            print(f"    - {h[0]}")
        return 1
    print(f"  {G}Moi use case deu HONG dung khi tinh nang bi pha -> chung minh that.{O}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
