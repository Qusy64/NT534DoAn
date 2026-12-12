#!/usr/bin/env python3
"""Cau noi sang phan he legacy: quet Nessus (UC5) va bao cao khac phuc (UC6).

Hai use case nay dua tren thu DA CO SAN trong ``legacy/``:

  * ``legacy/data/Nessus_normal.csv``    - quet may SACH (baseline)
  * ``legacy/data/Nessus_malicious.csv`` - quet may SAU KHI NHIEM
  * ``legacy/openai_remediation/``       - tong hop 4 bao cao roi nho mo hinh
    sinh khuyen nghi khac phuc

Module doc chung bang thu vien chuan (khong keo them pandas) va **khong tu y
goi dich vu AI tra tien**: xem ``remediation()``.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LEGACY = REPO / "legacy"
NESSUS_BASELINE = LEGACY / "data" / "Nessus_normal.csv"
NESSUS_POST = LEGACY / "data" / "Nessus_malicious.csv"
MAU_KHAC_PHUC = LEGACY / "openai_remediation" / "remediation_reporta205.json"

# Mot phat hien Nessus duoc nhan dang boi bo bon truong nay.
KHOA = ("Plugin ID", "Host", "Protocol", "Port")


def _doc_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8", errors="replace") as handle:
        return list(csv.DictReader(handle))


def _khoa(row: dict) -> tuple:
    return tuple((row.get(k) or "").strip() for k in KHOA)


def _gon(row: dict) -> dict:
    ra = (row.get("Plugin Output") or "").strip().replace("\n", " ")
    return {
        "plugin": (row.get("Plugin ID") or "").strip(),
        "muc_do": (row.get("Risk") or "None").strip(),
        "giao_thuc": (row.get("Protocol") or "").strip(),
        "cong": (row.get("Port") or "").strip(),
        "ten": (row.get("Name") or "").strip(),
        "ket_qua": ra[:220],
    }


def nessus_diff(baseline: Path = NESSUS_BASELINE, post: Path = NESSUS_POST) -> dict:
    """Doi chieu hai ban quet Nessus: truoc va sau khi nhiem.

    Tra ve ca phan TANG them lan phan MAT di. Phan mat di cung dang ke: cong
    tam thoi dong lai la chuyen binh thuong cua Windows, va neu khong ke ra
    thi rat de nham mot thay doi binh thuong thanh bang chung nhiem ma doc.
    """
    truoc, sau = _doc_csv(baseline), _doc_csv(post)
    k_truoc = {_khoa(r) for r in truoc}
    k_sau = {_khoa(r) for r in sau}

    moi = [_gon(r) for r in sau if _khoa(r) not in k_truoc]
    mat = [_gon(r) for r in truoc if _khoa(r) not in k_sau]

    # Cong dang nghe moi mo: dau hieu dang chu y nhat sau khi nhiem.
    cong_moi = [m for m in moi if m["cong"] not in ("", "0")]
    co_rui_ro = [m for m in moi if m["muc_do"] not in ("", "None")]

    return {
        "baseline": {"file": str(baseline.relative_to(REPO)), "so_phat_hien": len(truoc),
                     "theo_muc": dict(Counter((r.get("Risk") or "None").strip() for r in truoc))},
        "sau_nhiem": {"file": str(post.relative_to(REPO)), "so_phat_hien": len(sau),
                      "theo_muc": dict(Counter((r.get("Risk") or "None").strip() for r in sau))},
        "moi_xuat_hien": moi,
        "bien_mat": mat,
        "cong_moi_mo": cong_moi,
        "lo_hong_moi_co_rui_ro": co_rui_ro,
    }


def doc_bao_cao_mau() -> dict:
    """Bao cao khac phuc MAU da sinh tu truoc (khong goi mo hinh)."""
    return json.loads(MAU_KHAC_PHUC.read_text(encoding="utf-8", errors="replace"))


def remediation(dau_vao: dict, token: str | None = None, model: str = "gpt-4o") -> dict:
    """Sinh bao cao khac phuc tu 4 nguon da tong hop.

    ``token`` la GITHUB_TOKEN co quyen GitHub Models - dung script legacy goi
    ``https://models.inference.ai.azure.com``. **Khong co token thi KHONG goi
    dich vu nao**, ma dung ban mau da sinh san trong ``legacy/``, va ghi ro
    trong ket qua la ban mau. Khong duoc trinh bay ban mau nhu vua sinh ra.

    Nguoi goi chiu trach nhiem chi truyen token khi nguoi dung da dong y:
    goi mo hinh la gui du lieu tong hop RA NGOAI may.
    """
    if not token:
        mau = doc_bao_cao_mau()
        return {
            "nguon": "ban MAU co san trong legacy/openai_remediation/",
            "da_goi_mo_hinh": False,
            "ly_do": "khong co GITHUB_TOKEN co quyen GitHub Models",
            "so_muc": {k: len(v) for k, v in mau.items() if isinstance(v, list)},
            "bao_cao": mau,
        }
    try:
        from openai import OpenAI

        client = OpenAI(base_url="https://models.inference.ai.azure.com", api_key=token)
        loi_nhac = (
            "Ban la chuyen gia ung cuu su co. Doc du lieu tong hop duoi day roi "
            "de xuat cac buoc khac phuc, tra ve JSON voi cac khoa: malware_info, "
            "malware_remediation, vulnerability_remediation, general_recommendations.\n\n"
            + json.dumps(dau_vao, ensure_ascii=False)[:12000]
        )
        tra_loi = client.chat.completions.create(
            model=model, messages=[{"role": "user", "content": loi_nhac}],
            response_format={"type": "json_object"},
        )
        noi_dung = json.loads(tra_loi.choices[0].message.content or "{}")
        return {"nguon": f"GitHub Models ({model})", "da_goi_mo_hinh": True,
                "so_muc": {k: len(v) for k, v in noi_dung.items() if isinstance(v, list)},
                "bao_cao": noi_dung}
    except Exception as exc:
        mau = doc_bao_cao_mau()
        return {"nguon": "ban MAU co san (goi mo hinh that bai)", "da_goi_mo_hinh": False,
                "ly_do": f"{type(exc).__name__}: {exc}"[:200],
                "so_muc": {k: len(v) for k, v in mau.items() if isinstance(v, list)},
                "bao_cao": mau}


def main() -> int:
    ket = nessus_diff()
    print(f"\n  Nessus truoc : {ket['baseline']['so_phat_hien']} phat hien  {ket['baseline']['theo_muc']}")
    print(f"  Nessus sau   : {ket['sau_nhiem']['so_phat_hien']} phat hien  {ket['sau_nhiem']['theo_muc']}")
    print(f"\n  Moi xuat hien: {len(ket['moi_xuat_hien'])}   Bien mat: {len(ket['bien_mat'])}")
    for m in ket["cong_moi_mo"]:
        print(f"    + {m['giao_thuc']}/{m['cong']:<7} {m['ten'][:58]}")
        if m["ket_qua"]:
            print(f"        {m['ket_qua'][:110]}")
    print(f"\n  Lo hong MOI co muc rui ro: {len(ket['lo_hong_moi_co_rui_ro'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
