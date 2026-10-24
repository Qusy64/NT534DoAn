#!/usr/bin/env python3
"""Sinh labels.csv cho kho bao cao sandbox bang dong thuan VirusTotal.

    export AMP_VT_API_KEY=...
    python scripts/label_reports_from_virustotal.py --reports-dir data/reports

Quy uoc gan nhan (chuan thuong dung trong cac bai bao ve phan loai ma doc):

    >= 5 engine bao doc hai  -> label 1
    == 0 engine bao doc hai  -> label 0
    o giua                   -> BO QUA (vung xam, gan nhan se gay nhieu)

Script chi gui ma bam SHA256 len VirusTotal, khong gui noi dung file.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path

MALICIOUS_MIN = 5
VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


def sha256_of_report(path: Path) -> str | None:
    """Lay SHA256 cua mau tu bao cao CAPE/Cuckoo."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    target = data.get("target")
    if isinstance(target, dict):
        file_info = target.get("file")
        if isinstance(file_info, dict) and isinstance(file_info.get("sha256"), str):
            return file_info["sha256"]
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Gan nhan bao cao bang VirusTotal")
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sleep", type=float, default=15.0,
                        help="giay cho giua hai lan goi (API mien phi: 4 req/phut)")
    args = parser.parse_args()

    api_key = os.environ.get("AMP_VT_API_KEY", "")
    if not api_key:
        print("Chua dat AMP_VT_API_KEY", file=sys.stderr)
        return 1

    import requests

    output = args.output or (args.reports_dir / "labels.csv")
    rows: list[dict[str, str]] = []
    skipped = 0

    for report in sorted(args.reports_dir.glob("*.json")):
        if report.name == "labels.csv":
            continue
        digest = sha256_of_report(report)
        if not digest:
            print(f"  bo qua {report.name}: khong tim thay sha256 trong bao cao")
            skipped += 1
            continue
        response = requests.get(
            VT_URL.format(sha256=digest), headers={"x-apikey": api_key}, timeout=30
        )
        if response.status_code == 404:
            print(f"  bo qua {report.name}: VirusTotal chua biet mau nay")
            skipped += 1
        elif response.status_code >= 400:
            print(f"  bo qua {report.name}: HTTP {response.status_code}")
            skipped += 1
        else:
            stats = (
                response.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0))
            if malicious >= MALICIOUS_MIN:
                rows.append({"report": report.name, "label": "1"})
            elif malicious == 0:
                rows.append({"report": report.name, "label": "0"})
            else:
                print(f"  bo qua {report.name}: vung xam ({malicious} engine)")
                skipped += 1
        time.sleep(args.sleep)

    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["report", "label"])
        writer.writeheader()
        writer.writerows(rows)

    positives = sum(1 for row in rows if row["label"] == "1")
    print(f"\nDa ghi {output}: {len(rows)} mau ({positives} doc hai, "
          f"{len(rows) - positives} lanh tinh), bo qua {skipped}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
