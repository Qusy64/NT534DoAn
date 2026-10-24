#!/usr/bin/env python3
"""Tai tap du lieu ClaMP ve data/raw/ de huan luyen mo hinh tinh.

    python scripts/fetch_dataset.py
"""

from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

CLAMP_URL = (
    "https://raw.githubusercontent.com/urwithajit9/ClaMP/master/"
    "dataset/ClaMP_Integrated-5184.csv"
)
MALBEHAVD_URL = (
    "https://raw.githubusercontent.com/mpasco/MalBehavD-V1/main/"
    "MalBehavD-V1-dataset.csv"
)
DATASETS = {
    "clamp": (CLAMP_URL, Path("data/raw/ClaMP_Integrated-5184.csv"), 5210),
    "malbehavd": (MALBEHAVD_URL, Path("data/raw/MalBehavD-V1-dataset.csv"), 2570),
}
DEFAULT_TARGET = Path("data/raw/ClaMP_Integrated-5184.csv")
EXPECTED_ROWS = 5210


def fetch(url: str, output: Path, expected_rows: int) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    print(f"Dang tai {url} ...")
    try:
        with urllib.request.urlopen(url, timeout=180) as response:
            payload = response.read()
    except Exception as exc:
        print(f"  tai that bai: {exc}", file=sys.stderr)
        print(f"  neu may khong ra duoc Internet, tai thu cong roi dat vao {output}",
              file=sys.stderr)
        return 1
    output.write_bytes(payload)
    rows = payload.count(b"\n") - 1
    print(f"  da luu {output} ({len(payload) / 1024:.0f} KB, ~{rows} dong)")
    if abs(rows - expected_rows) > 5:
        print(f"  luu y: so dong ({rows}) khac ky vong ({expected_rows}).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Tai cac tap du lieu huan luyen (ClaMP cho tang tinh, "
                    "MalBehavD-V1 cho tang dong)"
    )
    parser.add_argument("--only", choices=sorted(DATASETS), help="chi tai mot tap")
    args = parser.parse_args()

    failures = 0
    for name, (url, output, rows) in DATASETS.items():
        if args.only and args.only != name:
            continue
        failures += fetch(url, output, rows)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
