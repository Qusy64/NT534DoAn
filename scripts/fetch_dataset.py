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
DEFAULT_TARGET = Path("data/raw/ClaMP_Integrated-5184.csv")
EXPECTED_ROWS = 5210


def main() -> int:
    parser = argparse.ArgumentParser(description="Tai tap du lieu ClaMP")
    parser.add_argument("--url", default=CLAMP_URL)
    parser.add_argument("--output", type=Path, default=DEFAULT_TARGET)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    print(f"Dang tai {args.url} ...")
    try:
        with urllib.request.urlopen(args.url, timeout=120) as response:
            payload = response.read()
    except Exception as exc:
        print(f"Tai that bai: {exc}", file=sys.stderr)
        print("Neu may khong ra duoc Internet, tai thu cong roi dat vao "
              f"{args.output}", file=sys.stderr)
        return 1

    args.output.write_bytes(payload)
    rows = payload.count(b"\n") - 1
    print(f"Da luu {args.output} ({len(payload) / 1024:.0f} KB, ~{rows} dong)")
    if rows != EXPECTED_ROWS:
        print(f"Luu y: so dong ({rows}) khac ky vong ({EXPECTED_ROWS}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
