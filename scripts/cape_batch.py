#!/usr/bin/env python3
"""Nop hang loat mau len CAPEv2, thu bao cao ve de HUAN LUYEN LAI tang ML dong.

    python scripts/cape_batch.py --dir samples/benign  --label 0
    python scripts/cape_batch.py --dir samples/malware --label 1
    python -m amp.ml.train_dynamic --reports-dir data/reports --labels data/reports/labels.csv

Vi sao can: testcase 4 (docs/08) cho thay mo hinh dong huan luyen tren bao cao
CUCKOO (MalBehavD) bi lech mien khi doc bao cao CAPE - moi bao cao CAPE chi
chua ~31% tu vung API ma mo hinh da hoc, nen chi 37% mau dat nguong chan.
Cach sua dung dan la huan luyen lai tren chinh bao cao CAPE cua phong lab,
va dieu do doi hoi CA MAU LANH TINH (dat --label 0) de do duoc ty le chan nham.

Bao cao duoc luu thanh ``<task_id>.json`` kem ``labels.csv`` (report,label) -
dung dinh dang ma ``amp.ml.train_dynamic --reports-dir`` doc duoc.

CANH BAO: moi file trong --dir se duoc CHAY THAT trong may ao. Chi tro vao
thu muc chua mau da chu dinh phan tich.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.config import Settings  # noqa: E402
from amp.sandbox.base import SandboxError  # noqa: E402
from amp.sandbox.cape import CapeSandbox  # noqa: E402

DEFAULT_OUT = REPO / "data" / "reports"
LABELS_HEADER = ("report", "label")


def load_done(out_dir: Path) -> set[str]:
    """Ten mau da co trong labels.csv - de chay lai khong nop trung."""
    path = out_dir / "labels.csv"
    if not path.is_file():
        return set()
    with open(path, newline="", encoding="utf-8") as handle:
        return {row["sample"] for row in csv.DictReader(handle) if row.get("sample")}


def append_label(out_dir: Path, report_name: str, label: int, sample: str) -> None:
    path = out_dir / "labels.csv"
    new = not path.is_file()
    with open(path, "a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        if new:
            writer.writerow([*LABELS_HEADER, "sample"])
        writer.writerow([report_name, label, sample])


def run_batch(sandbox: CapeSandbox, samples, label: int, out_dir: Path,
              progress=None) -> list[dict]:
    """Nop tung mau, cho bao cao, luu JSON + nhan. Mot mau loi khong chan ca lo."""
    out_dir.mkdir(parents=True, exist_ok=True)
    done = load_done(out_dir)
    rows: list[dict] = []
    for path in samples:
        if path.name in done:
            continue
        row = {"sample": path.name, "label": label, "ok": False,
               "task": None, "error": None}
        try:
            task_id = sandbox.submit(path)
            row["task"] = task_id
            report = sandbox.wait_for_report(task_id)
            name = f"{task_id}.json"
            (out_dir / name).write_text(json.dumps(dict(report.raw)), encoding="utf-8")
            append_label(out_dir, name, label, path.name)
            row["ok"] = True
        except (SandboxError, TimeoutError, OSError) as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"[:160]
        rows.append(row)
        if progress:
            progress(row)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True, help="thu muc chua mau")
    parser.add_argument("--label", type=int, choices=(0, 1), required=True,
                        help="0 = lanh tinh, 1 = ma doc")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, help="chi lay N mau dau")
    args = parser.parse_args()

    samples = sorted(p for p in args.dir.iterdir() if p.is_file())[: args.limit]
    if not samples:
        print(f"Khong co mau nao trong {args.dir}", file=sys.stderr)
        return 1

    settings = Settings.from_env()
    if settings.sandbox.backend != "cape":
        print(f"AMP_SANDBOX_BACKEND = {settings.sandbox.backend}, can 'cape'", file=sys.stderr)
        return 1
    sandbox = CapeSandbox(settings.sandbox)

    started = time.time()
    kind = "LANH TINH" if args.label == 0 else "MA DOC"
    print(f"Nop {len(samples)} mau {kind} len {settings.sandbox.cape_url}")

    def show(row: dict) -> None:
        mark = "OK  " if row["ok"] else "LOI "
        extra = f" task={row['task']}" if row["task"] else ""
        print(f"  {mark}{row['sample'][:40]:<40}{extra} {row['error'] or ''}"
              f"  [{time.time() - started:.0f}s]", flush=True)

    rows = run_batch(sandbox, samples, args.label, args.out, progress=show)
    ok = sum(r["ok"] for r in rows)
    print(f"\n{ok}/{len(rows)} bao cao thu duoc -> {args.out}")
    if ok:
        print("Huan luyen lai:\n"
              f"  python -m amp.ml.train_dynamic --reports-dir {args.out}"
              f" --labels {args.out / 'labels.csv'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
