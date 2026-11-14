#!/usr/bin/env python3
"""Do TY LE CHAN NHAM tren bao cao CAPE cua chinh phong lab.

    python scripts/cape_batch.py --dir data/external/benign --label 0
    python scripts/measure_fpr.py

Ba testcase du lieu ngoai (docs/08) chi co ma doc nen chi do duoc recall. Khi
da co bao cao CAPE cho ca mau lanh tinh, script nay cham cung mot bo bao cao
bang ba bo quyet dinh va bao ca hai con so:

  * FPR    - bao nhieu phan tram phan mem that bi chan oan
  * Recall - bao nhieu phan tram ma doc bi chan

Doc ``labels.csv`` do cape_batch.py sinh ra (cot report, label, sample).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.config import Settings  # noqa: E402
from amp.models import Decision  # noqa: E402
from amp.ml.features_dynamic import extract_api_counts  # noqa: E402
from amp.sandbox.cape import normalise_cape_report  # noqa: E402
from amp.verdict.legacy_rule import legacy_analyze_report  # noqa: E402
from amp.verdict.rules import RuleBasedEngine  # noqa: E402

DEFAULT_DIR = REPO / "data" / "reports"


def _blocked(engine, report) -> bool:
    return engine.decide([], engine.score_report(report)).decision is Decision.BLOCK


def _build_ml():
    try:
        from amp.verdict.ml_engine import MLVerdictEngine

        # Giu nguyen moi bien moi truong khac (vi du AMP_ML_VETO_THRESHOLD)
        # va chi ep bat ML - neu thay bang mot dict rieng thi cac tuy chon
        # nguoi dung dat o shell se bi nuot im lang.
        env = {**os.environ, "AMP_ML_ENABLED": "1"}
        env.setdefault("AMP_MODEL_DIR", str(REPO / "models"))
        return MLVerdictEngine(Settings.from_env(env))
    except Exception:
        return None


def _iter_sources(reports_dir: Path, labels_csv: Path, malware_dir: Path | None):
    """Sinh (duong dan bao cao, nhan, ten mau) tu labels.csv va thu muc ma doc."""
    with open(labels_csv, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            name = (row.get("report") or "").strip()
            if name:
                yield reports_dir / name, row.get("label", "0"), row.get("sample", name)
    if malware_dir and malware_dir.is_dir():
        for path in sorted(malware_dir.glob("*.json")):
            yield path, "1", path.name


def measure(reports_dir: Path, labels_csv: Path, malware_dir: Path | None = None) -> dict:
    rules = RuleBasedEngine()
    ml = _build_ml()
    engines = {"legacy": None, "rules": rules}
    if ml is not None:
        engines["ml"] = ml

    counts = {name: {"tp": 0, "fp": 0} for name in engines}
    n_benign = n_malicious = failures = empty = 0
    rows: list[dict] = []

    for path, raw_label, sample in _iter_sources(reports_dir, labels_csv, malware_dir):
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            report = normalise_cape_report(path.name, raw)
            label = int(raw_label)
        except (ValueError, KeyError, OSError):
            failures += 1
            continue

        api_calls = sum(extract_api_counts(report).values())
        if api_calls == 0:
            empty += 1
        if label:
            n_malicious += 1
        else:
            n_benign += 1

        record = {"report": path.name, "sample": sample, "label": label,
                  "malscore": report.score, "signatures": len(report.signatures),
                  "api_calls": api_calls}
        for name, engine in engines.items():
            try:
                hit = (legacy_analyze_report(raw).label == "Malicious" if engine is None
                       else _blocked(engine, report))
            except Exception:
                # Luat cu sap khi bao cao thieu khoa 'signatures' - chinh loi
                # da ghi o docs/07. Tinh la KHONG chan (fail-open), dung nhu
                # he thong cu hanh xu tren proxy.
                hit = False
            counts[name]["tp" if label else "fp"] += int(hit)
            record[name] = "block" if hit else "allow"
        rows.append(record)

    result = {"n_benign": n_benign, "n_malicious": n_malicious,
              "failures": failures, "empty_reports": empty, "rows": rows}
    for name, c in counts.items():
        result[name] = {
            "false_positives": c["fp"],
            "true_positives": c["tp"],
            "fpr": (c["fp"] / n_benign) if n_benign else None,
            "recall": (c["tp"] / n_malicious) if n_malicious else None,
        }
    return result


def _pct(value: float | None) -> str:
    return "  —  " if value is None else f"{value:6.1%}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--malware-dir", type=Path,
                        help="thu muc bao cao TOAN ma doc, gop them de do recall")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    labels = args.labels or (args.reports_dir / "labels.csv")
    if not labels.is_file():
        print(f"Khong thay {labels}. Chay truoc:\n"
              "  python scripts/cape_batch.py --dir data/external/benign --label 0",
              file=sys.stderr)
        return 1

    result = measure(args.reports_dir, labels, args.malware_dir)
    n = result["n_benign"] + result["n_malicious"]
    print(f"\n{n} bao cao CAPE tu phong lab"
          f"  ({result['n_benign']} lanh tinh, {result['n_malicious']} ma doc)")
    if result["failures"]:
        print(f"  bao cao doc loi: {result['failures']}")
    if result["empty_reports"]:
        print(f"  bao cao KHONG co loi goi API: {result['empty_reports']}"
              "  (mau khong chay duoc trong may ao)")

    print(f"\n  {'bo quyet dinh':<32} {'chan nham (FPR)':>16} {'phat hien (recall)':>20}")
    print("  " + "-" * 70)
    labels_vi = {"legacy": "Luat CU   (analyze_report goc)",
                 "rules": "Luat MOI  (AMP_ML_ENABLED=0)",
                 "ml": "ML        (AMP_ML_ENABLED=1)"}
    for key, title in labels_vi.items():
        if key not in result:
            continue
        print(f"  {title:<32} {_pct(result[key]['fpr']):>16} {_pct(result[key]['recall']):>20}")

    flagged = [r for r in result["rows"] if not r["label"] and r.get("rules") == "block"]
    if flagged:
        print("\n  Phan mem LANH TINH bi luat moi chan oan:")
        for r in sorted(flagged, key=lambda r: -r["malscore"]):
            print(f"    {r['sample'][:28]:<28} malscore={r['malscore']:<5}"
                  f" signatures={r['signatures']:<3} api={r['api_calls']}")

    out = args.out or (args.reports_dir / "fpr_results.json")
    out.write_text(json.dumps(result, indent=1))
    print(f"\n  Chi tiet: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
