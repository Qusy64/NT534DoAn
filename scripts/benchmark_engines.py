#!/usr/bin/env python3
"""So sanh truc dien: luat cua he thong CU vs bo quyet dinh MOI.

    python scripts/benchmark_engines.py                 # tren du lieu cua chinh do an cu
    python scripts/benchmark_engines.py --corpus data/reports --labels data/reports/labels.csv

Cau hoi can tra loi bang so lieu: *he thong moi tot hon he thong cu o cho nao,
va bao nhieu?* Khong co bang nay thi ca cai tien 3 chi la tuyen bo suong.

Nhan dung lam chuan la **dong thuan VirusTotal** (>= 5 engine bao doc hai).
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.config import Settings  # noqa: E402
from amp.models import Decision  # noqa: E402
from amp.sandbox.cape import normalise_cape_report  # noqa: E402
from amp.sandbox.cuckoo_legacy import normalise_cuckoo_report  # noqa: E402
from amp.verdict.factory import build_verdict_engine  # noqa: E402
from amp.verdict.legacy_rule import legacy_analyze_report, legacy_proxy_decision  # noqa: E402

VT_MALICIOUS_MIN = 5
BLOCKED = {Decision.BLOCK}


@dataclass(frozen=True, slots=True)
class Case:
    name: str
    report: dict
    truth: int                 # 1 = doc hai, 0 = lanh tinh
    truth_note: str


def vt_label(path: Path) -> tuple[int, str]:
    """Doc ket qua VirusTotal that -> (nhan, ghi chu)."""
    data = json.loads(path.read_text())
    attributes = data.get("data", {}).get("attributes", data.get("attributes", data))
    stats = attributes.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    total = sum(v for v in stats.values() if isinstance(v, int)) or 1
    name = (
        attributes.get("popular_threat_classification", {})
        .get("suggested_threat_label", "?")
    )
    return (1 if malicious >= VT_MALICIOUS_MIN else 0), f"VT {malicious}/{total} ({name})"


def legacy_project_cases() -> list[Case]:
    """Cac mau cua chinh do an cu, kem ket qua VirusTotal that cua chung."""
    data_dir = REPO / "legacy" / "openai_remediation" / "data"
    cases: list[Case] = []

    # Mau 7004: co ban bao cao day du (37 signature) trong fixture kiem thu.
    full = REPO / "tests" / "fixtures" / "cuckoo_report_trojan.json"
    vt_7004 = data_dir / "vt_7004.json"
    if full.is_file() and vt_7004.is_file():
        truth, note = vt_label(vt_7004)
        cases.append(Case("7004 (bao cao day du)", json.loads(full.read_text()), truth, note))

    # Mau a205: chi con ban bao cao da rut gon, info.score = 0.0
    a205 = data_dir / "cuckoo_a205.json"
    vt_a205 = data_dir / "vt_a205.json"
    if a205.is_file() and vt_a205.is_file():
        truth, note = vt_label(vt_a205)
        cases.append(Case("a205 (score 0.0)", json.loads(a205.read_text()), truth, note))

    # Cung mau 7004 nhung o ban rut gon - dung bo signature, giong het thu ma
    # he thong cu nhan duoc sau buoc report_overall_cuckoo.py
    trimmed = data_dir / "cuckoo_7004.json"
    vt_7004b = data_dir / "vt_7004.json"
    if trimmed.is_file() and vt_7004b.is_file():
        truth, note = vt_label(vt_7004b)
        cases.append(Case("7004 (ban rut gon)", json.loads(trimmed.read_text()), truth, note))

    return cases


def corpus_cases(corpus: Path, labels: Path) -> list[Case]:
    cases: list[Case] = []
    with open(labels, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            path = corpus / (row.get("report") or "")
            if not path.is_file():
                continue
            try:
                truth = int(row.get("label", "0"))
            except ValueError:
                continue
            cases.append(Case(path.name, json.loads(path.read_text()), truth, "labels.csv"))
    return cases


def new_decision(report_dict: dict, settings: Settings) -> tuple[Decision, str]:
    engine = build_verdict_engine(settings)
    backend = "cape" if ("CAPE" in report_dict or "ttps" in report_dict) else "cuckoo"
    report = (
        normalise_cape_report(0, report_dict)
        if backend == "cape"
        else normalise_cuckoo_report(0, report_dict)
    )
    cards = engine.score_report(report)
    verdict = engine.decide([], cards)
    return verdict.decision, verdict.summary


def tally(rows: list[tuple[Case, Decision, Decision]]) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for key, index in (("he thong CU", 1), ("he thong MOI", 2)):
        tp = fp = tn = fn = 0
        for row in rows:
            blocked = row[index] in BLOCKED
            if row[0].truth == 1:
                tp += blocked
                fn += not blocked
            else:
                fp += blocked
                tn += not blocked
        result[key] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn}
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="So sanh luat cu vs he thong moi")
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--ml", action="store_true", help="bat ML o he thong moi")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--out", type=Path, default=REPO / "data" / "benchmark_results.json",
                        help="ghi ket qua ra file de bang trinh bay doc lai")
    args = parser.parse_args()

    cases = (
        corpus_cases(args.corpus, args.labels)
        if args.corpus and args.labels
        else legacy_project_cases()
    )
    if not cases:
        print("Khong tim thay mau nao de so sanh.", file=sys.stderr)
        return 1

    settings = Settings.from_env({"AMP_ML_ENABLED": "1" if args.ml else "0"})
    rows: list[tuple[Case, Decision, Decision]] = []
    details: list[dict] = []

    for case in cases:
        legacy = legacy_analyze_report(case.report)
        legacy_decision = legacy_proxy_decision(legacy)
        decision, summary = new_decision(case.report, settings)
        rows.append((case, legacy_decision, decision))
        details.append({
            "sample": case.name,
            "truth": "doc hai" if case.truth else "lanh tinh",
            "truth_note": case.truth_note,
            "legacy_label": legacy.label,
            "legacy_crashed": legacy.crashed,
            "legacy_decision": legacy_decision.value,
            "new_decision": decision.value,
            "new_summary": summary,
        })

    counts = tally(rows)
    if args.json:
        print(json.dumps({"cases": details, "counts": counts}, indent=2, ensure_ascii=False))
        return 0

    print(f"\nSo sanh tren {len(cases)} mau "
          f"(ML {'BAT' if args.ml else 'TAT'} o he thong moi)\n")
    print(f"  {'mau':<24} {'su that':<10} {'luat cu':<12} {'moi':<8} ghi chu")
    print("  " + "-" * 86)
    for item in details:
        legacy_text = item["legacy_label"] + (" (sap)" if item["legacy_crashed"] else "")
        print(f"  {item['sample']:<24} {item['truth']:<10} {legacy_text:<12} "
              f"{item['new_decision']:<8} {item['truth_note']}")

    print()
    for name, c in counts.items():
        total = sum(c.values()) or 1
        print(f"  {name:<14} bat dung {c['TP']}/{c['TP'] + c['FN']} ma doc, "
              f"chan nham {c['FP']}/{c['FP'] + c['TN']} file lanh, "
              f"bo lot {c['FN']}")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps({"cases": details, "counts": counts,
                                        "ml": bool(args.ml)}, indent=1, ensure_ascii=False))

    crashed = [d for d in details if d["legacy_crashed"]]
    if crashed:
        print(f"\n  Luat cu nem ngoai le tren {len(crashed)}/{len(details)} mau. "
              "Trong ban goc ngoai le nay lam chet ham response() cua mitmproxy,")
        print("  tuc la file duoc tra ve cho nguoi dung ma khong qua buoc quet nao.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
