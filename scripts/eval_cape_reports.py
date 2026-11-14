#!/usr/bin/env python3
"""Testcase 4 - danh gia tren BAO CAO CAPEv2 THAT cua bo du lieu HuggingFace.

    python scripts/eval_cape_reports.py
    python scripts/eval_cape_reports.py --reports-dir data/external/hf_cape/JSON

Nguon: unileon-robotics/malware-samples (CC BY-NC-SA 4.0) - 2.713 mau .exe
lay tu theZoo / MalwareDatabase / The-MALWARE-Repo, moi mau da chay that trong
CAPEv2 va co report.json. Script lay mau ngau nhien (xem sample_manifest.json).

Moi bao cao duoc cham boi BA bo quyet dinh tren cung du lieu:
  * luat CU   - tai hien nguyen van analyze_report() cua do an cu
  * luat MOI  - RuleBasedEngine (AMP_ML_ENABLED=0)
  * ML        - MLVerdictEngine (AMP_ML_ENABLED=1), tang dong

GIOI HAN PHAI NOI RO: toan bo mau trong bo nay deu la ma doc, KHONG co mau
lanh tinh. Vi vay ket qua chi do duoc TY LE PHAT HIEN (recall), KHONG do duoc
ty le chan nham (FPR). Mot bo luat chan tat ca cung dat recall 100%.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.config import Settings  # noqa: E402
from amp.models import Decision, Stage  # noqa: E402
from amp.sandbox.cape import normalise_cape_report  # noqa: E402
from amp.verdict.legacy_rule import legacy_analyze_report  # noqa: E402
from amp.verdict.rules import (  # noqa: E402
    BEHAVIOUR_MARKERS_FOR_MALICIOUS, HIGH_SEVERITY, MALSCORE_BLOCK, MEDIUM_COUNT_THRESHOLD,
    MEDIUM_SEVERITY, RuleBasedEngine, _behaviour_of,
)

DEFAULT_DIR = REPO / "data" / "external" / "hf_cape"


def load_families(path: Path) -> dict[str, str]:
    """Doc malware_families.csv - tu do tim cot md5 va cot ho ma doc."""
    if not path.is_file():
        return {}
    with open(path, newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        cols = [c for c in (reader.fieldnames or [])]
        key = next((c for c in cols if "md5" in c.lower() or "hash" in c.lower()), None)
        fam = next((c for c in cols if "famil" in c.lower()), None)
        if not key or not fam:
            return {}
        return {row[key].strip().lower(): (row[fam] or "").strip() or "?" for row in reader}


def signals(report, ml) -> dict[str, bool]:
    """Tung tin hieu RIENG LE co du de chan mau nay khong (de biet ai gánh ket qua)."""
    sev = [int(x.get("severity", 0) or 0) for x in report.signatures]
    beh = _behaviour_of(report)
    markers = sum(bool(beh[k]) for k in
                  ("has_persistence_regkey", "has_credential_access", "has_injection_api"))
    out = {
        "severity": bool(sev) and (max(sev) >= HIGH_SEVERITY
                                   or sev.count(MEDIUM_SEVERITY) > MEDIUM_COUNT_THRESHOLD),
        "malscore": report.score >= MALSCORE_BLOCK,
        "family_c2": bool(report.malware_families or report.c2_indicators),
        "behaviour": markers >= BEHAVIOUR_MARKERS_FOR_MALICIOUS,
    }
    if ml is not None:
        card = ml.score_dynamic(report)
        out["ml_dynamic"] = card.stage is Stage.ML_DYNAMIC and card.probability >= 0.80
    return out


def decide(engine, report) -> tuple[Decision, float]:
    verdict = engine.decide([], engine.score_report(report))
    return verdict.decision, verdict.confidence


def main() -> int:
    parser = argparse.ArgumentParser(description="Danh gia tren bao cao CAPE that")
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_DIR / "JSON")
    parser.add_argument("--families", type=Path,
                        default=DEFAULT_DIR / "malware_families" / "malware_families.csv")
    parser.add_argument("--out", type=Path, default=DEFAULT_DIR / "eval_results.json")
    args = parser.parse_args()

    files = sorted(args.reports_dir.glob("*.json"))
    if not files:
        print(f"Khong co bao cao nao trong {args.reports_dir}", file=sys.stderr)
        return 1
    families = load_families(args.families)

    rules = RuleBasedEngine()
    ml = None
    try:
        from amp.verdict.ml_engine import MLVerdictEngine
        env = {**os.environ, "AMP_ML_ENABLED": "1"}
        env.setdefault("AMP_MODEL_DIR", str(REPO / "models"))
        ml = MLVerdictEngine(Settings.from_env(env))
    except Exception as exc:  # thieu sklearn / model
        print(f"(bo qua ML: {exc})")

    rows, failures = [], []
    t0 = time.time()
    for i, path in enumerate(files, 1):
        md5 = path.stem.lower()
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            report = normalise_cape_report(md5, raw)
        except Exception as exc:
            failures.append((path.name, f"{type(exc).__name__}: {exc}"[:120]))
            continue
        legacy = legacy_analyze_report(raw)
        rule_d, _ = decide(rules, report)
        row = {
            "md5": md5, "family": families.get(md5, "?"),
            "cape_score": report.score, "signatures": len(report.signatures),
            "ttps": len(report.ttps), "cape_families": list(report.malware_families),
            "legacy": legacy.label, "rules": rule_d.value,
            "signals": signals(report, ml),
        }
        if ml is not None:
            ml_d, ml_conf = decide(ml, report)
            row["ml"] = ml_d.value; row["ml_conf"] = round(ml_conf, 4)
        rows.append(row)
        if i % 25 == 0:
            print(f"  {i}/{len(files)} ({time.time() - t0:.0f}s)")

    n = len(rows)
    print(f"\nDanh gia tren {n} bao cao CAPEv2 that (loi doc: {len(failures)})\n")

    def rate(key: str, *ok: str) -> str:
        hit = sum(1 for r in rows if r.get(key) in ok)
        return f"{hit:>4}/{n}  ({hit * 100 / n:5.1f}%)"

    print(f"  {'bo quyet dinh':<34} {'phat hien (BLOCK)':<22} {'BLOCK hoac WARN':<22}")
    print("  " + "-" * 78)
    print(f"  {'Luat CU   (analyze_report goc)':<34} {rate('legacy', 'Malicious'):<22} "
          f"{rate('legacy', 'Malicious', 'Warning'):<22}")
    print(f"  {'Luat MOI  (AMP_ML_ENABLED=0)':<34} {rate('rules', 'block'):<22} "
          f"{rate('rules', 'block', 'warn'):<22}")
    if ml is not None:
        print(f"  {'ML        (AMP_ML_ENABLED=1)':<34} {rate('ml', 'block'):<22} "
              f"{rate('ml', 'block', 'warn'):<22}")

    legacy_dist = Counter(r["legacy"] for r in rows)
    print(f"\n  Luat cu ket luan: {dict(legacy_dist)}")
    print(f"  Bao cao co diem CAPE = 0: {sum(1 for r in rows if not r['cape_score'])}/{n}")
    print(f"  Bao cao co TTP MITRE    : {sum(1 for r in rows if r['ttps'])}/{n}")

    names = list(rows[0]["signals"]) if rows else []
    print("\n  Moi tin hieu MOT MINH bat duoc bao nhieu mau:")
    for name in names:
        hit = sum(r["signals"][name] for r in rows)
        alone = sum(r["signals"][name] and not any(v for k, v in r["signals"].items() if k != name)
                    for r in rows)
        print(f"    {name:<12} {hit:>4}/{n} ({hit * 100 / n:5.1f}%)   chi rieng no bat: {alone}")
    weak = [r for r in rows if r["signals"]["severity"]
            and not any(v for k, v in r["signals"].items() if k != "severity")]
    print(f"  -> {len(weak)} mau CHI bi bat nho 'co signature muc 3' - tin hieu de bao nham nhat.")

    by_fam: dict[str, list] = defaultdict(list)
    for r in rows:
        by_fam[r["family"]].append(r)
    print(f"\n  Theo ho ma doc (top 10 theo so mau):")
    print(f"    {'ho':<22} {'n':>4} {'cu':>6} {'moi':>6}" + (f" {'ML':>6}" if ml else ""))
    for fam, rs in sorted(by_fam.items(), key=lambda kv: -len(kv[1]))[:10]:
        k = len(rs)
        line = (f"    {fam[:22]:<22} {k:>4} "
                f"{sum(r['legacy'] == 'Malicious' for r in rs) * 100 // k:>5}% "
                f"{sum(r['rules'] == 'block' for r in rs) * 100 // k:>5}%")
        if ml:
            line += f" {sum(r.get('ml') == 'block' for r in rs) * 100 // k:>5}%"
        print(line)

    if failures:
        print("\n  Bao cao doc loi:")
        for name, err in failures[:5]:
            print(f"    {name}: {err}")

    print("\n  NHAC LAI: bo du lieu chi co ma doc -> day la RECALL, khong phai do chinh xac.")
    args.out.write_text(json.dumps({"n": n, "failures": failures, "rows": rows}, indent=1))
    print(f"  Chi tiet: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
