"""Huan luyen mo hinh ML tang 2 (hanh vi tu bao cao sandbox).

Hai cach dung:

    # 1) Tren tap MalBehavD-V1 - 2.570 mau da chay THAT trong Cuckoo (mac dinh)
    python -m amp.ml.train_dynamic --malbehavd data/raw/MalBehavD-V1-dataset.csv

    # 2) Tren kho bao cao CAPE cua chinh phong lab (tot nhat neu co)
    python -m amp.ml.train_dynamic --reports-dir data/reports \
                                   --labels data/reports/labels.csv

    # 3) Bootstrap bang du lieu mo phong - chi de chay thu pipeline
    python -m amp.ml.train_dynamic --bootstrap 2000

``labels.csv`` co hai cot: ``report`` (ten file JSON) va ``label`` (0/1).
Dung ``scripts/label_reports_from_virustotal.py`` de sinh file nay tu ket qua
VirusTotal neu ban co san API key.
"""

from __future__ import annotations

import argparse
import json
from datetime import date
from pathlib import Path
from typing import Any

from amp.ml.calibration import (
    DEFAULT_TARGET_FPRS,
    calibrate,
    choose_calibration,
    expected_calibration_error,
    threshold_at_fpr,
)
from amp.ml.dataset import load_malbehavd, load_report_corpus, synthesise_dynamic_corpus
from amp.ml.model_store import ModelBundle, save_bundle
from amp.ml.schema import DYNAMIC_FEATURES

DEFAULT_OUTPUT = Path("models/dynamic_behaviour.joblib")
MIN_REAL_SAMPLES = 40


def train(
    vectors: list[list[float]],
    labels: list[int],
    output: Path,
    *,
    synthetic: bool,
    source: str,
    random_state: int = 42,
    feature_names: tuple[str, ...] = DYNAMIC_FEATURES,
    drop_ratio_features: bool = False,
    max_depth: int = 3,
) -> dict[str, Any]:
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
    from sklearn.model_selection import cross_val_score, train_test_split

    if len(set(labels)) < 2:
        raise SystemExit("Can ca mau lanh tinh (0) va mau doc hai (1) de huan luyen.")

    if drop_ratio_features:
        # Cac dac trung ``api_ratio_*`` la ty le loi goi theo nhom chuc nang, va
        # chung lech manh giua hai sandbox: Cuckoo (du lieu huan luyen) hook ten
        # tang Win32, CAPEv2 (luc chay that) hook ten tang Nt*. Do duoc tren 140
        # bao cao CAPE that: api_ratio_file tut tu 0,1384 xuong 0,0259 - tuc la
        # dac trung nang nhat cua mo hinh lai chinh la cai khong on dinh nhat.
        #
        # Viec chon bo chung dua tren TEN dac trung, khong nhin vao du lieu, nen
        # khong gay ro ri sang tap danh gia.
        keep = [i for i, name in enumerate(feature_names)
                if not name.startswith("api_ratio")]
        vectors = [[row[i] for i in keep] for row in vectors]
        feature_names = tuple(feature_names[i] for i in keep)

    # Chia ba phan nhu ben mo hinh tinh: hoc / hieu chinh / danh gia.
    x_rest, x_test, y_rest, y_test = train_test_split(
        vectors, labels, test_size=0.2, random_state=random_state, stratify=labels
    )
    x_train, x_calib, y_train, y_calib = train_test_split(
        x_rest, y_rest, test_size=0.25, random_state=random_state, stratify=y_rest
    )
    model = GradientBoostingClassifier(random_state=random_state, max_depth=max_depth)
    model.fit(x_train, y_train)

    raw_probabilities = model.predict_proba(x_test)[:, 1]
    method = choose_calibration(model, x_calib, y_calib, random_state)
    calibrated = calibrate(model, x_calib, y_calib, method=method)
    probabilities = calibrated.predict_proba(x_test)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    report = classification_report(y_test, predictions, output_dict=True, digits=4)
    folds = min(5, min(labels.count(0), labels.count(1)))
    cv_mean = (
        float(cross_val_score(model, vectors, labels, cv=folds).mean())
        if folds >= 2
        else float("nan")
    )

    metadata = {
        "model_type": "GradientBoostingClassifier",
        "stage": "dynamic_behaviour",
        "synthetic": synthetic,
        "calibration": method,
        "source": source,
        "dataset_rows": len(labels),
        "n_features": len(feature_names),
        "max_depth": max_depth,
        "ratio_features_dropped": drop_ratio_features,
        "rows_train": len(y_train),
        "rows_calibration": len(y_calib),
        "rows_test": len(y_test),
        "ece_before_calibration": float(
            expected_calibration_error(y_test, raw_probabilities)
        ),
        "ece_after_calibration": float(expected_calibration_error(y_test, probabilities)),
        "recommended_thresholds": [
            {
                "target_fpr": c.target_fpr,
                "threshold": round(c.threshold, 4),
                "actual_fpr": round(c.actual_fpr, 5),
                "recall": round(c.recall, 4),
                "precision": round(c.precision, 4),
            }
            for c in (threshold_at_fpr(y_test, probabilities, f) for f in DEFAULT_TARGET_FPRS)
        ],
        "trained_on": date.today().isoformat(),
        "accuracy": float(report["accuracy"]),
        "precision_malware": float(report["1"]["precision"]),
        "recall_malware": float(report["1"]["recall"]),
        "f1_malware": float(report["1"]["f1-score"]),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "cv_mean_accuracy": cv_mean,
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "top_features": [
            {"name": name, "importance": float(value)}
            for name, value in sorted(
                zip(feature_names, model.feature_importances_),
                key=lambda pair: -pair[1],
            )[:15]
        ],
    }
    save_bundle(
        ModelBundle(model=calibrated, feature_names=feature_names, metadata=metadata),
        output,
    )
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Huan luyen mo hinh ML dong (hanh vi)")
    parser.add_argument("--reports-dir", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--malbehavd", type=Path, metavar="CSV",
                        help="huan luyen tren tap MalBehavD-V1 (du lieu Cuckoo THAT)")
    parser.add_argument("--top-apis", type=int, default=150,
                        help="so API pho bien nhat dua vao lam dac trung")
    parser.add_argument("--bootstrap", type=int, metavar="N",
                        help="sinh N mau mo phong - CHI de chay thu, khong dung bao cao")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--drop-ratio-features", action="store_true",
                        help="bo nhom dac trung api_ratio_* - chung lech manh giua "
                             "Cuckoo va CAPE (xem docs/04)")
    parser.add_argument("--max-depth", type=int, default=3,
                        help="do sau cay cua GradientBoosting")
    args = parser.parse_args(argv)

    if args.malbehavd:
        vectors, labels, feature_names = load_malbehavd(args.malbehavd, args.top_apis)
        metadata = train(
            vectors, labels, args.output,
            synthetic=False, source=f"MalBehavD-V1 ({args.malbehavd.name})",
            random_state=args.random_state, feature_names=feature_names,
            drop_ratio_features=args.drop_ratio_features, max_depth=args.max_depth,
        )
    elif args.reports_dir and args.labels:
        vectors, labels = load_report_corpus(args.reports_dir, args.labels)
        if len(labels) < MIN_REAL_SAMPLES:
            print(
                f"CANH BAO: chi co {len(labels)} bao cao - ket qua se khong dang tin. "
                f"Nen co it nhat {MIN_REAL_SAMPLES} mau moi lop."
            )
        metadata = train(
            vectors, labels, args.output,
            synthetic=False, source=str(args.reports_dir),
            drop_ratio_features=args.drop_ratio_features, max_depth=args.max_depth,
            random_state=args.random_state,
        )
    elif args.bootstrap:
        vectors, labels = synthesise_dynamic_corpus(args.bootstrap, seed=args.random_state)
        metadata = train(
            vectors, labels, args.output,
            synthetic=True, source="synthetic-bootstrap",
            random_state=args.random_state,
        )
        print(
            "LUU Y: mo hinh nay huan luyen tren DU LIEU MO PHONG. Chi dung de "
            "chay thu pipeline; moi ket luan trong bao cao phai dua tren mo "
            "hinh huan luyen lai bang bao cao sandbox that.\n"
        )
    else:
        parser.error(
            "Can mot trong: --malbehavd CSV | --reports-dir + --labels | --bootstrap N"
        )

    print(json.dumps(metadata, indent=2, ensure_ascii=False))
    print(f"\nDa luu mo hinh vao: {args.output}\n")
    if metadata.get("recommended_thresholds"):
        print("Nguong de nghi (chon theo muc bao dong gia chap nhan duoc):")
        print(f"  {'FPR muc tieu':>14} {'nguong':>8} {'FPR that':>10} {'bat duoc':>10}")
        for row in metadata["recommended_thresholds"]:
            print(
                f"  {row['target_fpr']:>13.1%} {row['threshold']:>8.3f} "
                f"{row['actual_fpr']:>10.2%} {row['recall']:>10.2%}"
            )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
