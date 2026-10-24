"""Huan luyen mo hinh ML tang 1 (dac trung tinh PE) tren tap ClaMP.

Chay:
    python -m amp.ml.train_static --dataset data/raw/ClaMP_Integrated-5184.csv \
                                  --output models/static_pe.joblib

Tap ClaMP (Kumar et al.) co 5.210 mau PE da gan nhan (0 = lanh tinh, 1 = ma doc).
Ba cot bi loai bo co y - xem ``amp/ml/schema.py``.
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
    reliability_table,
    threshold_at_fpr,
)
from amp.ml.model_store import ModelBundle, save_bundle
from amp.ml.schema import STATIC_FEATURES

DEFAULT_DATASET = Path("data/raw/ClaMP_Integrated-5184.csv")
DEFAULT_OUTPUT = Path("models/static_pe.joblib")
LABEL_COLUMN = "class"


def train(
    dataset: Path,
    output: Path,
    *,
    n_estimators: int = 300,
    test_size: float = 0.2,
    random_state: int = 42,
    calibration: str = "auto",
) -> dict[str, Any]:
    """Huan luyen, hieu chinh xac suat, roi suy nguong tu muc FPR muc tieu.

    Du lieu duoc chia lam BA phan chu khong phai hai:
    train (de hoc) / calib (de hieu chinh xac suat) / test (de danh gia).
    Hieu chinh tren chinh tap test se cho con so dep gia tao.
    """
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        roc_auc_score,
    )
    from sklearn.model_selection import cross_val_score, train_test_split

    frame = pd.read_csv(dataset)
    missing = [name for name in STATIC_FEATURES if name not in frame.columns]
    if missing:
        raise SystemExit(f"Tap du lieu thieu cac cot: {missing}")
    if LABEL_COLUMN not in frame.columns:
        raise SystemExit(f"Tap du lieu thieu cot nhan '{LABEL_COLUMN}'")

    features = frame[list(STATIC_FEATURES)].astype(float).values
    labels = frame[LABEL_COLUMN].astype(int).values

    x_rest, x_test, y_rest, y_test = train_test_split(
        features, labels, test_size=test_size, random_state=random_state, stratify=labels
    )
    x_train, x_calib, y_train, y_calib = train_test_split(
        x_rest, y_rest, test_size=0.25, random_state=random_state, stratify=y_rest
    )
    model = RandomForestClassifier(
        n_estimators=n_estimators,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(x_train, y_train)

    raw_probabilities = model.predict_proba(x_test)[:, 1]
    if calibration == "auto":
        calibration = choose_calibration(model, x_calib, y_calib, random_state)
    calibrated = calibrate(model, x_calib, y_calib, method=calibration)
    probabilities = calibrated.predict_proba(x_test)[:, 1]

    predictions = (probabilities >= 0.5).astype(int)
    report = classification_report(y_test, predictions, output_dict=True, digits=4)
    cv_scores = cross_val_score(model, features, labels, cv=5, n_jobs=-1)

    # Nguong suy tu rang buoc nghiep vu ("duoc phep chan nham bao nhieu phan
    # tram file lanh tinh") thay vi dat tay.
    choices = [threshold_at_fpr(y_test, probabilities, fpr) for fpr in DEFAULT_TARGET_FPRS]

    metadata = {
        "model_type": "RandomForestClassifier",
        "stage": "static_pe",
        "dataset": str(dataset),
        "dataset_rows": int(len(frame)),
        "rows_train": int(len(y_train)),
        "rows_calibration": int(len(y_calib)),
        "rows_test": int(len(y_test)),
        "n_features": len(STATIC_FEATURES),
        "trained_on": date.today().isoformat(),
        "accuracy": float(report["accuracy"]),
        "precision_malware": float(report["1"]["precision"]),
        "recall_malware": float(report["1"]["recall"]),
        "f1_malware": float(report["1"]["f1-score"]),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "calibration": calibration,
        "ece_before_calibration": float(expected_calibration_error(y_test, raw_probabilities)),
        "ece_after_calibration": float(expected_calibration_error(y_test, probabilities)),
        "reliability": reliability_table(y_test, probabilities),
        "recommended_thresholds": [
            {
                "target_fpr": c.target_fpr,
                "threshold": round(c.threshold, 4),
                "actual_fpr": round(c.actual_fpr, 5),
                "recall": round(c.recall, 4),
                "precision": round(c.precision, 4),
            }
            for c in choices
        ],
        "cv5_mean_accuracy": float(cv_scores.mean()),
        "cv5_std": float(cv_scores.std()),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "top_features": [
            {"name": name, "importance": float(value)}
            for name, value in sorted(
                zip(STATIC_FEATURES, model.feature_importances_),  # mo hinh goc
                key=lambda pair: -pair[1],
            )[:15]
        ],
    }
    save_bundle(
        ModelBundle(model=calibrated, feature_names=STATIC_FEATURES, metadata=metadata),
        output,
    )
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Huan luyen mo hinh ML tinh (PE header)")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument(
        "--calibration", choices=("auto", "isotonic", "sigmoid"), default="auto",
        help="auto = do ECE tren tap hieu chinh roi chon cai tot hon",
    )
    args = parser.parse_args(argv)

    metadata = train(
        args.dataset,
        args.output,
        n_estimators=args.n_estimators,
        test_size=args.test_size,
        random_state=args.random_state,
        calibration=args.calibration,
    )
    print(json.dumps(metadata, indent=2, ensure_ascii=False))
    print(f"\nDa luu mo hinh vao: {args.output}\n")
    print("Nguong de nghi (chon theo muc bao dong gia chap nhan duoc):")
    print(f"  {'FPR muc tieu':>14} {'nguong':>8} {'FPR that':>10} {'bat duoc':>10}")
    for row in metadata["recommended_thresholds"]:
        print(
            f"  {row['target_fpr']:>13.1%} {row['threshold']:>8.3f} "
            f"{row['actual_fpr']:>10.2%} {row['recall']:>10.2%}"
        )
    one_percent = next(
        (r for r in metadata["recommended_thresholds"] if r["target_fpr"] == 0.01), None
    )
    if one_percent:
        print(
            f"\n  -> Dat AMP_ML_BLOCK_THRESHOLD={one_percent['threshold']:.2f} "
            f"de chan nham khoang {one_percent['actual_fpr']:.1%} file lanh tinh "
            f"va van bat duoc {one_percent['recall']:.1%} ma doc."
        )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
