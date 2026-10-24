"""Huan luyen mo hinh ML tang 2 (hanh vi tu bao cao sandbox).

Hai cach dung:

    # 1) Tren kho bao cao THAT cua phong lab (khuyen nghi cho bao cao do an)
    python -m amp.ml.train_dynamic --reports-dir data/reports \
                                   --labels data/reports/labels.csv

    # 2) Bootstrap bang du lieu mo phong de chay thu pipeline ngay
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

from amp.ml.dataset import load_report_corpus, synthesise_dynamic_corpus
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
) -> dict[str, Any]:
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
    from sklearn.model_selection import cross_val_score, train_test_split

    if len(set(labels)) < 2:
        raise SystemExit("Can ca mau lanh tinh (0) va mau doc hai (1) de huan luyen.")

    x_train, x_test, y_train, y_test = train_test_split(
        vectors, labels, test_size=0.2, random_state=random_state, stratify=labels
    )
    model = GradientBoostingClassifier(random_state=random_state)
    model.fit(x_train, y_train)

    probabilities = model.predict_proba(x_test)[:, 1]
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
        "source": source,
        "dataset_rows": len(labels),
        "n_features": len(DYNAMIC_FEATURES),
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
                zip(DYNAMIC_FEATURES, model.feature_importances_),
                key=lambda pair: -pair[1],
            )[:15]
        ],
    }
    save_bundle(ModelBundle(model=model, feature_names=DYNAMIC_FEATURES, metadata=metadata), output)
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Huan luyen mo hinh ML dong (hanh vi)")
    parser.add_argument("--reports-dir", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--bootstrap", type=int, metavar="N",
                        help="sinh N mau mo phong thay vi doc bao cao that")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args(argv)

    if args.reports_dir and args.labels:
        vectors, labels = load_report_corpus(args.reports_dir, args.labels)
        if len(labels) < MIN_REAL_SAMPLES:
            print(
                f"CANH BAO: chi co {len(labels)} bao cao - ket qua se khong dang tin. "
                f"Nen co it nhat {MIN_REAL_SAMPLES} mau moi lop."
            )
        metadata = train(
            vectors, labels, args.output,
            synthetic=False, source=str(args.reports_dir),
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
        parser.error("Can --reports-dir va --labels, hoac --bootstrap N")

    print(json.dumps(metadata, indent=2, ensure_ascii=False))
    print(f"\nDa luu mo hinh vao: {args.output}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
