"""Kiem thu hai script huan luyen - chay that tren tap du lieu nho."""

from __future__ import annotations

import csv
import random
from pathlib import Path

import pytest

pytest.importorskip("sklearn")
pytest.importorskip("pandas")

from amp.ml import train_dynamic, train_static  # noqa: E402
from amp.ml.dataset import synthesise_dynamic_corpus  # noqa: E402
from amp.ml.model_store import load_bundle  # noqa: E402
from amp.ml.schema import DYNAMIC_FEATURES, STATIC_FEATURES  # noqa: E402

pytestmark = pytest.mark.ml


def tiny_clamp_csv(path: Path, rows: int = 160) -> Path:
    """Tap PE gia lap co cau truc dung nhu ClaMP de chay thu bo huan luyen."""
    rng = random.Random(0)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(list(STATIC_FEATURES) + ["class"])
        for index in range(rows):
            label = index % 2
            offset = 40 if label else 0
            writer.writerow(
                [round(rng.gauss(50 + offset, 18), 4) for _ in STATIC_FEATURES] + [label]
            )
    return path


def test_static_trainer_produces_a_usable_model(tmp_path: Path) -> None:
    dataset = tiny_clamp_csv(tmp_path / "tiny.csv")
    output = tmp_path / "static.joblib"
    metadata = train_static.train(dataset, output, n_estimators=25)

    assert output.is_file()
    assert metadata["n_features"] == len(STATIC_FEATURES)
    assert metadata["dataset_rows"] == 160
    assert 0.0 <= metadata["accuracy"] <= 1.0
    assert len(metadata["top_features"]) == 15

    bundle = load_bundle(output, STATIC_FEATURES)
    assert 0.0 <= bundle.predict_proba([1.0] * len(STATIC_FEATURES)) <= 1.0


def test_static_trainer_refuses_a_dataset_missing_columns(tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b,class\n1,2,0\n3,4,1\n")
    with pytest.raises(SystemExit, match="thieu cac cot"):
        train_static.train(bad, tmp_path / "x.joblib")


def test_static_trainer_refuses_a_dataset_without_labels(tmp_path: Path) -> None:
    dataset = tiny_clamp_csv(tmp_path / "t.csv")
    import pandas as pd

    frame = pd.read_csv(dataset).drop(columns=["class"])
    frame.to_csv(dataset, index=False)
    with pytest.raises(SystemExit, match="cot nhan"):
        train_static.train(dataset, tmp_path / "x.joblib")


def test_dynamic_trainer_marks_synthetic_models(tmp_path: Path) -> None:
    vectors, labels = synthesise_dynamic_corpus(300, seed=5)
    output = tmp_path / "dyn.joblib"
    metadata = train_dynamic.train(
        vectors, labels, output, synthetic=True, source="test"
    )
    assert metadata["synthetic"] is True
    assert metadata["n_features"] == len(DYNAMIC_FEATURES)
    assert load_bundle(output, DYNAMIC_FEATURES).metadata["synthetic"] is True


def test_dynamic_trainer_needs_both_classes(tmp_path: Path) -> None:
    vectors = [[0.0] * len(DYNAMIC_FEATURES) for _ in range(10)]
    with pytest.raises(SystemExit, match="lanh tinh"):
        train_dynamic.train(vectors, [1] * 10, tmp_path / "x.joblib",
                            synthetic=True, source="test")


def test_dynamic_cli_requires_a_data_source(capsys) -> None:
    with pytest.raises(SystemExit):
        train_dynamic.main([])


# ---- Bo dac trung ty le (lech mien Cuckoo -> CAPE) ----
#
# api_ratio_file tut tu 0,1384 luc huan luyen (Cuckoo) xuong 0,0259 luc chay
# that (CAPE) vi hai sandbox hook tap API khac nhau. Do tren 140 bao cao CAPE:
# bo nhom dac trung nay va dung cay sau hon cho ROC-AUC 0,9929 -> 0,9952, va
# bien an toan voi mau lanh tinh tot gap doi (0,058 -> 0,029).

def test_drop_ratio_features_removes_them_from_the_model(tmp_path: Path) -> None:
    vectors, labels = synthesise_dynamic_corpus(300, seed=5)
    output = tmp_path / "dyn.joblib"
    metadata = train_dynamic.train(vectors, labels, output, synthetic=True,
                                   source="test", drop_ratio_features=True)
    kept = load_bundle(output).feature_names
    assert not any(n.startswith("api_ratio") for n in kept)
    assert len(kept) < len(DYNAMIC_FEATURES)
    assert metadata["n_features"] == len(kept)


def test_ratio_features_are_kept_by_default(tmp_path: Path) -> None:
    vectors, labels = synthesise_dynamic_corpus(300, seed=5)
    output = tmp_path / "dyn.joblib"
    train_dynamic.train(vectors, labels, output, synthetic=True, source="test")
    assert any(n.startswith("api_ratio") for n in load_bundle(output).feature_names)


def test_max_depth_reaches_the_estimator(tmp_path: Path) -> None:
    vectors, labels = synthesise_dynamic_corpus(300, seed=5)
    output = tmp_path / "dyn.joblib"
    metadata = train_dynamic.train(vectors, labels, output, synthetic=True,
                                   source="test", max_depth=5)
    assert metadata["max_depth"] == 5
