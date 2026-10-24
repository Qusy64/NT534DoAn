"""Kiem thu luu/nap mo hinh - chong lech schema giua huan luyen va luc chay."""

from __future__ import annotations

from pathlib import Path

import pytest

sklearn = pytest.importorskip("sklearn")

from sklearn.dummy import DummyClassifier  # noqa: E402

from amp.ml.model_store import ModelBundle, ModelLoadError, load_bundle, save_bundle  # noqa: E402

pytestmark = pytest.mark.ml


def make_bundle(features=("a", "b")) -> ModelBundle:
    model = DummyClassifier(strategy="prior").fit([[0, 0], [1, 1]], [0, 1])
    return ModelBundle(model=model, feature_names=tuple(features), metadata={"k": "v"})


def test_round_trip(tmp_path: Path) -> None:
    path = save_bundle(make_bundle(), tmp_path / "m.joblib")
    loaded = load_bundle(path, ("a", "b"))
    assert loaded.feature_names == ("a", "b")
    assert loaded.metadata["k"] == "v"


def test_predict_proba_returns_class_one(tmp_path: Path) -> None:
    path = save_bundle(make_bundle(), tmp_path / "m.joblib")
    probability = load_bundle(path).predict_proba([0.0, 0.0])
    assert 0.0 <= probability <= 1.0


def test_missing_file_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(ModelLoadError, match="Khong tim thay"):
        load_bundle(tmp_path / "khong-co.joblib")


def test_schema_drift_is_refused(tmp_path: Path) -> None:
    path = save_bundle(make_bundle(("a", "b")), tmp_path / "m.joblib")
    with pytest.raises(ModelLoadError, match="dac trung"):
        load_bundle(path, ("a", "b", "c"))


def test_corrupt_file_raises(tmp_path: Path) -> None:
    broken = tmp_path / "broken.joblib"
    broken.write_bytes(b"day khong phai joblib")
    with pytest.raises(ModelLoadError):
        load_bundle(broken)
