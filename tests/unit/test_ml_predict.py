"""Kiem thu bo suy luan voi chinh cac file model duoc giao kem repo."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("sklearn")

from amp.ml.predict import DynamicPredictor, StaticPredictor  # noqa: E402
from amp.models import FileArtifact, SandboxReport, Stage  # noqa: E402
from amp.sandbox.cuckoo_legacy import normalise_cuckoo_report  # noqa: E402
from tests.fixtures.minipe import build_mini_pe  # noqa: E402

pytestmark = pytest.mark.ml

REPO = Path(__file__).resolve().parents[2]
STATIC_MODEL = REPO / "models" / "static_pe.joblib"
DYNAMIC_MODEL = REPO / "models" / "dynamic_behaviour.joblib"
FIXTURE = REPO / "tests" / "fixtures" / "cuckoo_report_trojan.json"


def artifact_for(path: Path) -> FileArtifact:
    return FileArtifact(
        path=str(path), filename=path.name, size=path.stat().st_size, sha256="a" * 64
    )


@pytest.mark.skipif(not STATIC_MODEL.is_file(), reason="chua huan luyen mo hinh tinh")
def test_static_predictor_scores_a_real_pe(tmp_path: Path) -> None:
    sample = tmp_path / "mini.exe"
    sample.write_bytes(build_mini_pe())
    card = StaticPredictor(STATIC_MODEL).predict(artifact_for(sample))
    assert card.enabled is True
    assert card.stage is Stage.ML_STATIC
    assert 0.0 <= card.probability <= 1.0
    assert "xac suat ma doc" in card.reasons[0]


@pytest.mark.skipif(not STATIC_MODEL.is_file(), reason="chua huan luyen mo hinh tinh")
def test_static_predictor_flags_odd_sections(tmp_path: Path) -> None:
    sample = tmp_path / "packed.exe"
    sample.write_bytes(build_mini_pe(sections=((".text", bytes(range(256)) * 8), ("UPX1", b"\xff" * 512))))
    card = StaticPredictor(STATIC_MODEL).predict(artifact_for(sample))
    assert any("section ten khong chuan" in reason for reason in card.reasons)


@pytest.mark.skipif(not STATIC_MODEL.is_file(), reason="chua huan luyen mo hinh tinh")
def test_static_predictor_skips_non_pe(tmp_path: Path) -> None:
    sample = tmp_path / "a.txt"
    sample.write_text("khong phai PE")
    card = StaticPredictor(STATIC_MODEL).predict(artifact_for(sample))
    assert card.enabled is False
    assert card.label == "not_applicable"


def test_static_predictor_without_model_is_disabled(tmp_path: Path) -> None:
    predictor = StaticPredictor(tmp_path / "khong-co.joblib")
    assert predictor.available is False
    sample = tmp_path / "x.exe"
    sample.write_bytes(build_mini_pe())
    card = predictor.predict(artifact_for(sample))
    assert card.enabled is False
    assert "chua san sang" in card.reasons[0]


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_predictor_scores_the_real_trojan_report() -> None:
    report = normalise_cuckoo_report(2, json.loads(FIXTURE.read_text()))
    card = DynamicPredictor(DYNAMIC_MODEL).predict(report)
    assert card.enabled is True
    assert card.stage is Stage.ML_DYNAMIC
    assert any("tiem ma" in reason for reason in card.reasons)


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_predictor_warns_when_model_is_synthetic() -> None:
    predictor = DynamicPredictor(DYNAMIC_MODEL)
    card = predictor.predict(SandboxReport("cape", 1))
    if predictor.metadata.get("synthetic"):
        assert any("mo phong" in reason for reason in card.reasons)


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_predictor_separates_clean_from_malicious() -> None:
    predictor = DynamicPredictor(DYNAMIC_MODEL)
    malicious = normalise_cuckoo_report(2, json.loads(FIXTURE.read_text()))
    clean = SandboxReport("cape", 3, score=0.0)
    assert predictor.predict(malicious).probability > predictor.predict(clean).probability


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_predictor_refuses_a_report_without_api_calls() -> None:
    """Hoi quy: bao cao rong tung duoc cham diem CAO HON ca mot trojan that.

    Vector toan 0 la vung mo hinh chua bao gio thay luc huan luyen; ngoai suy
    o do cho ra con so vo nghia. Dung cach la tu choi cham diem.
    """
    card = DynamicPredictor(DYNAMIC_MODEL).predict(SandboxReport("cape", 1))
    assert card.enabled is False
    assert card.label == "not_applicable"


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_model_uses_scale_invariant_features() -> None:
    """Dac trung phai bat bien theo do dai bao cao.

    Tap huan luyen cat o 175 loi goi API, bao cao CAPE that co hang chuc
    nghin. Neu mo hinh hoc tren so dem tho thi hai ben lech thang hoan toan.
    """
    from amp.ml.model_store import load_bundle

    names = load_bundle(DYNAMIC_MODEL).feature_names
    assert "n_api_calls" not in names
    assert "n_api_distinct" not in names
    assert all(
        name.startswith(("api_ratio_", "has_api:", "has_"))
        for name in names
    ), [n for n in names if not n.startswith(("api_ratio_", "has_api:", "has_"))][:5]


@pytest.mark.skipif(not DYNAMIC_MODEL.is_file(), reason="chua huan luyen mo hinh dong")
def test_dynamic_model_was_trained_on_real_data() -> None:
    """Mo hinh di kem repo phai la mo hinh huan luyen tren du lieu THAT."""
    from amp.ml.model_store import load_bundle

    metadata = load_bundle(DYNAMIC_MODEL).metadata
    assert metadata["synthetic"] is False
    assert "MalBehavD" in metadata["source"]
    assert metadata["dataset_rows"] >= 2000
