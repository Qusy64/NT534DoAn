"""Kiem thu bo quyet dinh co ML va - quan trong nhat - cai cong tac bat/tat.

Hai dieu phai dung tuyet doi:

* Khi ``AMP_ML_ENABLED=0``, goi ``amp.ml`` **khong duoc import** (ban thuc hanh
  phai chay duoc tren may khong cai scikit-learn).
* Khi mot mo hinh vang mat, he thong khong sap ma tu dong lui ve bo luat.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from amp.config import MLConfig, Settings
from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, ScoreCard, Stage
from amp.verdict.factory import build_verdict_engine
from amp.verdict.ml_engine import MLVerdictEngine
from amp.verdict.rules import RuleBasedEngine

ARTIFACT = FileArtifact(path="/tmp/x.exe", filename="x.exe", size=10, sha256="a" * 64)


class FakePredictor:
    """Mo hinh gia: tra ve dung xac suat ta muon, khong can file joblib."""

    def __init__(self, stage: Stage, probability: float | None) -> None:
        self.stage = stage
        self._probability = probability

    @property
    def available(self) -> bool:
        return self._probability is not None

    @property
    def metadata(self) -> dict:
        return {}

    def predict(self, _subject, *, block_threshold=0.8, warn_threshold=0.45) -> ScoreCard:
        if self._probability is None:
            return ScoreCard(
                stage=self.stage, probability=0.0, label="unavailable",
                reasons=("mo hinh chua co",), enabled=False,
            )
        label = (
            "malicious" if self._probability >= block_threshold
            else "suspicious" if self._probability >= warn_threshold
            else "clean"
        )
        return ScoreCard(stage=self.stage, probability=self._probability, label=label)


def make_engine(p_static: float | None, p_dynamic: float | None, **ml_kwargs) -> MLVerdictEngine:
    settings = Settings(ml=MLConfig(enabled=True, **ml_kwargs))
    return MLVerdictEngine(
        settings,
        static=FakePredictor(Stage.ML_STATIC, p_static),
        dynamic=FakePredictor(Stage.ML_DYNAMIC, p_dynamic),
    )


# --------------------------------------------------------------- cong tac ON/OFF
def test_factory_returns_rules_when_ml_disabled() -> None:
    engine = build_verdict_engine(Settings.from_env({"AMP_ML_ENABLED": "0"}))
    assert isinstance(engine, RuleBasedEngine)
    assert engine.uses_ml is False


def test_factory_returns_ml_engine_when_enabled() -> None:
    engine = build_verdict_engine(Settings.from_env({"AMP_ML_ENABLED": "1"}))
    assert engine.uses_ml is True


def test_ml_package_is_not_imported_when_disabled() -> None:
    """Chay trong tien trinh rieng de kiem tra that su, khong bi anh huong cache."""
    code = (
        "import sys;"
        "from amp.config import Settings;"
        "from amp.verdict.factory import build_verdict_engine;"
        "e = build_verdict_engine(Settings.from_env({'AMP_ML_ENABLED': '0'}));"
        "print('amp.ml' in sys.modules)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True, check=True,
        env={"PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src"), "PATH": "/usr/bin:/bin"},
    )
    assert result.stdout.strip() == "False"


# ----------------------------------------------------------------- hop nhat diem
def test_fusion_weights_dynamic_more_than_static() -> None:
    engine = make_engine(1.0, 0.0)
    cards = [engine.score_static(ARTIFACT), engine.score_dynamic(SandboxReport("cape", 1))]
    verdict = engine.decide([], cards)
    assert verdict.confidence == pytest.approx(0.35)
    assert verdict.decision is Decision.ALLOW


def test_fusion_blocks_when_both_models_agree() -> None:
    engine = make_engine(0.95, 0.95)
    cards = [engine.score_static(ARTIFACT), engine.score_dynamic(SandboxReport("cape", 1))]
    verdict = engine.decide([], cards)
    assert verdict.decision is Decision.BLOCK
    assert verdict.deciding_stage is Stage.FUSION


def test_fusion_warns_in_grey_zone() -> None:
    engine = make_engine(0.5, 0.5)
    cards = [engine.score_static(ARTIFACT), engine.score_dynamic(SandboxReport("cape", 1))]
    assert engine.decide([], cards).decision is Decision.WARN


def test_intel_hit_still_wins_over_models() -> None:
    engine = make_engine(0.0, 0.0)
    verdict = engine.decide([IntelVerdict(source="MISP", hit=True)], [])
    assert verdict.decision is Decision.BLOCK
    assert verdict.deciding_stage is Stage.THREAT_INTEL


def test_rule_based_hard_evidence_overrides_low_ml_score() -> None:
    """CAPE boc tach duoc C2 -> chan, du mo hinh cham diem thap."""
    engine = make_engine(0.0, 0.0)
    report = SandboxReport("cape", 1, c2_indicators=("185.11.61.125:28978",))
    cards = [
        engine.score_static(ARTIFACT),
        engine.score_dynamic(report),
        RuleBasedEngine().score_dynamic(report),
    ]
    verdict = engine.decide([], cards)
    assert verdict.decision is Decision.BLOCK
    assert verdict.deciding_stage is Stage.RULES


# ---------------------------------------------------------------- duong tat tinh
def test_fastpath_skips_sandbox_when_very_confident() -> None:
    engine = make_engine(0.99, 0.0, static_fastpath=True, static_fastpath_threshold=0.95)
    assert engine.should_skip_sandbox(engine.score_static(ARTIFACT)) is True


def test_fastpath_not_used_below_threshold() -> None:
    engine = make_engine(0.90, 0.0, static_fastpath=True, static_fastpath_threshold=0.95)
    assert engine.should_skip_sandbox(engine.score_static(ARTIFACT)) is False


def test_fastpath_can_be_turned_off() -> None:
    engine = make_engine(0.99, 0.0, static_fastpath=False)
    assert engine.should_skip_sandbox(engine.score_static(ARTIFACT)) is False


# ------------------------------------------------------------ xuong cap mem deo
def test_missing_static_model_disables_only_that_stage() -> None:
    engine = make_engine(None, 0.9)
    static_card = engine.score_static(ARTIFACT)
    assert static_card.enabled is False
    verdict = engine.decide([], [static_card, engine.score_dynamic(SandboxReport("cape", 1))])
    assert verdict.confidence == pytest.approx(0.9)
    assert verdict.decision is Decision.BLOCK


def test_missing_dynamic_model_falls_back_to_rules() -> None:
    engine = make_engine(0.1, None)
    report = SandboxReport("cape", 1, signatures=({"name": "x", "severity": 3},))
    card = engine.score_dynamic(report)
    assert card.stage is Stage.RULES
    assert card.label == "malicious"
    assert card.reasons[0].startswith("(ML dong chua san sang")


def test_no_evidence_at_all_allows() -> None:
    engine = make_engine(None, None)
    assert engine.decide([], []).decision is Decision.ALLOW
