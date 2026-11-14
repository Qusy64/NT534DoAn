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


# ---------------- ML phu quyet khi rat chac mau sach ----------------
#
# Do tren du lieu that: ba cong cu Microsoft Sysinternals bi bo luat chan oan
# (ADExplorer64, AccessEnum, Autologon64) deu duoc mo hinh dong cham p <= 0,058.
# Cho ML ha CHAN xuong CANH BAO khi no rat chac mau sach thi cuu duoc ca ba,
# va chi 4/140 mau ma doc bi ha cap - van con canh bao, khong phai cho qua.

#: Bao cao co nhieu signature muc 3 -> bo luat ket luan doc hai, nhung KHONG
#: co ho ma doc hay C2, tuc la khong co bang chung cung.
NOISY_REPORT = SandboxReport(
    "cape", 1, score=8.0,
    signatures=({"name": "procmem_yara", "severity": 3},
                {"name": "pe_tls_callbacks", "severity": 2},
                {"name": "contains_pe_overlay", "severity": 2},
                {"name": "dllload_suspicious_directory", "severity": 2}),
)


def _cards(engine, report, p_dynamic: float):
    """Bo the diem nhu pipeline that tao ra: ML tinh + ML dong + luat."""
    return [
        engine.score_static(ARTIFACT),
        ScoreCard(stage=Stage.ML_DYNAMIC, probability=p_dynamic,
                  label="clean" if p_dynamic < 0.45 else "suspicious"),
        RuleBasedEngine().score_dynamic(report),
    ]


def test_ml_veto_downgrades_block_to_warn() -> None:
    engine = make_engine(0.0, 0.03, veto_threshold=0.10)
    verdict = engine.decide([], _cards(engine, NOISY_REPORT, 0.03))
    assert verdict.decision is Decision.WARN
    assert "phu quyet" in verdict.summary.lower()


def test_ml_veto_never_downgrades_all_the_way_to_allow() -> None:
    engine = make_engine(0.0, 0.001, veto_threshold=0.10)
    assert engine.decide([], _cards(engine, NOISY_REPORT, 0.001)).decision is Decision.WARN


def test_ml_veto_does_not_apply_above_threshold() -> None:
    engine = make_engine(0.0, 0.50, veto_threshold=0.10)
    assert engine.decide([], _cards(engine, NOISY_REPORT, 0.50)).decision is Decision.BLOCK


def test_ml_veto_is_off_by_default() -> None:
    engine = make_engine(0.0, 0.001)
    assert engine.decide([], _cards(engine, NOISY_REPORT, 0.001)).decision is Decision.BLOCK


def test_hard_evidence_beats_ml_veto() -> None:
    """CAPE goi dung ten ho ma doc / trich duoc C2 thi khong duoc phu quyet."""
    engine = make_engine(0.0, 0.01, veto_threshold=0.10)
    report = SandboxReport("cape", 1, score=8.0,
                           signatures=({"name": "procmem_yara", "severity": 3},),
                           c2_indicators=("185.11.61.125:28978",))
    assert engine.decide([], _cards(engine, report, 0.01)).decision is Decision.BLOCK


def test_veto_needs_a_real_dynamic_score() -> None:
    """Bao cao rong -> mo hinh dong khong chay duoc -> KHONG duoc phu quyet."""
    engine = make_engine(0.0, 0.0, veto_threshold=0.10)
    cards = [
        engine.score_static(ARTIFACT),
        ScoreCard(stage=Stage.ML_DYNAMIC, probability=0.0, label="unavailable", enabled=False),
        RuleBasedEngine().score_dynamic(NOISY_REPORT),
    ]
    assert engine.decide([], cards).decision is Decision.BLOCK
