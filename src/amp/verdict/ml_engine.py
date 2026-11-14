"""Bo quyet dinh co ML - phien ban "do an mon hoc" (AMP_ML_ENABLED=1).

Ba tang:

1. **ML tinh**  - cham diem PE header ngay tai gateway (~10ms). Neu rat chac
   chan la ma doc thi co the chan luon, khoi ton 3 phut detonate.
2. **ML dong**  - cham diem tu bao cao CAPEv2, thay cho luat ``severity > 2``.
3. **Hop nhat** - gop threat intel + hai diem tren thanh mot ket luan kem do
   tin cay va danh sach ly do de hien cho nguoi dung.

Moi tang deu co the vang mat (chua huan luyen, thieu thu vien): khi do engine
tu dong muon ket qua cua ``RuleBasedEngine`` cho tang do.
"""

from __future__ import annotations

from typing import Sequence

from amp.config import Settings
from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, ScoreCard, Stage
from amp.verdict.base import FinalVerdict
from amp.verdict.rules import RuleBasedEngine

STATIC_WEIGHT = 0.35
DYNAMIC_WEIGHT = 0.65


class MLVerdictEngine:
    """Hop nhat diem cua hai mo hinh voi bo luat lam luoi an toan."""

    name = "ml"
    uses_ml = True

    def __init__(self, settings: Settings, static=None, dynamic=None) -> None:
        self._settings = settings
        self._rules = RuleBasedEngine()
        if static is None or dynamic is None:
            from amp.ml.predict import DynamicPredictor, StaticPredictor

            static = static or StaticPredictor(settings.ml.static_model_path)
            dynamic = dynamic or DynamicPredictor(settings.ml.dynamic_model_path)
        self._static = static
        self._dynamic = dynamic

    # ------------------------------------------------------------------ tang 1
    def score_static(self, artifact: FileArtifact) -> ScoreCard:
        return self._static.predict(
            artifact,
            block_threshold=self._settings.ml.block_threshold,
            warn_threshold=self._settings.ml.warn_threshold,
        )

    def should_skip_sandbox(self, static_card: ScoreCard) -> bool:
        """Duong tat: chi bo qua sandbox khi mo hinh tinh cuc ky chac chan."""
        ml = self._settings.ml
        return (
            ml.static_fastpath
            and static_card.enabled
            and static_card.probability >= ml.static_fastpath_threshold
        )

    # ------------------------------------------------------------------ tang 2
    def score_dynamic(self, report: SandboxReport) -> ScoreCard:
        card = self._dynamic.predict(
            report,
            block_threshold=self._settings.ml.block_threshold,
            warn_threshold=self._settings.ml.warn_threshold,
        )
        if card.enabled:
            return card
        # Chua co mo hinh dong -> quay ve bo luat, van co ket qua dung nghia.
        fallback = self._rules.score_dynamic(report)
        return ScoreCard(
            stage=Stage.RULES,
            probability=fallback.probability,
            label=fallback.label,
            reasons=("(ML dong chua san sang, dung bo luat thay the)",) + fallback.reasons,
        )

    def score_report(self, report: SandboxReport) -> tuple[ScoreCard, ...]:
        """The ML + the luat: the luat dong vai tro luoi an toan o tang hop nhat."""
        ml_card = self.score_dynamic(report)
        rules_card = self._rules.score_dynamic(report)
        if ml_card.stage is Stage.RULES:
            return (ml_card,)          # ML dong vang mat, da la the luat roi
        return (ml_card, rules_card)

    # ------------------------------------------------------------------ tang 3
    def decide(
        self,
        intel: Sequence[IntelVerdict],
        cards: Sequence[ScoreCard],
    ) -> FinalVerdict:
        for verdict in intel:
            if verdict.hit:
                return FinalVerdict(
                    decision=Decision.BLOCK,
                    confidence=1.0,
                    summary=f"Trung threat intelligence ({verdict.source}).",
                    deciding_stage=Stage.THREAT_INTEL,
                )

        static_card = _find(cards, Stage.ML_STATIC)
        dynamic_card = _find(cards, Stage.ML_DYNAMIC)
        rules_card = _find(cards, Stage.RULES)

        weighted: list[tuple[float, float, ScoreCard]] = []
        if static_card is not None:
            weighted.append((STATIC_WEIGHT, static_card.probability, static_card))
        if dynamic_card is not None:
            weighted.append((DYNAMIC_WEIGHT, dynamic_card.probability, dynamic_card))

        if weighted:
            total_weight = sum(weight for weight, _, _ in weighted)
            probability = sum(weight * value for weight, value, _ in weighted) / total_weight
            deciding = max(weighted, key=lambda item: item[0] * item[1])[2].stage
        elif rules_card is not None:
            probability = rules_card.probability
            deciding = Stage.RULES
        else:
            return FinalVerdict(Decision.ALLOW, 0.0, "Khong co bang chung nao.", Stage.FUSION)

        ml = self._settings.ml

        # Luoi an toan: bo luat ket luan doc hai thi chan, bat ke mo hinh noi gi.
        if rules_card is not None and rules_card.label == "malicious":
            veto = _ml_vetoes(dynamic_card, rules_card, ml.veto_threshold)
            if veto is None:
                return FinalVerdict(
                    decision=Decision.BLOCK,
                    confidence=max(probability, 0.9),
                    summary="Bo luat phat hien bang chung cung (ho ma doc / C2).",
                    deciding_stage=Stage.RULES,
                )
            return FinalVerdict(
                decision=Decision.WARN,
                confidence=probability,
                summary=veto,
                deciding_stage=Stage.ML_DYNAMIC,
            )

        if probability >= ml.block_threshold:
            return FinalVerdict(
                Decision.BLOCK, probability,
                f"Diem hop nhat {probability:.1%} >= nguong chan {ml.block_threshold:.0%}.",
                Stage.FUSION if len(weighted) > 1 else deciding,
            )
        if probability >= ml.warn_threshold:
            return FinalVerdict(
                Decision.WARN, probability,
                f"Diem hop nhat {probability:.1%} nam trong vung canh bao.",
                Stage.FUSION if len(weighted) > 1 else deciding,
            )
        return FinalVerdict(
            Decision.ALLOW, probability,
            f"Diem hop nhat {probability:.1%} duoi nguong canh bao.",
            Stage.FUSION if len(weighted) > 1 else deciding,
        )


#: Dau hieu cho thay bo luat co bang chung CUNG, khong chi la suy doan tu
#: signature. Khi CAPE goi dung ten ho ma doc hoac boc tach duoc dia chi C2 tu
#: bo nho thi mo hinh khong duoc phep phu quyet.
HARD_EVIDENCE_MARKERS = ("ho ma doc", "c2")


def _ml_vetoes(
    dynamic_card: ScoreCard | None, rules_card: ScoreCard, threshold: float
) -> str | None:
    """Mo hinh dong co duoc ha CHAN xuong CANH BAO khong? Tra ve ly do, hoac None.

    Chi phu quyet khi ca ba dieu kien cung dung:
      1. Tinh nang duoc bat (``AMP_ML_VETO_THRESHOLD`` > 0),
      2. Mo hinh dong THUC SU chay duoc va rat chac mau sach,
      3. Bo luat khong co bang chung cung.

    Dieu kien 2 quan trong: bao cao rong cung cho xac suat thap, nhung do la vi
    sandbox khong quan sat duoc gi chu khong phai vi mau sach.
    """
    if threshold <= 0.0:
        return None
    if dynamic_card is None or not dynamic_card.enabled:
        return None
    if dynamic_card.probability >= threshold:
        return None
    reasons = " ".join(rules_card.reasons).lower()
    if any(marker in reasons for marker in HARD_EVIDENCE_MARKERS):
        return None
    return (
        f"ML phu quyet: mo hinh dong cham {dynamic_card.probability:.1%} "
        f"(duoi nguong {threshold:.0%}) va bo luat khong co bang chung cung, "
        "nen ha tu CHAN xuong CANH BAO."
    )


def _find(cards: Sequence[ScoreCard], stage: Stage) -> ScoreCard | None:
    for card in cards:
        if card.stage is stage and card.enabled:
            return card
    return None
