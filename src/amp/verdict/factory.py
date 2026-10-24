"""Chon bo quyet dinh theo cong tac ``AMP_ML_ENABLED``.

Day la **diem duy nhat** trong he thong biet den su ton tai cua ML. Khi tat,
goi ``amp.ml`` thuc su khong duoc import - nen ban "do an thuc hanh" chay
duoc ma khong can cai scikit-learn.
"""

from __future__ import annotations

from amp.config import Settings
from amp.verdict.base import VerdictEngine
from amp.verdict.rules import RuleBasedEngine


def build_verdict_engine(settings: Settings) -> VerdictEngine:
    if not settings.ml.enabled:
        return RuleBasedEngine()
    from amp.verdict.ml_engine import MLVerdictEngine

    return MLVerdictEngine(settings)
