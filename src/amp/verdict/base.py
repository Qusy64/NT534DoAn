"""Hop dong cua tang ra quyet dinh.

Tang nay la noi duy nhat quyet dinh ALLOW / WARN / BLOCK. Co hai hien thuc:

* ``RuleBasedEngine``  - ban "do an thuc hanh", khong dung ML.
* ``MLVerdictEngine``  - ban "do an mon hoc", dung 2 mo hinh + hop nhat diem.

Pipeline chi lam viec qua giao dien nay nen viec bat/tat ML khong lam thay doi
bat ky dong nao o cac tang khac.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence, runtime_checkable

from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, ScoreCard


@dataclass(frozen=True, slots=True)
class FinalVerdict:
    decision: Decision
    confidence: float
    summary: str
    deciding_stage: object | None = None


@runtime_checkable
class VerdictEngine(Protocol):
    name: str
    uses_ml: bool

    def score_static(self, artifact: FileArtifact) -> ScoreCard:
        """Cham diem truoc khi detonate (ML tinh). Rule-based tra ve the bi tat."""

    def score_dynamic(self, report: SandboxReport) -> ScoreCard:
        """Cham diem tu bao cao sandbox."""

    def score_report(self, report: SandboxReport) -> tuple[ScoreCard, ...]:
        """Tat ca the diem engine muon sinh ra tu mot bao cao sandbox.

        Nho ham nay ma pipeline khong can biet engine dung may mo hinh: ban
        rule-based tra ve 1 the, ban ML tra ve 2 (the ML + the luat lam luoi
        an toan).
        """

    def should_skip_sandbox(self, static_card: ScoreCard) -> bool:
        """Co the bo qua detonate khong (duong tat cua ML tinh)?"""

    def decide(
        self,
        intel: Sequence[IntelVerdict],
        cards: Sequence[ScoreCard],
    ) -> FinalVerdict:
        """Hop nhat moi bang chung thanh ket luan cuoi cung."""
