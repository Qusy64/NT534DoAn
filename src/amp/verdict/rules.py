"""Bo luat - phien ban "do an thuc hanh" (AMP_ML_ENABLED=0).

Giu dung tinh than cua ham ``analyze_report()`` trong ban goc:

    severity > 2  hoac  dem(severity == 2) > 2   ->  doc hai
    co signature severity > 1                    ->  canh bao
    con lai                                      ->  sach

va bo sung hai tin hieu ma CAPEv2 cung cap them (diem malscore, va viec CAPE
boc tach duoc cau hinh C2 / ten ho ma doc) - nhung van hoan toan la luat tay,
khong co mo hinh hoc may nao o day.
"""

from __future__ import annotations

from typing import Sequence

from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, ScoreCard, Stage
from amp.verdict.base import FinalVerdict

HIGH_SEVERITY = 3
MEDIUM_SEVERITY = 2
MEDIUM_COUNT_THRESHOLD = 2
MALSCORE_BLOCK = 6.0
MALSCORE_WARN = 2.0


class RuleBasedEngine:
    """Quyet dinh bang nguong co dinh do con nguoi dat ra."""

    name = "rule-based"
    uses_ml = False

    def score_static(self, artifact: FileArtifact) -> ScoreCard:
        """Khong co phan tich tinh o che do nay - the diem bi danh dau tat."""
        return ScoreCard(
            stage=Stage.ML_STATIC,
            probability=0.0,
            label="disabled",
            reasons=("Phan tich tinh bang ML dang tat (AMP_ML_ENABLED=0).",),
            enabled=False,
        )

    def should_skip_sandbox(self, static_card: ScoreCard) -> bool:
        """Luon detonate: khong co diem tinh nao du tin cay de bo qua sandbox."""
        return False

    def score_dynamic(self, report: SandboxReport) -> ScoreCard:
        severities = [
            int(sig.get("severity", 0))
            for sig in report.signatures
            if isinstance(sig.get("severity", 0), (int, float)) and int(sig.get("severity", 0)) > 1
        ]
        descriptions = tuple(
            str(sig.get("description") or sig.get("name") or "")
            for sig in report.signatures
            if int(sig.get("severity", 0) or 0) > 1
        )
        reasons: list[str] = []
        malicious = False

        if severities:
            top = max(severities)
            medium_count = severities.count(MEDIUM_SEVERITY)
            if top >= HIGH_SEVERITY or medium_count > MEDIUM_COUNT_THRESHOLD:
                malicious = True
                reasons.append(
                    f"Sandbox: {len(severities)} canh bao, muc cao nhat = {top}."
                )
            else:
                reasons.append(f"Sandbox: co {len(severities)} canh bao muc trung binh.")

        if report.score >= MALSCORE_BLOCK:
            malicious = True
            reasons.append(f"Diem sandbox {report.score:.1f} >= nguong {MALSCORE_BLOCK}.")
        elif report.score >= MALSCORE_WARN:
            reasons.append(f"Diem sandbox {report.score:.1f} o muc dang ngo.")

        if report.malware_families:
            malicious = True
            reasons.append("Nhan dien ho ma doc: " + ", ".join(report.malware_families) + ".")
        if report.c2_indicators:
            malicious = True
            reasons.append("Trich xuat duoc C2: " + ", ".join(report.c2_indicators[:3]) + ".")
        if report.ttps:
            reasons.append("MITRE ATT&CK: " + ", ".join(report.ttps[:5]) + ".")

        if malicious:
            label, probability = "malicious", 1.0
        elif reasons:
            label, probability = "suspicious", 0.5
        else:
            label, probability = "clean", 0.0
            reasons.append("Sandbox khong ghi nhan hanh vi dang ngo.")

        if descriptions and malicious:
            reasons.append("Chi tiet: " + "; ".join(d for d in descriptions[:5] if d))

        return ScoreCard(
            stage=Stage.RULES,
            probability=probability,
            label=label,
            reasons=tuple(reasons),
        )

    def score_report(self, report: SandboxReport) -> tuple[ScoreCard, ...]:
        return (self.score_dynamic(report),)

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
        active = [c for c in cards if c.enabled]
        if not active:
            return FinalVerdict(Decision.ALLOW, 0.0, "Khong co bang chung nao.", Stage.RULES)
        worst = max(active, key=lambda c: c.probability)
        if worst.label == "malicious":
            return FinalVerdict(Decision.BLOCK, 1.0, "Bo luat ket luan doc hai.", worst.stage)
        if worst.label == "suspicious":
            return FinalVerdict(Decision.WARN, 0.5, "Co dau hieu dang ngo.", worst.stage)
        return FinalVerdict(Decision.ALLOW, 0.0, "Khong phat hien dau hieu doc hai.", worst.stage)
