"""Bo luat - phien ban "do an thuc hanh" (AMP_ML_ENABLED=0).

Giu dung tinh than cua ham ``analyze_report()`` trong ban goc:

    severity > 2  hoac  dem(severity == 2) > 2   ->  doc hai
    co signature severity > 1                    ->  canh bao
    con lai                                      ->  sach

va bo sung:

* hai tin hieu CAPEv2 cung cap them (malscore, cau hinh C2 / ten ho ma doc),
* **ba dau hieu hanh vi** doc thang tu ``behavior.summary`` cua bao cao.

Ly do them nhom thu ba: mau ``a205b3000e...`` trong chinh demo cua nhom bi
Cuckoo cham **0.0 diem** (khong signature nao kich hoat) nhung VirusTotal xac
nhan 52/74 engine bao doc hai. Mo bao cao ra thi bang chung nam ngay truoc mat:
no ghi khoa Run\\MicrosoftStartupData trong Registry va cham 402 duong
dan trong kho du lieu Chrome/Edge. Bo cham diem theo signature bo lot, nhung
du lieu tho thi co day du.

Day van hoan toan la luat tay, khong co mo hinh hoc may nao o day.
"""

from __future__ import annotations

from typing import Sequence

from amp.behaviour import extract_behaviour_markers

from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, ScoreCard, Stage
from amp.verdict.base import FinalVerdict

#: Mot dau hieu hanh vi don le thi YEU - trinh cai dat hop phap cung ghi khoa
#: Run, va chinh trinh duyet cung doc thu muc du lieu cua no. Chi khi NHIEU
#: dau hieu xuat hien cung luc moi ket luan doc hai. Nguong nay co y dat o 2.
BEHAVIOUR_MARKERS_FOR_MALICIOUS = 2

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

        # --- dau hieu hanh vi doc thang tu behavior.summary ---
        behaviour = _behaviour_of(report)
        markers: list[str] = []
        if behaviour["has_persistence_regkey"]:
            markers.append(
                "ghi khoa Registry tu khoi dong cung Windows (MITRE T1547.001)"
            )
        if behaviour["has_credential_access"]:
            markers.append(
                "doc kho mat khau / cookie cua trinh duyet (MITRE T1555.003)"
            )
        if behaviour["has_injection_api"]:
            markers.append("goi API tiem ma vao tien trinh khac (MITRE T1055)")

        if len(markers) >= BEHAVIOUR_MARKERS_FOR_MALICIOUS:
            malicious = True
            reasons.append("Hanh vi: " + "; ".join(markers) + ".")
        elif markers:
            reasons.append("Hanh vi dang ngo: " + markers[0] + ".")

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


def _behaviour_of(report: SandboxReport) -> dict[str, float]:
    """Rut ba dau hieu hanh vi tu bao cao, khong dung den goi ``amp.ml``.

    Ban "do an thuc hanh" (AMP_ML_ENABLED=0) phai chay duoc tren may khong cai
    scikit-learn, nen bo luat tuyet doi khong duoc cham vao ``amp.ml``. Logic
    doc dau hieu nam o ``amp.behaviour`` - mot module trung lap.
    """
    raw = report.raw
    behavior = raw.get("behavior") if isinstance(raw.get("behavior"), dict) else {}
    summary = behavior.get("summary") if isinstance(behavior.get("summary"), dict) else {}
    apis: set[str] = set()
    for process in behavior.get("processes") or []:
        if not isinstance(process, dict):
            continue
        for call in process.get("calls") or []:
            if isinstance(call, dict) and call.get("api"):
                apis.add(str(call["api"]).lower())
    for _pid, stats in (behavior.get("apistats") or {}).items():
        if isinstance(stats, dict):
            apis.update(str(api).lower() for api in stats)
    return extract_behaviour_markers(summary, apis)
