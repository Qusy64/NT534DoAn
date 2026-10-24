"""Kiem thu bo luat - ban "do an thuc hanh" (ML tat).

Phai giu dung hanh vi cua ham ``analyze_report()`` goc thi moi so sanh duoc
hai phien ban trong bao cao.
"""

from __future__ import annotations

from amp.models import Decision, FileArtifact, IntelVerdict, SandboxReport, Stage
from amp.verdict.rules import RuleBasedEngine


def sig(severity: int, name: str = "sig") -> dict:
    return {"name": name, "description": f"mo ta {name}", "severity": severity}


def report(**kwargs) -> SandboxReport:
    kwargs.setdefault("backend", "cape")
    kwargs.setdefault("task_id", 1)
    return SandboxReport(**kwargs)


def test_no_signature_is_clean() -> None:
    card = RuleBasedEngine().score_dynamic(report())
    assert card.label == "clean"
    assert card.probability == 0.0


def test_single_high_severity_is_malicious() -> None:
    card = RuleBasedEngine().score_dynamic(report(signatures=(sig(3),)))
    assert card.label == "malicious"


def test_three_medium_signatures_is_malicious() -> None:
    """Luat goc: dem(severity == 2) > 2 -> doc hai."""
    card = RuleBasedEngine().score_dynamic(report(signatures=(sig(2), sig(2), sig(2))))
    assert card.label == "malicious"


def test_two_medium_signatures_only_warns() -> None:
    card = RuleBasedEngine().score_dynamic(report(signatures=(sig(2), sig(2))))
    assert card.label == "suspicious"


def test_severity_one_is_ignored() -> None:
    card = RuleBasedEngine().score_dynamic(report(signatures=(sig(1), sig(1), sig(1))))
    assert card.label == "clean"


def test_high_sandbox_score_blocks() -> None:
    card = RuleBasedEngine().score_dynamic(report(score=8.0))
    assert card.label == "malicious"


def test_detected_family_blocks() -> None:
    card = RuleBasedEngine().score_dynamic(report(malware_families=("RedLine",)))
    assert card.label == "malicious"
    assert any("RedLine" in reason for reason in card.reasons)


def test_extracted_c2_blocks() -> None:
    card = RuleBasedEngine().score_dynamic(report(c2_indicators=("1.2.3.4:443",)))
    assert card.label == "malicious"


def test_static_card_is_disabled_without_ml() -> None:
    artifact = FileArtifact(path="/tmp/x", filename="x", size=1, sha256="a" * 64)
    card = RuleBasedEngine().score_static(artifact)
    assert card.enabled is False
    assert card.stage is Stage.ML_STATIC


def test_sandbox_is_never_skipped_without_ml() -> None:
    engine = RuleBasedEngine()
    artifact = FileArtifact(path="/tmp/x", filename="x", size=1, sha256="a" * 64)
    assert engine.should_skip_sandbox(engine.score_static(artifact)) is False


def test_intel_hit_blocks_immediately() -> None:
    verdict = RuleBasedEngine().decide(
        [IntelVerdict(source="MISP", hit=True, score=1.0)], []
    )
    assert verdict.decision is Decision.BLOCK
    assert verdict.deciding_stage is Stage.THREAT_INTEL


def test_decision_allow_when_clean() -> None:
    engine = RuleBasedEngine()
    card = engine.score_dynamic(report())
    assert engine.decide([], [card]).decision is Decision.ALLOW


def test_decision_warn_on_suspicious() -> None:
    engine = RuleBasedEngine()
    card = engine.score_dynamic(report(signatures=(sig(2), sig(2))))
    assert engine.decide([], [card]).decision is Decision.WARN


def test_decision_block_on_malicious() -> None:
    engine = RuleBasedEngine()
    card = engine.score_dynamic(report(signatures=(sig(3),)))
    assert engine.decide([], [card]).decision is Decision.BLOCK


def test_mitre_ttps_are_reported_when_available() -> None:
    card = RuleBasedEngine().score_dynamic(report(ttps=("T1055", "T1547.001")))
    assert any("T1055" in reason for reason in card.reasons)


def test_engine_declares_no_ml() -> None:
    assert RuleBasedEngine().uses_ml is False


def test_tls_verification_is_on_by_default() -> None:
    """Mac dinh an toan: phai bat kiem tra chung chi TLS cua MISP."""
    from amp.config import Settings

    assert Settings.from_env({}).intel.misp_verify_cert is True
    assert Settings.from_env({"AMP_MISP_VERIFY_CERT": "0"}).intel.misp_verify_cert is False


# ------------------- dau hieu hanh vi (them sau khi doi chieu mau a205 that)
def report_with(summary: dict, **kwargs) -> SandboxReport:
    kwargs.setdefault("backend", "cuckoo")
    kwargs.setdefault("task_id", 1)
    kwargs["raw"] = {"behavior": {"summary": summary}}
    return SandboxReport(**kwargs)


RUN_KEY = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X"
LOGIN_DATA = "C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"


def test_one_behaviour_marker_alone_only_warns() -> None:
    """Trinh cai dat hop phap cung ghi khoa Run - mot dau hieu thi chua du."""
    card = RuleBasedEngine().score_dynamic(report_with({"regkey_written": [RUN_KEY]}))
    assert card.label == "suspicious"


def test_credential_access_alone_only_warns() -> None:
    """Chinh trinh duyet cung doc thu muc du lieu cua no."""
    card = RuleBasedEngine().score_dynamic(report_with({"file_opened": [LOGIN_DATA]}))
    assert card.label == "suspicious"


def test_two_behaviour_markers_together_are_malicious() -> None:
    card = RuleBasedEngine().score_dynamic(
        report_with({"regkey_written": [RUN_KEY], "file_opened": [LOGIN_DATA]})
    )
    assert card.label == "malicious"
    assert any("T1547.001" in reason for reason in card.reasons)
    assert any("T1555.003" in reason for reason in card.reasons)


def test_the_real_a205_sample_is_now_caught() -> None:
    """Hoi quy tren mau THAT cua do an: Cuckoo cham 0.0 diem, luat cu cho qua,
    nhung VirusTotal xac nhan 52/74 engine bao doc hai."""
    import json
    from pathlib import Path

    path = (
        Path(__file__).resolve().parents[2]
        / "legacy" / "openai_remediation" / "data" / "cuckoo_a205.json"
    )
    if not path.is_file():
        import pytest

        pytest.skip("khong co du lieu mau a205")
    from amp.sandbox.cuckoo_legacy import normalise_cuckoo_report

    report = normalise_cuckoo_report(0, json.loads(path.read_text()))
    assert report.score == 0.0                       # Cuckoo khong thay gi
    card = RuleBasedEngine().score_dynamic(report)
    assert card.label == "malicious"                 # he thong moi van bat duoc
