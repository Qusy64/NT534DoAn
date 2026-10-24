"""Kiem thu ban tai hien luat cu - phai giong ban goc KE CA cho no sai.

Doi chieu cong bang chi co y nghia neu ta chay dung doan ma cu, bao gom ca
hai khiem khuyet cua no: nem ngoai le khi thieu khoa 'signatures', va bieu
thuc ``or`` luon dung o phia proxy.
"""

from __future__ import annotations

from amp.models import Decision
from amp.verdict.legacy_rule import legacy_analyze_report, legacy_proxy_decision


def sig(severity: int, description: str = "mo ta") -> dict:
    return {"severity": severity, "description": description}


def test_no_signature_is_clean() -> None:
    assert legacy_analyze_report({"signatures": []}).raw_result == "Clean"


def test_single_high_severity_is_malicious() -> None:
    verdict = legacy_analyze_report({"signatures": [sig(3, "tiem ma")]})
    assert verdict.label == "Malicious"
    assert "tiem ma" in verdict.raw_result


def test_three_medium_severities_is_malicious() -> None:
    assert legacy_analyze_report(
        {"signatures": [sig(2), sig(2), sig(2)]}
    ).label == "Malicious"


def test_two_medium_severities_is_only_a_warning() -> None:
    assert legacy_analyze_report({"signatures": [sig(2), sig(2)]}).raw_result == "Warning"


def test_severity_one_is_ignored() -> None:
    assert legacy_analyze_report({"signatures": [sig(1)] * 5}).raw_result == "Clean"


def test_missing_signatures_key_crashes_like_the_original() -> None:
    """Ban goc nem KeyError giua ham response() cua mitmproxy.

    Hau qua that: luong xu ly chet, khong co phan hoi thay the nao duoc dat,
    nen file di thang toi nguoi dung ma khong qua buoc quet nao.
    """
    verdict = legacy_analyze_report({"info": {"score": 0.0}})
    assert verdict.crashed is True
    assert "signatures" in verdict.crash_reason
    assert legacy_proxy_decision(verdict) is Decision.ALLOW


def test_sandbox_score_is_never_used() -> None:
    """Luat cu khong he doc info.score - mau bi cham 0.0 ma co signature nang
    van bi chan, con mau 20.4 diem ma khong signature nao thi duoc cho qua."""
    high_score_no_signatures = {"info": {"score": 20.4}, "signatures": []}
    assert legacy_analyze_report(high_score_no_signatures).raw_result == "Clean"


def test_proxy_condition_is_always_true() -> None:
    """Loi that trong legacy/misp_mitmproxy.py:

        if ("Clean" not in result) or ("Warning" not in result):

    ``or`` giua hai phu dinh khien bieu thuc luon dung, nen MOI file khong
    trung MISP deu bi chan 403 - ke ca file hoan toan sach.
    """
    for report in (
        {"signatures": []},                       # -> "Clean"
        {"signatures": [sig(2), sig(2)]},         # -> "Warning"
        {"signatures": [sig(3)]},                 # -> mo ta
    ):
        verdict = legacy_analyze_report(report)
        assert legacy_proxy_decision(verdict) is Decision.BLOCK


def test_signature_without_severity_is_skipped_not_fatal() -> None:
    verdict = legacy_analyze_report({"signatures": [{"description": "thieu severity"}]})
    assert verdict.raw_result == "Clean"
