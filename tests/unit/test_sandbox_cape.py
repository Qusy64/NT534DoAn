"""Kiem thu client CAPEv2 - cai tien so 1 (thay the Cuckoo).

Trong tam: dung endpoint ``/apiv2/...``, gui kem mat khau archive qua
``options``, va chuan hoa bao cao CAPE (malscore, ttps, cape.configs) ve
cung mot kieu ``SandboxReport`` ma tang quyet dinh dung chung voi Cuckoo.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from amp.config import SandboxConfig
from amp.sandbox.cape import CapeSandbox, normalise_cape_report
from tests.fixtures.fake_http import FakeResponse, FakeSession

CAPE_REPORT = {
    "info": {"id": 42, "score": 8.4},
    "malscore": 8.4,
    "detections": [{"family": "RedLineStealer"}],
    "signatures": [
        {"name": "injection_process_search", "description": "Tim tien trinh de tiem ma", "severity": 2},
        {"name": "stealer_browser", "description": "Doc du lieu trinh duyet", "severity": 3},
    ],
    "ttps": [{"ttp": "T1055", "signature": "injection_process_search"},
             {"ttp": "T1555.003", "signature": "stealer_browser"}],
    "CAPE": {"configs": [{"RedLine": {"C2": ["185.11.61.125:28978"], "Botnet": "cheat"}}]},
    "network": {"hosts": ["185.11.61.125"], "domains": [{"domain": "evil.test"}]},
}


def make_sandbox(session: FakeSession) -> CapeSandbox:
    config = SandboxConfig(
        backend="cape", cape_url="http://cape.lab:8000", cape_token="TOKEN",
        timeout=30, poll_interval=0,
    )
    return CapeSandbox(config, session=session)


def test_submit_uses_apiv2_endpoint(tmp_path: Path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/apiv2/tasks/create/file/": lambda **kw: FakeResponse(payload={"error": False, "data": {"task_ids": [42]}}),
    })
    task_id = make_sandbox(session).submit(sample)
    assert task_id == 42
    method, url, kwargs = session.calls[0]
    assert method == "POST"
    assert url.endswith("/apiv2/tasks/create/file/")
    assert kwargs["headers"]["Authorization"] == "Token TOKEN"


def test_submit_passes_archive_password_through_options(tmp_path: Path) -> None:
    sample = tmp_path / "s.zip"
    sample.write_bytes(b"PK\x03\x04")
    session = FakeSession(routes={
        "/apiv2/tasks/create/file/": lambda **kw: FakeResponse(payload={"error": False, "data": {"task_ids": [7]}}),
    })
    make_sandbox(session).submit(sample, archive_password="S3cret!")
    _, _, kwargs = session.calls[0]
    assert "password=S3cret!" in kwargs["data"]["options"]


def test_submit_accepts_single_task_id_shape(tmp_path: Path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/apiv2/tasks/create/file/": lambda **kw: FakeResponse(payload={"error": False, "data": {"task_id": 9}}),
    })
    assert make_sandbox(session).submit(sample) == 9


def test_submit_raises_on_api_error(tmp_path: Path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/apiv2/tasks/create/file/": lambda **kw: FakeResponse(payload={"error": True, "error_value": "day la loi"}),
    })
    with pytest.raises(RuntimeError, match="day la loi"):
        make_sandbox(session).submit(sample)


def test_wait_for_report_polls_until_reported() -> None:
    states = iter(["pending", "running", "reported"])
    session = FakeSession(routes={
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": next(states)}),
        "/apiv2/tasks/get/report/": lambda **kw: FakeResponse(payload=CAPE_REPORT),
    })
    report = make_sandbox(session).wait_for_report(42)
    assert report.backend == "cape"
    assert report.task_id == 42
    assert report.score == pytest.approx(8.4)


def test_report_normalisation_extracts_ttps_family_and_c2() -> None:
    session = FakeSession(routes={
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": "reported"}),
        "/apiv2/tasks/get/report/": lambda **kw: FakeResponse(payload=CAPE_REPORT),
    })
    report = make_sandbox(session).wait_for_report(42)
    assert "T1055" in report.ttps
    assert "T1555.003" in report.ttps
    assert "RedLineStealer" in report.malware_families
    assert "185.11.61.125:28978" in report.c2_indicators
    assert len(report.signatures) == 2


def test_wait_for_report_times_out() -> None:
    session = FakeSession(routes={
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": "running"}),
    })
    config = SandboxConfig(cape_url="http://cape.lab:8000", timeout=0, poll_interval=0)
    with pytest.raises(TimeoutError):
        CapeSandbox(config, session=session).wait_for_report(42)


def test_failed_analysis_raises() -> None:
    session = FakeSession(routes={
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": "failed_analysis"}),
    })
    with pytest.raises(RuntimeError, match="failed"):
        make_sandbox(session).wait_for_report(42)


def test_analyze_is_submit_plus_wait(tmp_path: Path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/apiv2/tasks/create/file/": lambda **kw: FakeResponse(payload={"error": False, "data": {"task_ids": [42]}}),
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": "reported"}),
        "/apiv2/tasks/get/report/": lambda **kw: FakeResponse(payload=CAPE_REPORT),
    })
    report = make_sandbox(session).analyze(sample)
    assert report.task_id == 42
    # Ten ho lay tu ca "detections" lan khoa cua CAPE.configs.
    assert "RedLineStealer" in report.malware_families
    assert "RedLine" in report.malware_families


def test_empty_report_is_handled() -> None:
    session = FakeSession(routes={
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": "reported"}),
        "/apiv2/tasks/get/report/": lambda **kw: FakeResponse(payload={}),
    })
    report = make_sandbox(session).wait_for_report(1)
    assert report.score == 0.0
    assert report.signatures == ()


def test_network_failure_becomes_a_sandbox_error(tmp_path: Path) -> None:
    """Hoi quy: loi mang cua requests tung ro ri nguyen dang ra ngoai."""

    class ExplodingSession:
        def post(self, *a, **k):
            raise ConnectionError("mat ket noi toi CAPE")

        def get(self, *a, **k):
            raise ConnectionError("mat ket noi toi CAPE")

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    sandbox = make_sandbox(ExplodingSession())
    with pytest.raises(RuntimeError, match="Khong goi duoc CAPE"):
        sandbox.submit(sample)
    with pytest.raises(RuntimeError, match="Khong goi duoc CAPE"):
        sandbox.status(1)


# Trich nguyen dang tu bao cao CAPEv2 that (bo du lieu unileon-robotics,
# xem docs/07). Dinh dang nay khac voi dinh dang da doan luc dau:
#   * ttps la danh sach {"signature", "ttps": [..]} chu khong phai {"ttp": ..}
#   * configs co khoa noi bo "_associated_config_hashes" khong phai ho ma doc
#   * C2 cua LokiBot nam trong "address" dang danh sach long nhau
REAL_CAPE_FORMAT = {
    "malscore": 10.0,
    "signatures": [{"name": "antidebug_guardpages", "severity": 3}],
    "ttps": [
        {"signature": "antidebug_guardpages", "ttps": ["T1106"], "mbcs": ["OB0001"]},
        {"signature": "pe_compile_timestomping", "ttps": ["T1070.006", "T1070"]},
    ],
    "detections": [{"family": "Emotet", "details": [{"Yara": "830b3c"}]}],
    "CAPE": {"configs": [{
        "LokiBot": {"address": [["http://checkvim.com/fd3/fre.php",
                                 "http://alphastand.top/alien/fre.php"]]},
        "_associated_config_hashes": [{"md5": "fba0e1fd"}],
    }]},
}


def test_real_cape_ttps_format_is_parsed() -> None:
    report = normalise_cape_report(7, REAL_CAPE_FORMAT)
    assert report.ttps == ("T1106", "T1070.006", "T1070")


def test_internal_config_keys_are_not_malware_families() -> None:
    report = normalise_cape_report(7, REAL_CAPE_FORMAT)
    assert report.malware_families == ("Emotet", "LokiBot")


def test_nested_c2_address_lists_are_flattened() -> None:
    report = normalise_cape_report(7, REAL_CAPE_FORMAT)
    assert "http://checkvim.com/fd3/fre.php" in report.c2_indicators
    assert "http://alphastand.top/alien/fre.php" in report.c2_indicators
