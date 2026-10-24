"""Kiem thu addon mitmproxy bang flow gia lap."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mitmproxy import http

from amp.archive.quarantine import QuarantineStore
from amp.config import ArchiveConfig, Settings
from amp.models import AnalysisResult, Decision, FileArtifact
from amp.pipeline import AnalysisPipeline
from amp.proxy.addon import AmpAddon, looks_like_download
from amp.verdict.rules import RuleBasedEngine
from tests.integration.test_pipeline import FakeSandbox, malicious_report


class FakeRequest:
    def __init__(self, url: str, form: dict | None = None) -> None:
        self.pretty_url = url
        self.urlencoded_form = form or {}


class FakeFlow:
    def __init__(self, url: str, response: http.Response | None = None, form: dict | None = None):
        self.request = FakeRequest(url, form)
        self.response = response


def make_addon(tmp_path: Path, sandbox=None) -> AmpAddon:
    settings = Settings(
        archive=ArchiveConfig(
            quarantine_dir=tmp_path / "q", extract_dir=tmp_path / "x",
            session_ttl=900, default_passwords=(),
        ),
        unlock_host="amp.local",
    )
    pipeline = AnalysisPipeline(
        settings=settings,
        sandbox=sandbox or FakeSandbox(),
        engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    return AmpAddon(settings=settings, pipeline=pipeline)


def download_response(content: bytes, filename: str = "a.exe") -> http.Response:
    return http.Response.make(
        200, content,
        {"Content-Type": "application/octet-stream",
         "Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --------------------------------------------------------------- nhan dien file
@pytest.mark.parametrize(
    "content_type,disposition,filename,expected",
    [
        ("application/octet-stream", "", "a.bin", True),
        ("text/html", 'attachment; filename="x.zip"', "x.zip", True),
        ("application/zip", "", "x", True),
        ("text/html", "", "index.html", False),
        ("text/plain", "", "readme.txt", False),
        ("text/html", "", "setup.exe", True),
    ],
)
def test_download_detection(content_type, disposition, filename, expected) -> None:
    assert looks_like_download(content_type, disposition, filename) is expected


def test_html_page_is_not_scanned(tmp_path: Path) -> None:
    addon = make_addon(tmp_path)
    flow = FakeFlow("http://x.test/index.html",
                    http.Response.make(200, b"<html>", {"Content-Type": "text/html"}))
    original = flow.response
    addon.response(flow)
    assert flow.response is original


# ------------------------------------------------------------------ chan / cho
def test_clean_download_passes_through(tmp_path: Path) -> None:
    addon = make_addon(tmp_path)
    flow = FakeFlow("http://x.test/a.bin", download_response(b"noi dung sach", "a.bin"))
    original = flow.response
    addon.response(flow)
    assert flow.response is original


def test_malicious_download_is_replaced_by_block_page(tmp_path: Path) -> None:
    addon = make_addon(tmp_path, sandbox=FakeSandbox(malicious_report()))
    flow = FakeFlow("http://x.test/evil.exe", download_response(b"MZ evil", "evil.exe"))
    addon.response(flow)
    assert flow.response.status_code == 403
    assert "bi chan" in flow.response.content.decode().lower()
    assert "RedLine" in flow.response.content.decode()


def test_encrypted_zip_returns_password_form(tmp_path: Path) -> None:
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path)
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/secret.zip", download_response(blob, "secret.zip"))
    addon.response(flow)
    body = flow.response.content.decode()
    assert flow.response.status_code == 200
    assert 'type="password"' in body
    assert 'action="http://amp.local/amp/unlock"' in body


# -------------------------------------------------------------- luong mo khoa
def test_unlock_with_correct_password_serves_the_file(tmp_path: Path) -> None:
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path)
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/secret.zip", download_response(blob, "secret.zip"))
    addon.response(flow)
    session_id = _session_from(flow.response.content.decode())

    unlock = FakeFlow("http://amp.local/amp/unlock",
                      form={"session_id": session_id, "password": "BiMat123"})
    addon.request(unlock)
    assert unlock.response.status_code == 200
    assert unlock.response.headers["Content-Disposition"].endswith('secret.zip"')
    assert unlock.response.content == blob


def test_unlock_with_wrong_password_shows_form_again(tmp_path: Path) -> None:
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path)
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/secret.zip", download_response(blob, "secret.zip"))
    addon.response(flow)
    session_id = _session_from(flow.response.content.decode())

    unlock = FakeFlow("http://amp.local/amp/unlock",
                      form={"session_id": session_id, "password": "sai"})
    addon.request(unlock)
    body = unlock.response.content.decode()
    assert 'type="password"' in body
    assert "Con 4 lan thu" in body


def test_unlock_of_malicious_archive_blocks(tmp_path: Path) -> None:
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path, sandbox=FakeSandbox(malicious_report()))
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/secret.zip", download_response(blob, "secret.zip"))
    addon.response(flow)
    session_id = _session_from(flow.response.content.decode())

    unlock = FakeFlow("http://amp.local/amp/unlock",
                      form={"session_id": session_id, "password": "BiMat123"})
    addon.request(unlock)
    assert unlock.response.status_code == 403


def test_unlock_without_session_is_rejected(tmp_path: Path) -> None:
    addon = make_addon(tmp_path)
    flow = FakeFlow("http://amp.local/amp/unlock", form={"password": "x"})
    addon.request(flow)
    assert flow.response.status_code == 400


def test_download_with_expired_session_returns_410(tmp_path: Path) -> None:
    addon = make_addon(tmp_path)
    flow = FakeFlow("http://amp.local/amp/download?session_id=khongcophiennay")
    addon.request(flow)
    assert flow.response.status_code == 410


def test_pipeline_crash_is_turned_into_an_error_page(tmp_path: Path) -> None:
    addon = make_addon(tmp_path)

    class Boom:
        ml_enabled = False

        def analyse_download(self, *a, **k):
            raise RuntimeError("no tung")

    addon._pipeline = Boom()  # type: ignore[assignment]
    flow = FakeFlow("http://x.test/a.exe", download_response(b"MZ", "a.exe"))
    addon.response(flow)
    assert flow.response.status_code == 502
    body = flow.response.content.decode()
    assert "no tung" not in body          # khong do chi tiet loi ra trinh duyet
    assert "quan tri vien" in body


def _session_from(html: str) -> str:
    marker = 'name="session_id" value="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


# ------------------------------------------------------- hoi quy (regression)
def test_addon_does_not_rescan_its_own_response(tmp_path: Path) -> None:
    """Hoi quy: file tra lai sau khi mo khoa tung bi chinh addon quet lai,
    khien nguoi dung nhan lai trang hoi mat khau thay vi nhan file.
    Phat hien boi test e2e (tests/e2e/test_e2e_gateway.py)."""
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path)
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/secret.zip", download_response(blob, "secret.zip"))
    addon.response(flow)
    session_id = _session_from(flow.response.content.decode())

    unlock = FakeFlow("http://amp.local/amp/unlock",
                      form={"session_id": session_id, "password": "BiMat123"})
    addon.request(unlock)
    served = unlock.response
    assert served.headers.get("X-AMP-Handled") == "1"

    # mitmproxy goi tiep hook response() tren chinh phan hoi vua tao
    addon.response(unlock)
    assert unlock.response is served
    assert unlock.response.content == blob


def test_password_page_shows_the_real_filename(tmp_path: Path) -> None:
    """Hoi quy: truoc day trang hoi mat khau chi hien chu 'file nen'."""
    from tests.integration.test_pipeline import encrypted_zip_bytes

    addon = make_addon(tmp_path)
    blob = encrypted_zip_bytes(tmp_path, "BiMat123")
    flow = FakeFlow("http://x.test/hoa-don-thang-10.zip",
                    download_response(blob, "hoa-don-thang-10.zip"))
    addon.response(flow)
    assert "hoa-don-thang-10.zip" in flow.response.content.decode()


# ------------------------- hoi quy: file qua lon tung di lot ma khong duoc quet
def test_oversized_download_is_not_passed_through_unscanned(tmp_path: Path) -> None:
    """Hoi quy (CRITICAL): truoc day file vuot nguong quet duoc cho di tiep
    nguyen ven - ke tan cong chi can don file cho du lon la bypass toan bo
    he thong. Nay phai tra ve trang 'khong quet duoc'."""
    settings = Settings(
        archive=ArchiveConfig(
            quarantine_dir=tmp_path / "q", extract_dir=tmp_path / "x",
            max_archive_mb=1, session_ttl=900, default_passwords=(),
        ),
    )
    pipeline = AnalysisPipeline(
        settings=settings, sandbox=FakeSandbox(), engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    addon = AmpAddon(settings=settings, pipeline=pipeline)

    big = b"A" * (2 * 1024 * 1024)        # 2 MB > gioi han 1 MB
    flow = FakeFlow("http://x.test/big.exe", download_response(big, "big.exe"))
    original = flow.response
    addon.response(flow)

    assert flow.response is not original
    assert flow.response.content != big
    assert "qua lon" in flow.response.content.decode().lower()


def test_max_archive_mb_setting_is_actually_used(tmp_path: Path) -> None:
    """Hoi quy: AMP_MAX_ARCHIVE_MB truoc day la cau hinh chet, khong ai doc."""
    settings = Settings(
        archive=ArchiveConfig(
            quarantine_dir=tmp_path / "q", extract_dir=tmp_path / "x",
            max_archive_mb=5, session_ttl=900, default_passwords=(),
        ),
    )
    pipeline = AnalysisPipeline(
        settings=settings, sandbox=FakeSandbox(), engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    addon = AmpAddon(settings=settings, pipeline=pipeline)
    assert addon._max_scan_bytes == 5 * 1024 * 1024


def test_file_just_under_the_limit_is_still_scanned(tmp_path: Path) -> None:
    settings = Settings(
        archive=ArchiveConfig(
            quarantine_dir=tmp_path / "q", extract_dir=tmp_path / "x",
            max_archive_mb=1, session_ttl=900, default_passwords=(),
        ),
    )
    pipeline = AnalysisPipeline(
        settings=settings, sandbox=FakeSandbox(malicious_report()),
        engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    addon = AmpAddon(settings=settings, pipeline=pipeline)
    flow = FakeFlow("http://x.test/ok.exe", download_response(b"MZ" * 1000, "ok.exe"))
    addon.response(flow)
    assert flow.response.status_code == 403
