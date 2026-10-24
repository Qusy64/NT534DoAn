"""Doi sandbox chi bang mot dong cau hinh."""

from __future__ import annotations

import pytest

from amp.config import SandboxConfig
from amp.sandbox.base import Sandbox, SandboxError
from amp.sandbox.factory import build_sandbox
from tests.fixtures.fake_http import FakeResponse, FakeSession


def test_default_backend_is_cape() -> None:
    sandbox = build_sandbox(SandboxConfig(), session=FakeSession())
    assert sandbox.name == "cape"
    assert isinstance(sandbox, Sandbox)


def test_cuckoo_backend_still_available() -> None:
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo"), session=FakeSession())
    assert sandbox.name == "cuckoo"


def test_unknown_backend_is_rejected() -> None:
    with pytest.raises(SandboxError, match="khong ho tro"):
        build_sandbox(SandboxConfig(backend="virustotal-sandbox"), session=FakeSession())


def test_cuckoo_report_normalisation_has_no_ttps() -> None:
    session = FakeSession(routes={
        "/tasks/view/": lambda **kw: FakeResponse(payload={"task": {"status": "reported"}}),
        "/tasks/report/": lambda **kw: FakeResponse(payload={
            "info": {"score": 6.2},
            "signatures": [{"name": "injection", "severity": 3, "families": ["agenttesla"]}],
        }),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", timeout=1, poll_interval=0), session=session)
    report = sandbox.wait_for_report(5)
    assert report.score == pytest.approx(6.2)
    assert report.ttps == ()                       # han che cua Cuckoo 2.0.7
    assert report.malware_families == ("agenttesla",)


# ------------------------------------------------- duong chay day du cua Cuckoo
def test_cuckoo_submit_posts_with_bearer_token(tmp_path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/tasks/create/file": lambda **kw: FakeResponse(payload={"task_id": 11}),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", cuckoo_token="CT"), session=session)
    assert sandbox.submit(sample) == 11
    _, url, kwargs = session.calls[0]
    assert url.endswith("/tasks/create/file")
    assert kwargs["headers"]["Authorization"] == "Bearer CT"


def test_cuckoo_submit_forwards_archive_password(tmp_path) -> None:
    sample = tmp_path / "s.zip"
    sample.write_bytes(b"PK\x03\x04")
    session = FakeSession(routes={
        "/tasks/create/file": lambda **kw: FakeResponse(payload={"task_id": 1}),
    })
    build_sandbox(SandboxConfig(backend="cuckoo"), session=session).submit(sample, "MatKhau")
    assert session.calls[0][2]["data"]["options"] == "password=MatKhau"


def test_cuckoo_submit_rejects_a_strange_reply(tmp_path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/tasks/create/file": lambda **kw: FakeResponse(payload={"oops": 1}),
    })
    with pytest.raises(SandboxError, match="du lieu la"):
        build_sandbox(SandboxConfig(backend="cuckoo"), session=session).submit(sample)


def test_cuckoo_failed_status_raises() -> None:
    session = FakeSession(routes={
        "/tasks/view/": lambda **kw: FakeResponse(payload={"task": {"status": "failed_analysis"}}),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", timeout=1, poll_interval=0), session=session)
    with pytest.raises(SandboxError, match="that bai"):
        sandbox.wait_for_report(1)


def test_cuckoo_timeout_raises() -> None:
    session = FakeSession(routes={
        "/tasks/view/": lambda **kw: FakeResponse(payload={"task": {"status": "running"}}),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", timeout=0, poll_interval=0), session=session)
    with pytest.raises(TimeoutError):
        sandbox.wait_for_report(1)


def test_cuckoo_analyze_runs_the_whole_cycle(tmp_path) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    session = FakeSession(routes={
        "/tasks/create/file": lambda **kw: FakeResponse(payload={"task_id": 3}),
        "/tasks/view/": lambda **kw: FakeResponse(payload={"task": {"status": "reported"}}),
        "/tasks/report/": lambda **kw: FakeResponse(payload={"info": {"score": 4.0}, "signatures": []}),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", timeout=5, poll_interval=0), session=session)
    report = sandbox.analyze(sample)
    assert report.task_id == 3
    assert report.score == pytest.approx(4.0)


def test_cuckoo_handles_an_unscoreable_report() -> None:
    session = FakeSession(routes={
        "/tasks/view/": lambda **kw: FakeResponse(payload={"task": {"status": "reported"}}),
        "/tasks/report/": lambda **kw: FakeResponse(payload={"info": {"score": "khong-phai-so"}}),
    })
    sandbox = build_sandbox(SandboxConfig(backend="cuckoo", timeout=5, poll_interval=0), session=session)
    assert sandbox.wait_for_report(1).score == 0.0
