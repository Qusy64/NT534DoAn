"""Kiem thu tra cuu threat intelligence - loi mang khong duoc lam sap proxy."""

from __future__ import annotations

from amp.config import IntelConfig
from amp.intel.factory import build_intel_sources
from amp.intel.misp import MispIntel
from amp.intel.virustotal import VirusTotalIntel
from tests.fixtures.fake_http import FakeResponse, FakeSession

SHA = "a" * 64
CONFIG = IntelConfig(misp_url="https://misp.lab", misp_key="k", vt_api_key="vt")


class FakeMisp:
    def __init__(self, attributes: list[dict] | Exception) -> None:
        self._attributes = attributes

    def search(self, _kind: str, **_kwargs):
        if isinstance(self._attributes, Exception):
            raise self._attributes
        return {"Attribute": self._attributes}


def test_misp_hit() -> None:
    verdict = MispIntel(CONFIG, client=FakeMisp([{"event_id": 12}])).lookup(SHA)
    assert verdict.hit is True
    assert verdict.score == 1.0
    assert "12" in verdict.references


def test_misp_miss() -> None:
    assert MispIntel(CONFIG, client=FakeMisp([])).lookup(SHA).hit is False


def test_misp_network_error_is_swallowed() -> None:
    verdict = MispIntel(CONFIG, client=FakeMisp(ConnectionError("mat mang"))).lookup(SHA)
    assert verdict.hit is False
    assert "Loi MISP" in verdict.detail


def test_misp_without_config_is_inactive() -> None:
    verdict = MispIntel(IntelConfig()).lookup(SHA)
    assert verdict.hit is False
    assert "chua duoc cau hinh" in verdict.detail


def test_virustotal_hit_above_threshold() -> None:
    session = FakeSession(routes={"virustotal.com": lambda **kw: FakeResponse(payload={
        "data": {"attributes": {"last_analysis_stats": {"malicious": 42, "undetected": 20, "harmless": 0}}}
    })})
    verdict = VirusTotalIntel(CONFIG, session=session).lookup(SHA)
    assert verdict.hit is True
    assert "42/62" in verdict.detail


def test_virustotal_below_threshold_is_not_a_hit() -> None:
    session = FakeSession(routes={"virustotal.com": lambda **kw: FakeResponse(payload={
        "data": {"attributes": {"last_analysis_stats": {"malicious": 1, "undetected": 70}}}
    })})
    assert VirusTotalIntel(CONFIG, session=session).lookup(SHA).hit is False


def test_virustotal_unknown_sample() -> None:
    session = FakeSession(routes={"virustotal.com": lambda **kw: FakeResponse(status_code=404)})
    verdict = VirusTotalIntel(CONFIG, session=session).lookup(SHA)
    assert verdict.hit is False
    assert "chua biet" in verdict.detail


def test_virustotal_without_key_is_inactive() -> None:
    assert VirusTotalIntel(IntelConfig()).lookup(SHA).hit is False


def test_factory_skips_unconfigured_sources() -> None:
    assert build_intel_sources(IntelConfig()) == ()
    names = [s.name for s in build_intel_sources(CONFIG)]
    assert names == ["MISP", "VirusTotal"]
