"""Tap hop cac nguon threat intelligence dang bat."""

from __future__ import annotations

from amp.config import IntelConfig
from amp.intel.base import ThreatIntelSource
from amp.intel.misp import MispIntel
from amp.intel.virustotal import VirusTotalIntel


def build_intel_sources(config: IntelConfig) -> tuple[ThreatIntelSource, ...]:
    sources: list[ThreatIntelSource] = []
    if config.misp_url and config.misp_key:
        sources.append(MispIntel(config))
    if config.vt_api_key:
        sources.append(VirusTotalIntel(config))
    return tuple(sources)
