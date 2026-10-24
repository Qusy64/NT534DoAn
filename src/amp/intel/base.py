"""Giao dien nguon threat intelligence."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from amp.models import IntelVerdict


@runtime_checkable
class ThreatIntelSource(Protocol):
    name: str

    def lookup(self, sha256: str) -> IntelVerdict:
        """Tra cuu mot ma bam; khong bao gio nem ngoai le ra ngoai."""
