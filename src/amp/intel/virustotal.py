"""Tra cuu VirusTotal theo ma bam (khong upload file).

Chi gui SHA256 - khong bao gio gui noi dung file len dich vu ben ngoai, vi
file co the chua du lieu nguoi dung.
"""

from __future__ import annotations

from typing import Any, Mapping

from amp.config import IntelConfig
from amp.models import IntelVerdict

VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
MALICIOUS_THRESHOLD = 5


class VirusTotalIntel:
    name = "VirusTotal"

    def __init__(self, config: IntelConfig, session: Any | None = None) -> None:
        self._config = config
        self._session = session

    def lookup(self, sha256: str) -> IntelVerdict:
        if not self._config.vt_api_key:
            return IntelVerdict(source=self.name, hit=False, detail="Chua cau hinh VT_API_KEY")
        session = self._session
        if session is None:  # pragma: no cover - can mang that
            import requests

            session = requests.Session()
        try:
            response = session.get(
                VT_URL.format(sha256=sha256),
                headers={"x-apikey": self._config.vt_api_key},
                timeout=30,
            )
        except Exception as exc:
            return IntelVerdict(source=self.name, hit=False, detail=f"Loi VirusTotal: {exc}")

        status = getattr(response, "status_code", 200)
        if status == 404:
            return IntelVerdict(source=self.name, hit=False, detail="VirusTotal chua biet mau nay")
        if status >= 400:
            return IntelVerdict(source=self.name, hit=False, detail=f"VirusTotal tra ve HTTP {status}")

        stats = _last_analysis_stats(response.json())
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values() if isinstance(v, (int, float))) or 1
        score = (malicious + suspicious) / total
        return IntelVerdict(
            source=self.name,
            hit=malicious >= MALICIOUS_THRESHOLD,
            score=score,
            detail=f"{malicious}/{total} engine danh gia la doc hai",
        )


def _last_analysis_stats(payload: Any) -> Mapping[str, Any]:
    if isinstance(payload, Mapping):
        data = payload.get("data")
        if isinstance(data, Mapping):
            attributes = data.get("attributes")
            if isinstance(attributes, Mapping):
                stats = attributes.get("last_analysis_stats")
                if isinstance(stats, Mapping):
                    return stats
    return {}
