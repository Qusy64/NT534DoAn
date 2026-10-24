"""Tra cuu MISP - giu nguyen cach lam cua ban goc nhung co xu ly loi.

Ban goc goi ``misp.search(...)`` truc tiep trong ham ``response()`` cua
mitmproxy: MISP sap la ca proxy sap theo. O day loi mang chi lam nguon nay
tra ve "khong trung", kem ghi chu, va pipeline van chay tiep.
"""

from __future__ import annotations

from typing import Any, Mapping

from amp.config import IntelConfig
from amp.models import IntelVerdict

SEARCH_TYPES = ("sha256", "filename|sha256")


class MispIntel:
    name = "MISP"

    def __init__(self, config: IntelConfig, client: Any | None = None) -> None:
        self._config = config
        self._client = client

    def _ensure_client(self) -> Any | None:
        if self._client is not None:
            return self._client
        if not (self._config.misp_url and self._config.misp_key):
            return None
        try:  # pragma: no cover - can mang that
            from pymisp import PyMISP

            self._client = PyMISP(
                self._config.misp_url,
                self._config.misp_key,
                self._config.misp_verify_cert,
            )
        except Exception:
            return None
        return self._client

    def lookup(self, sha256: str) -> IntelVerdict:
        client = self._ensure_client()
        if client is None:
            return IntelVerdict(
                source=self.name, hit=False, detail="MISP chua duoc cau hinh hoac khong ket noi duoc"
            )
        matched: list[str] = []
        for attribute_type in SEARCH_TYPES:
            try:
                result = client.search("attributes", type_attribute=attribute_type, value=sha256)
            except Exception as exc:
                return IntelVerdict(source=self.name, hit=False, detail=f"Loi MISP: {exc}")
            attributes = _attributes_of(result)
            matched.extend(
                str(item.get("event_id", "")) for item in attributes if isinstance(item, Mapping)
            )
        if matched:
            return IntelVerdict(
                source=self.name,
                hit=True,
                score=1.0,
                detail=f"Trung {len(matched)} thuoc tinh trong MISP",
                references=tuple(sorted(set(filter(None, matched)))),
            )
        return IntelVerdict(source=self.name, hit=False, detail="Khong co trong MISP")


def _attributes_of(result: Any) -> list[Any]:
    if isinstance(result, Mapping):
        attributes = result.get("Attribute")
        if isinstance(attributes, list):
            return attributes
    return []
