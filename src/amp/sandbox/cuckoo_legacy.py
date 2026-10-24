"""Client Cuckoo Sandbox v2.0.7 - giu lai de **doi chieu** trong bao cao.

He thong moi mac dinh dung CAPEv2. Backend nay ton tai de:

* chay lai duoc kich ban demo cu khi can so sanh ket qua,
* chung minh rang viec doi sandbox chi la doi mot adapter.

Khac ban goc trong ``legacy/cuckoo_socket_server.py``: o day dung REST API
``/tasks/view/<id>`` de biet task da xong thay vi doc file ``cuckoo.log``.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Mapping

from amp.config import SandboxConfig
from amp.models import SandboxReport
from amp.sandbox.base import SandboxError

READY_STATES = {"reported", "completed"}
FAILED_STATES = {"failed_analysis", "failed_processing", "failed_reporting"}


def normalise_cuckoo_report(task_id: int | str, raw: Mapping[str, Any]) -> SandboxReport:
    info = raw.get("info") if isinstance(raw.get("info"), Mapping) else {}
    try:
        score = float(info.get("score", 0.0))
    except (TypeError, ValueError):
        score = 0.0
    signatures = tuple(s for s in (raw.get("signatures") or []) if isinstance(s, Mapping))
    families: list[str] = []
    for signature in signatures:
        for family in signature.get("families") or []:
            if isinstance(family, str) and family not in families:
                families.append(family)
    return SandboxReport(
        backend="cuckoo",
        task_id=task_id,
        score=score,
        signatures=signatures,
        ttps=(),                      # Cuckoo 2.0.7 khong anh xa MITRE ATT&CK
        malware_families=tuple(families),
        c2_indicators=(),             # Cuckoo khong co config extractor
        raw=raw,
    )


class CuckooSandbox:
    name = "cuckoo"

    def __init__(self, config: SandboxConfig, session: Any | None = None) -> None:
        self._config = config
        if session is None:  # pragma: no cover
            import requests

            session = requests.Session()
        self._session = session

    @property
    def _headers(self) -> dict[str, str]:
        token = self._config.cuckoo_token
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _url(self, path: str) -> str:
        return f"{self._config.cuckoo_url}{path}"

    def submit(self, sample: Path | str, archive_password: str | None = None) -> int | str:
        sample_path = Path(sample)
        data = {}
        if archive_password:
            data["options"] = f"password={archive_password}"
        with open(sample_path, "rb") as handle:
            response = self._session.post(
                self._url("/tasks/create/file"),
                files={"file": (sample_path.name, handle)},
                data=data,
                headers=self._headers,
                timeout=120,
            )
        payload = response.json()
        task_id = payload.get("task_id") if isinstance(payload, Mapping) else None
        if task_id is None:
            raise SandboxError(f"Cuckoo tra ve du lieu la: {payload!r}")
        return task_id

    def status(self, task_id: int | str) -> str:
        response = self._session.get(
            self._url(f"/tasks/view/{task_id}"), headers=self._headers, timeout=30
        )
        payload = response.json() or {}
        task = payload.get("task", {}) if isinstance(payload, Mapping) else {}
        return str(task.get("status", "unknown"))

    def fetch_report(self, task_id: int | str) -> SandboxReport:
        response = self._session.get(
            self._url(f"/tasks/report/{task_id}"), headers=self._headers, timeout=120
        )
        return normalise_cuckoo_report(task_id, response.json() or {})

    def wait_for_report(self, task_id: int | str) -> SandboxReport:
        deadline = time.monotonic() + max(0, self._config.timeout)
        while True:
            state = self.status(task_id)
            if state in FAILED_STATES:
                raise SandboxError(f"Cuckoo bao that bai: {state}")
            if state in READY_STATES:
                return self.fetch_report(task_id)
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Cuckoo task {task_id} qua han (trang thai: {state})")
            if self._config.poll_interval:
                time.sleep(self._config.poll_interval)

    def analyze(self, sample: Path | str, archive_password: str | None = None) -> SandboxReport:
        return self.wait_for_report(self.submit(sample, archive_password))
