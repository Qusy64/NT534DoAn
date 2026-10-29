"""Client CAPEv2 - cai tien so 1, thay the Cuckoo Sandbox v2.0.7.

Khac biet so voi ban Cuckoo cu trong ``legacy/cuckoo_socket_server.py``:

* Dung REST API ``/apiv2/...`` cua CAPEv2 thay vi goi lenh ``cuckoo submit``
  roi **doc file log** de biet khi nao xong (cach cu de rot task va khong
  chay song song duoc).
* Truyen mat khau archive thang vao ``options`` de CAPE tu giai nen trong may ao.
* Chuan hoa them ``ttps`` (MITRE ATT&CK) va ``CAPE.configs`` (C2, botnet id)
  - hai truong Cuckoo khong he co.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Iterable, Mapping

from amp.config import SandboxConfig
from amp.models import SandboxReport
from amp.sandbox.base import SandboxError

MIN_POLL_SECONDS = 1.0
TERMINAL_FAILURES = {"failed_analysis", "failed_processing", "failed_reporting", "banned"}
READY_STATES = {"reported", "completed"}
C2_KEYS = ("c2", "c2s", "address", "addresses", "domains", "urls", "cncs", "server")


def _first_task_id(data: Any) -> int | str:
    if isinstance(data, Mapping):
        ids = data.get("task_ids")
        if isinstance(ids, (list, tuple)) and ids:
            return ids[0]
        if "task_id" in data:
            return data["task_id"]
    raise SandboxError(f"CAPE tra ve du lieu khong hieu duoc: {data!r}")


def _as_tuple(values: Iterable[Any]) -> tuple[str, ...]:
    out: list[str] = []
    for value in values:
        if isinstance(value, str) and value and value not in out:
            out.append(value)
    return tuple(out)


def _extract_families(report: Mapping[str, Any]) -> tuple[str, ...]:
    detections = report.get("detections")
    families: list[str] = []
    if isinstance(detections, str):
        families.append(detections)
    elif isinstance(detections, list):
        for item in detections:
            if isinstance(item, Mapping):
                name = item.get("family") or item.get("name")
                if isinstance(name, str):
                    families.append(name)
            elif isinstance(item, str):
                families.append(item)
    for config in _cape_configs(report):
        # Khoa bat dau bang "_" (vd _associated_config_hashes) la du lieu noi bo
        # cua CAPE, khong phai ten ho ma doc.
        families.extend(k for k in config if isinstance(k, str) and not k.startswith("_"))
    return _as_tuple(families)


def _cape_configs(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    cape = report.get("CAPE") or report.get("cape") or {}
    configs = cape.get("configs") if isinstance(cape, Mapping) else None
    if isinstance(configs, list):
        return [c for c in configs if isinstance(c, Mapping)]
    return []


def _extract_c2(report: Mapping[str, Any]) -> tuple[str, ...]:
    """Lay IOC C2 tu cac config da duoc CAPE boc tach khoi bo nho."""
    found: list[str] = []
    for config in _cape_configs(report):
        for family_config in config.values():
            if not isinstance(family_config, Mapping):
                continue
            for key, value in family_config.items():
                if key.lower() not in C2_KEYS:
                    continue
                found.extend(_flatten_strings(value))
    return _as_tuple(found)


def _flatten_strings(value: Any) -> list[str]:
    """CAPE luu C2 khi la chuoi, khi la list, khi la list long list (LokiBot)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [s for item in value for s in _flatten_strings(item)]
    return []


def _extract_ttps(report: Mapping[str, Any]) -> tuple[str, ...]:
    ttps = report.get("ttps")
    collected: list[str] = []
    if isinstance(ttps, list):
        for item in ttps:
            if isinstance(item, Mapping):
                # CAPEv2 that: {"signature": .., "ttps": ["T1106", ..]};
                # ban cu / tu chinh: {"ttp": "T1055"} hoac {"id": ..}.
                collected.extend(_flatten_strings(item.get("ttps")))
                value = item.get("ttp") or item.get("id")
                if isinstance(value, str):
                    collected.append(value)
            elif isinstance(item, str):
                collected.append(item)
    elif isinstance(ttps, Mapping):
        collected.extend(k for k in ttps if isinstance(k, str))
    return _as_tuple(collected)


def normalise_cape_report(task_id: int | str, raw: Mapping[str, Any]) -> SandboxReport:
    """Chuyen bao cao JSON thuan cua CAPE sang kieu dung chung cua he thong."""
    info = raw.get("info") if isinstance(raw.get("info"), Mapping) else {}
    score = raw.get("malscore", info.get("score", 0.0))
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0.0
    signatures = tuple(
        s for s in (raw.get("signatures") or []) if isinstance(s, Mapping)
    )
    return SandboxReport(
        backend="cape",
        task_id=task_id,
        score=score,
        signatures=signatures,
        ttps=_extract_ttps(raw),
        malware_families=_extract_families(raw),
        c2_indicators=_extract_c2(raw),
        raw=raw,
    )


class CapeSandbox:
    """Goi CAPEv2 qua REST API v2."""

    name = "cape"

    def __init__(self, config: SandboxConfig, session: Any | None = None) -> None:
        self._config = config
        if session is None:  # pragma: no cover - duong chay that, test dung fake
            import requests

            session = requests.Session()
        self._session = session

    # ------------------------------------------------------------------ helpers
    @property
    def _headers(self) -> dict[str, str]:
        token = self._config.cape_token
        return {"Authorization": f"Token {token}"} if token else {}

    def _url(self, path: str) -> str:
        return f"{self._config.cape_url}{path}"

    def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        """Goi HTTP va quy moi loi mang ve ``SandboxError``.

        Nho vay ``Sandbox.analyze()`` chi co mot hop dong loi duy nhat, thay vi
        de ngoai le cua ``requests`` ro ri ra ngoai cho tung noi goi tu xu ly.
        """
        try:
            return getattr(self._session, method)(url, **kwargs)
        except SandboxError:
            raise
        except Exception as exc:
            raise SandboxError(f"Khong goi duoc CAPE ({method.upper()} {url}): {exc}") from exc

    @staticmethod
    def _unwrap(payload: Any) -> Any:
        if isinstance(payload, Mapping) and payload.get("error"):
            raise SandboxError(str(payload.get("error_value") or payload.get("error")))
        if isinstance(payload, Mapping) and "data" in payload:
            return payload["data"]
        return payload

    # ---------------------------------------------------------------------- API
    def submit(self, sample: Path | str, archive_password: str | None = None) -> int | str:
        """Nop mau vao CAPE; mat khau archive (neu co) di kem trong ``options``."""
        sample_path = Path(sample)
        options = ["procmemdump=1"]
        if archive_password:
            # CAPE dung chinh tham so nay de giai nen goi nen trong may ao.
            options.append(f"password={archive_password}")
        with open(sample_path, "rb") as handle:
            response = self._request(
                "post",
                self._url("/apiv2/tasks/create/file/"),
                files={"file": (sample_path.name, handle)},
                data={"options": ",".join(options)},
                headers=self._headers,
                timeout=120,
            )
        if getattr(response, "status_code", 200) >= 400:
            raise SandboxError(f"CAPE submit that bai: HTTP {response.status_code}")
        return _first_task_id(self._unwrap(response.json()))

    def status(self, task_id: int | str) -> str:
        response = self._request(
            "get",
            self._url(f"/apiv2/tasks/status/{task_id}/"),
            headers=self._headers,
            timeout=30,
        )
        if getattr(response, "status_code", 200) >= 400:
            raise SandboxError(f"CAPE status that bai: HTTP {response.status_code}")
        return str(self._unwrap(response.json()))

    def fetch_report(self, task_id: int | str) -> SandboxReport:
        response = self._request(
            "get",
            self._url(f"/apiv2/tasks/get/report/{task_id}/json/"),
            headers=self._headers,
            timeout=120,
        )
        if getattr(response, "status_code", 200) >= 400:
            raise SandboxError(f"CAPE report that bai: HTTP {response.status_code}")
        payload = response.json()
        if isinstance(payload, Mapping) and "data" in payload and "info" not in payload:
            payload = payload["data"]
        return normalise_cape_report(task_id, payload or {})

    def wait_for_report(self, task_id: int | str) -> SandboxReport:
        """Hoi trang thai dinh ky cho den khi CAPE bao da co bao cao."""
        deadline = time.monotonic() + max(0, self._config.timeout)
        while True:
            state = self.status(task_id)
            if state in TERMINAL_FAILURES:
                raise SandboxError(f"CAPE bao phan tich that bai: {state}")
            if state in READY_STATES:
                return self.fetch_report(task_id)
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"CAPE task {task_id} chua xong sau {self._config.timeout}s (trang thai: {state})"
                )
            # poll_interval = 0 tung lam vong lap quay 100% CPU va dap lien
            # tuc vao REST API cua CAPE cho den khi het han.
            time.sleep(max(self._config.poll_interval, MIN_POLL_SECONDS))

    def analyze(self, sample: Path | str, archive_password: str | None = None) -> SandboxReport:
        return self.wait_for_report(self.submit(sample, archive_password))
