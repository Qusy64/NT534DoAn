"""Cau hinh tap trung, doc tu bien moi truong (.env).

Diem quan trong nhat cua file nay la co `ml_enabled`:

* `AMP_ML_ENABLED=0` -> "do an thuc hanh": pipeline chay bang luat (rule-based),
  khong import scikit-learn, khong can file model.
* `AMP_ML_ENABLED=1` -> "do an mon hoc": bat them 2 tang ML + tang hop nhat.

Nho vay cung mot ma nguon phuc vu duoc ca hai phien ban bao cao.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

_TRUE = {"1", "true", "yes", "on", "y"}


def _get(env: Mapping[str, str], key: str, default: str) -> str:
    value = env.get(key)
    return default if value is None or value.strip() == "" else value.strip()


def _as_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    return _get(env, key, "1" if default else "0").lower() in _TRUE


def _as_int(env: Mapping[str, str], key: str, default: int) -> int:
    try:
        return int(_get(env, key, str(default)))
    except ValueError:
        return default


def _policy(value: str) -> str:
    """Chinh sach khong hop le thi lui ve "warn" chu khong lui ve "allow"."""
    lowered = value.strip().lower()
    return lowered if lowered in SCAN_ERROR_POLICIES else "warn"


def _as_float(env: Mapping[str, str], key: str, default: float) -> float:
    try:
        return float(_get(env, key, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class MLConfig:
    """Tat ca thu lien quan den ML nam gon trong day - de tat ca cum."""

    enabled: bool = False
    block_threshold: float = 0.80
    warn_threshold: float = 0.45
    static_fastpath: bool = True
    static_fastpath_threshold: float = 0.95
    #: Khi mo hinh dong RAT chac mau sach (xac suat duoi nguong nay), ha quyet
    #: dinh CHAN xuong CANH BAO. 0.0 = tat han.
    #:
    #: Do tren du lieu that: ba cong cu Microsoft Sysinternals bi bo luat chan
    #: oan deu duoc mo hinh dong cham p <= 0,058, trong khi chi 4/140 mau ma doc
    #: nam duoi 0,10. Nen 0,10 cuu duoc ca ba ma chi ha cap 2,9% mau doc - va
    #: ha xuong CANH BAO chu khong phai cho qua.
    veto_threshold: float = 0.0
    model_dir: Path = Path("models")

    @property
    def static_model_path(self) -> Path:
        return self.model_dir / "static_pe.joblib"

    @property
    def dynamic_model_path(self) -> Path:
        return self.model_dir / "dynamic_behaviour.joblib"


@dataclass(frozen=True, slots=True)
class SandboxConfig:
    backend: str = "cape"
    cape_url: str = "http://127.0.0.1:8000"
    cape_token: str = ""
    cuckoo_url: str = "http://127.0.0.1:8090"
    cuckoo_token: str = ""
    timeout: int = 600
    poll_interval: int = 10


@dataclass(frozen=True, slots=True)
class IntelConfig:
    misp_url: str = ""
    misp_key: str = ""
    # Mac dinh BAT kiem tra chung chi. Phong lab dung chung chi tu ky thi
    # dat AMP_MISP_VERIFY_CERT=0 mot cach co y thuc trong .env.
    misp_verify_cert: bool = True
    vt_api_key: str = ""
    # Doi duoc de kiem thu e2e, hoac de tro sang proxy tuong thich VT noi bo.
    vt_url: str = "https://www.virustotal.com/api/v3/files/{sha256}"


@dataclass(frozen=True, slots=True)
class ArchiveConfig:
    quarantine_dir: Path = Path("data/quarantine")
    extract_dir: Path = Path("data/extracted")
    max_archive_mb: int = 100
    max_extracted_mb: int = 500
    max_entries: int = 500
    max_nested_depth: int = 3
    session_ttl: int = 900
    default_passwords: tuple[str, ...] = ()


#: Lam gi khi he thong KHONG quet duoc file (sandbox chet, het gio, loi).
#: - "warn"  : hien trang canh bao, de nguoi dung tu quyet dinh  (mac dinh)
#: - "block" : chan han - an toan nhat nhung chan ca luu luong binh thuong
#: - "allow" : cho qua - KHONG khuyen nghi, chi de doi chieu voi he thong cu
SCAN_ERROR_POLICIES = ("warn", "block", "allow")


@dataclass(frozen=True, slots=True)
class Settings:
    ml: MLConfig = field(default_factory=MLConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    intel: IntelConfig = field(default_factory=IntelConfig)
    archive: ArchiveConfig = field(default_factory=ArchiveConfig)
    unlock_host: str = "amp.local"
    on_scan_error: str = "warn"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        passwords = tuple(
            p.strip()
            for p in _get(env, "AMP_DEFAULT_PASSWORDS", "infected").split(",")
            if p.strip()
        )
        return cls(
            ml=MLConfig(
                enabled=_as_bool(env, "AMP_ML_ENABLED", False),
                block_threshold=_as_float(env, "AMP_ML_BLOCK_THRESHOLD", 0.80),
                warn_threshold=_as_float(env, "AMP_ML_WARN_THRESHOLD", 0.45),
                static_fastpath=_as_bool(env, "AMP_ML_STATIC_FASTPATH", True),
                static_fastpath_threshold=_as_float(
                    env, "AMP_ML_STATIC_FASTPATH_THRESHOLD", 0.95
                ),
                veto_threshold=_as_float(env, "AMP_ML_VETO_THRESHOLD", 0.0),
                model_dir=Path(_get(env, "AMP_MODEL_DIR", "models")),
            ),
            sandbox=SandboxConfig(
                backend=_get(env, "AMP_SANDBOX_BACKEND", "cape").lower(),
                cape_url=_get(env, "AMP_CAPE_URL", "http://127.0.0.1:8000").rstrip("/"),
                cape_token=_get(env, "AMP_CAPE_TOKEN", ""),
                cuckoo_url=_get(env, "AMP_CUCKOO_URL", "http://127.0.0.1:8090").rstrip("/"),
                cuckoo_token=_get(env, "AMP_CUCKOO_TOKEN", ""),
                timeout=_as_int(env, "AMP_SANDBOX_TIMEOUT", 600),
                poll_interval=_as_int(env, "AMP_SANDBOX_POLL_INTERVAL", 10),
            ),
            intel=IntelConfig(
                misp_url=_get(env, "AMP_MISP_URL", "").rstrip("/"),
                misp_key=_get(env, "AMP_MISP_KEY", ""),
                misp_verify_cert=_as_bool(env, "AMP_MISP_VERIFY_CERT", True),
                vt_api_key=_get(env, "AMP_VT_API_KEY", ""),
                vt_url=_get(
                    env, "AMP_VT_URL", "https://www.virustotal.com/api/v3/files/{sha256}"
                ),
            ),
            archive=ArchiveConfig(
                quarantine_dir=Path(_get(env, "AMP_QUARANTINE_DIR", "data/quarantine")),
                extract_dir=Path(_get(env, "AMP_EXTRACT_DIR", "data/extracted")),
                max_archive_mb=_as_int(env, "AMP_MAX_ARCHIVE_MB", 100),
                max_extracted_mb=_as_int(env, "AMP_MAX_EXTRACTED_MB", 500),
                max_entries=_as_int(env, "AMP_MAX_ARCHIVE_ENTRIES", 500),
                max_nested_depth=_as_int(env, "AMP_MAX_NESTED_DEPTH", 3),
                session_ttl=_as_int(env, "AMP_SESSION_TTL", 900),
                default_passwords=passwords,
            ),
            unlock_host=_get(env, "AMP_PROXY_UNLOCK_HOST", "amp.local"),
            on_scan_error=_policy(_get(env, "AMP_ON_SCAN_ERROR", "warn")),
        )
