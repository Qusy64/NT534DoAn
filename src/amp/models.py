"""Kieu du lieu bat bien dung chung cho toan bo pipeline.

Moi dataclass deu `frozen=True`: cac tang xu ly khong duoc sua doi ket qua cua
tang truoc, chi tao ban sao moi (`dataclasses.replace`). Nho vay ta luon truy
nguoc duoc quyet dinh cuoi cung da hinh thanh tu nhung bang chung nao.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Sequence


class Decision(str, Enum):
    """Ket luan cuoi cung tra ve cho proxy."""

    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"
    NEED_PASSWORD = "need_password"
    ERROR = "error"


class Stage(str, Enum):
    """Tang da dua ra ket luan - dung de giai thich va de ve so do bao cao."""

    ARCHIVE = "archive"
    THREAT_INTEL = "threat_intel"
    ML_STATIC = "ml_static"
    SANDBOX = "sandbox"
    ML_DYNAMIC = "ml_dynamic"
    RULES = "rules"
    FUSION = "fusion"


def _freeze(mapping: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return MappingProxyType(dict(mapping or {}))


@dataclass(frozen=True, slots=True)
class FileArtifact:
    """Mot file cu the dang duoc xem xet (file goc hoac file da giai nen)."""

    path: str
    filename: str
    size: int
    sha256: str
    media_type: str = "application/octet-stream"
    from_archive: str | None = None
    depth: int = 0


@dataclass(frozen=True, slots=True)
class ArchiveInfo:
    """Ket qua doc header mot file nen - KHONG can giai nen."""

    is_archive: bool
    archive_type: str | None = None          # zip | rar | 7z
    is_encrypted: bool = False
    encrypted_entries: tuple[str, ...] = ()
    entry_count: int = 0
    header_encrypted: bool = False           # True = ten file cung bi ma hoa (RAR -hp / 7z -mhe)
    error: str | None = None


@dataclass(frozen=True, slots=True)
class IntelVerdict:
    """Ket qua tra cuu threat intelligence (MISP / VirusTotal)."""

    source: str
    hit: bool
    score: float = 0.0                       # 0.0 - 1.0
    detail: str = ""
    references: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SandboxReport:
    """Bao cao sandbox da chuan hoa - CAPEv2 va Cuckoo deu quy ve dang nay."""

    backend: str
    task_id: int | str
    score: float = 0.0
    signatures: tuple[Mapping[str, Any], ...] = ()
    ttps: tuple[str, ...] = ()
    malware_families: tuple[str, ...] = ()
    c2_indicators: tuple[str, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw", _freeze(self.raw))


@dataclass(frozen=True, slots=True)
class ScoreCard:
    """Diem so cua mot tang danh gia, kem ly do de hien thi cho nguoi dung."""

    stage: Stage
    probability: float                        # 0.0 (sach) - 1.0 (doc hai)
    label: str
    reasons: tuple[str, ...] = ()
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Ket qua tong hop tra ve cho mitmproxy."""

    decision: Decision
    artifact: FileArtifact | None = None
    scores: tuple[ScoreCard, ...] = ()
    deciding_stage: Stage | None = None
    confidence: float = 0.0
    summary: str = ""
    session_id: str | None = None
    ml_enabled: bool = False

    def with_score(self, card: ScoreCard) -> "AnalysisResult":
        """Tra ve ban sao moi co them mot the diem (khong sua doi ban goc)."""
        return replace(self, scores=self.scores + (card,))

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.BLOCK

    def reason_lines(self) -> tuple[str, ...]:
        lines: list[str] = []
        for card in self.scores:
            if not card.enabled:
                continue
            lines.extend(card.reasons)
        return tuple(lines)
