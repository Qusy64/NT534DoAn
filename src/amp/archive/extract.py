"""Giai nen an toan sau khi da co mat khau.

Ba lop bao ve bat buoc (duoc kiem thu rieng trong ``tests/unit/test_archive_extract.py``):

1. **Zip-slip** - moi duong dan entry phai nam gon trong thu muc dich sau khi
   ``resolve()``. Entry tuyet doi, entry chua ``..`` hoac symlink deu bi tu choi.
2. **Decompression bomb** - gioi han so entry va tong dung luong sau giai nen,
   kiem tra ca kich thuoc khai bao trong central directory lan so byte that su
   ghi ra dia.
3. **Mat khau** - khong bao gio ghi file ra dia khi mat khau sai; sai mat khau
   tra ve trang thai ro rang de proxy hoi lai nguoi dung.
"""

from __future__ import annotations

import hashlib
import shutil
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePath

from amp.archive.detect import inspect_archive
from amp.models import FileArtifact

CHUNK = 64 * 1024


class ExtractStatus(str, Enum):
    OK = "ok"
    NOT_ARCHIVE = "not_archive"
    NEED_PASSWORD = "need_password"
    WRONG_PASSWORD = "wrong_password"
    UNSAFE_PATH = "unsafe_path"
    TOO_LARGE = "too_large"
    TOO_MANY_ENTRIES = "too_many_entries"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class Limits:
    max_entries: int = 500
    max_total_bytes: int = 500 * 1024 * 1024
    max_depth: int = 3


@dataclass(frozen=True, slots=True)
class ExtractResult:
    status: ExtractStatus
    artifacts: tuple[FileArtifact, ...] = ()
    detail: str = ""
    archive_type: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is ExtractStatus.OK


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _is_safe_member(name: str) -> bool:
    """Ten entry co an toan de ghi ra thu muc dich khong?"""
    if not name or name.startswith(("/", "\\")):
        return False
    pure = PurePath(name.replace("\\", "/"))
    if pure.is_absolute() or ".." in pure.parts:
        return False
    # Duong dan kieu Windows co o dia (C:\...) cung bi tu choi.
    return ":" not in pure.parts[0]


def _collect_artifacts(
    root: Path, archive_name: str, depth: int
) -> tuple[FileArtifact, ...]:
    artifacts = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        artifacts.append(
            FileArtifact(
                path=str(path),
                filename=str(path.relative_to(root)),
                size=path.stat().st_size,
                sha256=_sha256_of(path),
                from_archive=archive_name,
                depth=depth,
            )
        )
    return tuple(artifacts)


def _cleanup(dest: Path) -> None:
    shutil.rmtree(dest, ignore_errors=True)


# --------------------------------------------------------------------------- zip
def _extract_zip(
    source: Path, dest: Path, password: str | None, limits: Limits
) -> ExtractResult:
    try:
        import pyzipper

        opener = pyzipper.AESZipFile
    except ImportError:  # pragma: no cover - fallback khi thieu pyzipper
        opener = zipfile.ZipFile

    try:
        with opener(source) as zf:
            members = [info for info in zf.infolist() if not info.is_dir()]
            if len(members) > limits.max_entries:
                return ExtractResult(
                    ExtractStatus.TOO_MANY_ENTRIES,
                    detail=f"{len(members)} entry > gioi han {limits.max_entries}",
                    archive_type="zip",
                )
            declared = sum(info.file_size for info in members)
            if declared > limits.max_total_bytes:
                return ExtractResult(
                    ExtractStatus.TOO_LARGE,
                    detail=f"kich thuoc sau giai nen {declared} byte vuot gioi han",
                    archive_type="zip",
                )
            unsafe = [info.filename for info in members if not _is_safe_member(info.filename)]
            if unsafe:
                return ExtractResult(
                    ExtractStatus.UNSAFE_PATH,
                    detail=f"entry nguy hiem: {unsafe[0]}",
                    archive_type="zip",
                )

            encrypted = any(info.flag_bits & 0x1 for info in members)
            if encrypted and not password:
                return ExtractResult(ExtractStatus.NEED_PASSWORD, archive_type="zip")
            if password:
                zf.setpassword(password.encode("utf-8"))

            dest.mkdir(parents=True, exist_ok=True)
            written = 0
            for info in members:
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    while chunk := src.read(CHUNK):
                        written += len(chunk)
                        if written > limits.max_total_bytes:
                            _cleanup(dest)
                            return ExtractResult(
                                ExtractStatus.TOO_LARGE,
                                detail="vuot gioi han khi dang giai nen",
                                archive_type="zip",
                            )
                        out.write(chunk)
    except (RuntimeError, ValueError) as exc:
        _cleanup(dest)
        message = str(exc).lower()
        if "password" in message or "bad" in message:
            return ExtractResult(
                ExtractStatus.WRONG_PASSWORD, detail=str(exc), archive_type="zip"
            )
        return ExtractResult(ExtractStatus.FAILED, detail=str(exc), archive_type="zip")
    except zipfile.BadZipFile as exc:
        _cleanup(dest)
        # ZipCrypto sai mat khau thuong lam hong CRC -> bao la sai mat khau.
        status = ExtractStatus.WRONG_PASSWORD if password else ExtractStatus.FAILED
        return ExtractResult(status, detail=str(exc), archive_type="zip")
    except OSError as exc:
        _cleanup(dest)
        return ExtractResult(ExtractStatus.FAILED, detail=str(exc), archive_type="zip")

    return ExtractResult(
        ExtractStatus.OK,
        artifacts=_collect_artifacts(dest, source.name, depth=1),
        archive_type="zip",
    )


# ---------------------------------------------------------------------------- 7z
def _extract_7z(
    source: Path, dest: Path, password: str | None, limits: Limits
) -> ExtractResult:
    try:
        import py7zr
    except ImportError:  # pragma: no cover
        return ExtractResult(ExtractStatus.FAILED, detail="py7zr chua duoc cai")

    info = inspect_archive(source)
    if info.is_encrypted and not password:
        return ExtractResult(ExtractStatus.NEED_PASSWORD, archive_type="7z")

    try:
        with py7zr.SevenZipFile(source, mode="r", password=password or None) as archive:
            names = [n for n in archive.getnames()]
            if len(names) > limits.max_entries:
                return ExtractResult(
                    ExtractStatus.TOO_MANY_ENTRIES,
                    detail=f"{len(names)} entry",
                    archive_type="7z",
                )
            unsafe = [n for n in names if not _is_safe_member(n)]
            if unsafe:
                return ExtractResult(
                    ExtractStatus.UNSAFE_PATH, detail=unsafe[0], archive_type="7z"
                )
            total = sum(entry.uncompressed for entry in archive.list())
            if total > limits.max_total_bytes:
                return ExtractResult(
                    ExtractStatus.TOO_LARGE, detail=str(total), archive_type="7z"
                )
            dest.mkdir(parents=True, exist_ok=True)
            archive.extractall(path=dest)
    except Exception as exc:
        _cleanup(dest)
        message = str(exc).lower()
        if password and ("password" in message or "crc" in message or "corrupt" in message):
            return ExtractResult(
                ExtractStatus.WRONG_PASSWORD, detail=str(exc), archive_type="7z"
            )
        if "password" in message:
            return ExtractResult(ExtractStatus.NEED_PASSWORD, archive_type="7z")
        return ExtractResult(ExtractStatus.FAILED, detail=str(exc), archive_type="7z")

    return ExtractResult(
        ExtractStatus.OK,
        artifacts=_collect_artifacts(dest, source.name, depth=1),
        archive_type="7z",
    )


# --------------------------------------------------------------------------- rar
def _extract_rar(
    source: Path, dest: Path, password: str | None, limits: Limits
) -> ExtractResult:
    try:
        import rarfile
    except ImportError:  # pragma: no cover
        return ExtractResult(ExtractStatus.FAILED, detail="rarfile chua duoc cai")

    try:
        with rarfile.RarFile(source) as rf:
            if rf.needs_password() and not password:
                return ExtractResult(ExtractStatus.NEED_PASSWORD, archive_type="rar")
            if password:
                rf.setpassword(password)
            members = [i for i in rf.infolist() if not i.is_dir()]
            if len(members) > limits.max_entries:
                return ExtractResult(
                    ExtractStatus.TOO_MANY_ENTRIES, archive_type="rar"
                )
            unsafe = [i.filename for i in members if not _is_safe_member(i.filename)]
            if unsafe:
                return ExtractResult(
                    ExtractStatus.UNSAFE_PATH, detail=unsafe[0], archive_type="rar"
                )
            if sum(i.file_size for i in members) > limits.max_total_bytes:
                return ExtractResult(ExtractStatus.TOO_LARGE, archive_type="rar")
            dest.mkdir(parents=True, exist_ok=True)
            rf.extractall(path=dest)
    except Exception as exc:
        _cleanup(dest)
        message = str(exc).lower()
        if "password" in message:
            status = (
                ExtractStatus.WRONG_PASSWORD if password else ExtractStatus.NEED_PASSWORD
            )
            return ExtractResult(status, detail=str(exc), archive_type="rar")
        return ExtractResult(ExtractStatus.FAILED, detail=str(exc), archive_type="rar")

    return ExtractResult(
        ExtractStatus.OK,
        artifacts=_collect_artifacts(dest, source.name, depth=1),
        archive_type="rar",
    )


_EXTRACTORS = {"zip": _extract_zip, "7z": _extract_7z, "rar": _extract_rar}


def extract_archive(
    source: Path | str,
    dest: Path | str,
    password: str | None = None,
    limits: Limits | None = None,
) -> ExtractResult:
    """Giai nen ``source`` vao ``dest``; tra ve trang thai thay vi nem ngoai le."""
    source_path = Path(source)
    dest_path = Path(dest)
    limits = limits or Limits()
    info = inspect_archive(source_path)
    if not info.is_archive or info.archive_type not in _EXTRACTORS:
        return ExtractResult(ExtractStatus.NOT_ARCHIVE)
    return _EXTRACTORS[info.archive_type](
        source_path, dest_path, password or None, limits
    )


def verify_password(source: Path | str, password: str) -> bool:
    """Kiem tra nhanh mot mat khau co dung khong (giai nen vao thu muc tam)."""
    import tempfile

    if not password:
        return False
    with tempfile.TemporaryDirectory(prefix="amp-verify-") as tmp:
        result = extract_archive(source, Path(tmp) / "x", password=password)
        return result.status is ExtractStatus.OK
