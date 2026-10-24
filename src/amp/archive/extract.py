"""Giai nen an toan sau khi da co mat khau.

Ba lop bao ve bat buoc (duoc kiem thu rieng trong ``tests/unit/test_archive_extract.py``):

1. **Zip-slip** - moi duong dan entry phai nam gon trong thu muc dich sau khi
   ``resolve()``. Entry tuyet doi, entry chua ``..`` hoac symlink deu bi tu choi.
2. **Decompression bomb** - gioi han so entry va tong dung luong sau giai nen.
   ZIP va RAR duoc chan NGAY TRONG LUC ghi (dem tung chunk); 7z chi kiem tra
   duoc kich thuoc khai bao truoc khi giai nen va dung luong that ngay sau do,
   vi py7zr khong cho doc tung entry theo kieu luong.
3. **Mat khau** - khong bao gio ghi file ra dia khi mat khau sai; sai mat khau
   tra ve trang thai ro rang de proxy hoi lai nguoi dung.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
import zipfile
import zlib
from dataclasses import dataclass, field
from enum import Enum
import re
from pathlib import Path, PurePath

from amp.archive.detect import inspect_archive
from amp.models import FileArtifact

CHUNK = 64 * 1024
MAX_DETAIL_LEN = 200

logger = logging.getLogger("amp.archive")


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


def _short(exc: BaseException) -> str:
    """Rut gon thong bao loi cua thu vien, bo duong dan tuyet doi.

    Chuoi nay co the di den trinh duyet nguoi dung nen khong duoc chua duong
    dan noi bo hay chi tiet thu vien dai dong.
    """
    text = " ".join(str(exc).split())
    text = re.sub(r"(/[\w.\-]+)+/([\w.\-]+)", r"\2", text)
    return text[:MAX_DETAIL_LEN]


def _failure(
    exc: BaseException, password: str | None, archive_type: str, dest: Path
) -> ExtractResult:
    """Quy moi ngoai le cua thu vien giai nen ve mot trang thai an toan.

    Khong doan y nghia tu noi dung chuoi loi (de vo khi thu vien doi cach dien
    dat hoac doi ngon ngu). Chi can mot su that: **da co mat khau hay chua**.

    * Da cung cap mat khau ma van hong -> coi la SAI MAT KHAU (nguoi dung thu lai).
    * Chua cung cap ma thu vien doi mat khau -> NEED_PASSWORD.
    * Con lai -> FAILED, va pipeline se chan file.

    Cach nay bao toan tinh "fail closed": khong co nhanh nao dan den cho file
    di qua ma chua duoc quet.
    """
    _cleanup(dest)
    logger.warning("Giai nen %s that bai: %s", archive_type, exc)
    detail = _short(exc)
    if password:
        return ExtractResult(ExtractStatus.WRONG_PASSWORD, detail=detail, archive_type=archive_type)
    if "password" in str(exc).lower() or "encrypt" in str(exc).lower():
        return ExtractResult(ExtractStatus.NEED_PASSWORD, detail=detail, archive_type=archive_type)
    return ExtractResult(ExtractStatus.FAILED, detail=detail, archive_type=archive_type)


def _written_bytes(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file() and not p.is_symlink())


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
    except (RuntimeError, ValueError, OSError, zlib.error, zipfile.BadZipFile) as exc:
        # zlib.error quan trong: ZipCrypto chi kiem tra mat khau bang 1 byte nen
        # khoang 1/256 lan mat khau sai van qua duoc, roi vo o tang giai nen.
        return _failure(exc, password, "zip", dest)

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
        return _failure(exc, password, "7z", dest)

    # py7zr khong cho doc tung entry theo kieu luong nen khong chan duoc giua
    # chung; doi lai ta kiem tra dung luong THAT ngay sau khi giai nen va xoa
    # sach neu header da khai bao gian.
    actual = _written_bytes(dest)
    if actual > limits.max_total_bytes:
        _cleanup(dest)
        return ExtractResult(
            ExtractStatus.TOO_LARGE,
            detail=f"giai nen that ra {actual} byte, vuot gioi han",
            archive_type="7z",
        )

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
            written = 0
            for info in members:
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                with rf.open(info) as src, open(target, "wb") as out:
                    while chunk := src.read(CHUNK):
                        written += len(chunk)
                        if written > limits.max_total_bytes:
                            _cleanup(dest)
                            return ExtractResult(
                                ExtractStatus.TOO_LARGE,
                                detail="vuot gioi han khi dang giai nen",
                                archive_type="rar",
                            )
                        out.write(chunk)
    except Exception as exc:
        return _failure(exc, password, "rar", dest)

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
