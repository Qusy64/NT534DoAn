"""Phat hien file nen va co ma hoa - chi doc header, khong giai nen.

Co so ky thuat:

* ZIP  - PKWARE APPNOTE.TXT, truong *general purpose bit flag*. Bit 0 = 1
  nghia la entry do bi ma hoa (ca ZipCrypto co dien lan WinZip AES).
  Python phoi bay truong nay qua ``ZipInfo.flag_bits``.
* 7z   - header co the bi ma hoa (``-mhe=on``). Khi do chi mo file da can
  mat khau; neu header con doc duoc thi hoi tiep ``needs_password()``.
* RAR  - nhan dien bang magic, hoi ``needs_password()`` neu co binary unrar.

Ham o day khong bao gio nem ngoai le ra ngoai: moi su co deu duoc goi vao
``ArchiveInfo.error`` de proxy con duong xu ly tiep.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import BinaryIO

from amp.models import ArchiveInfo

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR4_MAGIC = b"Rar!\x1a\x07\x00"
RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"

ZIP_ENCRYPTED_FLAG = 0x1          # bit 0 cua general purpose bit flag
MAGIC_READ_SIZE = 8

_NOT_ARCHIVE = ArchiveInfo(is_archive=False)


def _as_stream(source: Path | str | bytes | bytearray) -> BinaryIO:
    if isinstance(source, (bytes, bytearray)):
        return io.BytesIO(bytes(source))
    return open(source, "rb")  # noqa: SIM115 - caller dong qua context manager


def _read_magic(source: Path | str | bytes | bytearray) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        return bytes(source[:MAGIC_READ_SIZE])
    try:
        with open(source, "rb") as handle:
            return handle.read(MAGIC_READ_SIZE)
    except OSError:
        return b""


def sniff_type(source: Path | str | bytes | bytearray) -> str | None:
    """Doan loai file nen tu magic bytes. Tra ve None neu khong phai file nen."""
    magic = _read_magic(source)
    if not magic:
        return None
    if magic.startswith(RAR5_MAGIC) or magic.startswith(RAR4_MAGIC):
        return "rar"
    if magic.startswith(SEVENZIP_MAGIC):
        return "7z"
    if any(magic.startswith(m) for m in ZIP_MAGICS):
        return "zip"
    return None


def _inspect_zip(source: Path | str | bytes | bytearray) -> ArchiveInfo:
    stream = _as_stream(source)
    try:
        with zipfile.ZipFile(stream) as zf:
            entries = zf.infolist()
            encrypted = tuple(
                info.filename for info in entries if info.flag_bits & ZIP_ENCRYPTED_FLAG
            )
            return ArchiveInfo(
                is_archive=True,
                archive_type="zip",
                is_encrypted=bool(encrypted),
                encrypted_entries=encrypted,
                entry_count=len(entries),
            )
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
        return ArchiveInfo(is_archive=True, archive_type="zip", error=str(exc))
    finally:
        stream.close()


def _inspect_7z(source: Path | str | bytes | bytearray) -> ArchiveInfo:
    try:
        import py7zr
        from py7zr.exceptions import PasswordRequired
    except ImportError:  # pragma: no cover - chi xay ra khi thieu dependency
        return ArchiveInfo(is_archive=True, archive_type="7z", error="py7zr chua duoc cai")

    stream = _as_stream(source)
    try:
        with py7zr.SevenZipFile(stream, mode="r") as archive:
            names = tuple(archive.getnames())
            needs = bool(archive.needs_password())
            return ArchiveInfo(
                is_archive=True,
                archive_type="7z",
                is_encrypted=needs,
                encrypted_entries=names if needs else (),
                entry_count=len(names),
            )
    except PasswordRequired:
        # Header bi ma hoa (-mhe=on): khong doc noi ca danh sach ten file.
        return ArchiveInfo(
            is_archive=True,
            archive_type="7z",
            is_encrypted=True,
            header_encrypted=True,
        )
    except Exception as exc:  # py7zr nem nhieu loai loi khac nhau
        message = str(exc).lower()
        if "password" in message or "encrypt" in message:
            return ArchiveInfo(
                is_archive=True,
                archive_type="7z",
                is_encrypted=True,
                header_encrypted=True,
            )
        return ArchiveInfo(is_archive=True, archive_type="7z", error=str(exc))
    finally:
        stream.close()


def _inspect_rar(source: Path | str | bytes | bytearray) -> ArchiveInfo:
    try:
        import rarfile
    except ImportError:  # pragma: no cover
        return ArchiveInfo(is_archive=True, archive_type="rar", error="rarfile chua duoc cai")

    stream = _as_stream(source)
    try:
        with rarfile.RarFile(stream) as rf:
            entries = rf.infolist()
            encrypted = tuple(
                info.filename for info in entries if getattr(info, "needs_password", lambda: False)()
            )
            needs = bool(rf.needs_password() or encrypted)
            return ArchiveInfo(
                is_archive=True,
                archive_type="rar",
                is_encrypted=needs,
                encrypted_entries=encrypted,
                entry_count=len(entries),
            )
    except Exception as exc:
        message = str(exc).lower()
        if "password" in message or "encrypt" in message:
            return ArchiveInfo(
                is_archive=True,
                archive_type="rar",
                is_encrypted=True,
                header_encrypted=True,
            )
        # Khong co binary unrar hoac file cut: van bao la archive rar.
        return ArchiveInfo(is_archive=True, archive_type="rar", error=str(exc))
    finally:
        stream.close()


_INSPECTORS = {"zip": _inspect_zip, "7z": _inspect_7z, "rar": _inspect_rar}


def inspect_archive(source: Path | str | bytes | bytearray) -> ArchiveInfo:
    """Doc header cua ``source`` va mo ta tinh trang nen/ma hoa cua no."""
    archive_type = sniff_type(source)
    if archive_type is None:
        return _NOT_ARCHIVE
    return _INSPECTORS[archive_type](source)


def is_encrypted_archive(source: Path | str | bytes | bytearray) -> bool:
    """Rut gon cho proxy: file nay co phai archive co mat khau khong?"""
    return inspect_archive(source).is_encrypted
