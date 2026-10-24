"""Kiem thu buoc 'doc header' - phat hien file nen co mat khau ma KHONG giai nen.

Day la tien de cua cai tien so 2: proxy phai biet file co mat khau truoc khi
quyet dinh hoi nguoi dung, va phai biet dieu do that nhanh, khong duoc thu
brute-force hay giai nen toan bo.
"""

from __future__ import annotations

from pathlib import Path

from amp.archive.detect import inspect_archive, is_encrypted_archive


def test_plain_zip_is_archive_but_not_encrypted(plain_zip: Path) -> None:
    info = inspect_archive(plain_zip)
    assert info.is_archive is True
    assert info.archive_type == "zip"
    assert info.is_encrypted is False
    assert info.entry_count == 2


def test_zipcrypto_zip_detected_as_encrypted(zipcrypto_zip: Path) -> None:
    info = inspect_archive(zipcrypto_zip)
    assert info.archive_type == "zip"
    assert info.is_encrypted is True
    assert "payload.exe" in info.encrypted_entries


def test_aes_zip_detected_as_encrypted(aes_zip: Path) -> None:
    info = inspect_archive(aes_zip)
    assert info.archive_type == "zip"
    assert info.is_encrypted is True


def test_encrypted_7z_detected(encrypted_7z: Path) -> None:
    info = inspect_archive(encrypted_7z)
    assert info.archive_type == "7z"
    assert info.is_encrypted is True


def test_header_encrypted_7z_flags_header(header_encrypted_7z: Path) -> None:
    info = inspect_archive(header_encrypted_7z)
    assert info.archive_type == "7z"
    assert info.is_encrypted is True
    assert info.header_encrypted is True


def test_plain_7z_not_encrypted(plain_7z: Path) -> None:
    info = inspect_archive(plain_7z)
    assert info.archive_type == "7z"
    assert info.is_encrypted is False


def test_plain_executable_is_not_archive(not_an_archive: Path) -> None:
    info = inspect_archive(not_an_archive)
    assert info.is_archive is False
    assert info.is_encrypted is False


def test_truncated_zip_reports_error_without_raising(tmp_path: Path) -> None:
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"PK\x03\x04" + b"\x00" * 10)
    info = inspect_archive(broken)
    assert info.is_encrypted is False
    assert info.error is not None


def test_rar5_magic_recognised(tmp_path: Path) -> None:
    rar = tmp_path / "x.rar"
    rar.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 32)
    info = inspect_archive(rar)
    assert info.is_archive is True
    assert info.archive_type == "rar"


def test_detection_works_on_bytes_in_memory(zipcrypto_zip: Path) -> None:
    """Proxy giu file tren RAM nen phai doc duoc tu bytes."""
    assert is_encrypted_archive(zipcrypto_zip.read_bytes()) is True


def test_detection_on_bytes_of_plain_zip(plain_zip: Path) -> None:
    assert is_encrypted_archive(plain_zip.read_bytes()) is False


def test_empty_input_is_not_archive() -> None:
    assert is_encrypted_archive(b"") is False
