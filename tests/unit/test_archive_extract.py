"""Kiem thu giai nen an toan sau khi nguoi dung cung cap mat khau.

Giai nen la buoc nguy hiem nhat cua cai tien so 2: ta dang chu dong mo mot
goi do nguoi la gui den. Cac test duoi day rang buoc ba thu: dung mat khau,
khong cho ghi ra ngoai thu muc dich (zip-slip), va khong cho no bung qua lon.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from amp.archive.extract import ExtractStatus, Limits, extract_archive, verify_password


def test_extract_plain_zip_without_password(plain_zip: Path, tmp_path: Path) -> None:
    result = extract_archive(plain_zip, tmp_path / "out")
    assert result.status is ExtractStatus.OK
    assert {Path(a.filename).name for a in result.artifacts} == {"readme.txt", "payload.exe"}


def test_extract_zipcrypto_with_correct_password(
    zipcrypto_zip: Path, tmp_path: Path, secret: str, payload_bytes: bytes
) -> None:
    result = extract_archive(zipcrypto_zip, tmp_path / "out", password=secret)
    assert result.status is ExtractStatus.OK
    extracted = Path(result.artifacts[0].path)
    assert extracted.read_bytes() == payload_bytes


def test_extract_zipcrypto_with_wrong_password(zipcrypto_zip: Path, tmp_path: Path) -> None:
    result = extract_archive(zipcrypto_zip, tmp_path / "out", password="khong-dung")
    assert result.status is ExtractStatus.WRONG_PASSWORD
    assert result.artifacts == ()


def test_extract_encrypted_zip_without_password_asks_for_one(
    zipcrypto_zip: Path, tmp_path: Path
) -> None:
    result = extract_archive(zipcrypto_zip, tmp_path / "out")
    assert result.status is ExtractStatus.NEED_PASSWORD


def test_extract_aes_zip_with_correct_password(
    aes_zip: Path, tmp_path: Path, secret: str, payload_bytes: bytes
) -> None:
    result = extract_archive(aes_zip, tmp_path / "out", password=secret)
    assert result.status is ExtractStatus.OK
    assert Path(result.artifacts[0].path).read_bytes() == payload_bytes


def test_extract_aes_zip_wrong_password(aes_zip: Path, tmp_path: Path) -> None:
    result = extract_archive(aes_zip, tmp_path / "out", password="sai-roi")
    assert result.status is ExtractStatus.WRONG_PASSWORD


def test_extract_encrypted_7z(
    encrypted_7z: Path, tmp_path: Path, secret: str, payload_bytes: bytes
) -> None:
    result = extract_archive(encrypted_7z, tmp_path / "out", password=secret)
    assert result.status is ExtractStatus.OK
    assert Path(result.artifacts[0].path).read_bytes() == payload_bytes


def test_extract_7z_wrong_password(encrypted_7z: Path, tmp_path: Path) -> None:
    result = extract_archive(encrypted_7z, tmp_path / "out", password="sai")
    assert result.status is ExtractStatus.WRONG_PASSWORD


def test_zip_slip_entry_is_rejected(tmp_path: Path) -> None:
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../../etc/pwned.txt", "owned")
    result = extract_archive(evil, tmp_path / "out")
    assert result.status is ExtractStatus.UNSAFE_PATH
    assert not (tmp_path.parent / "etc" / "pwned.txt").exists()


def test_absolute_path_entry_is_rejected(tmp_path: Path) -> None:
    evil = tmp_path / "abs.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("/tmp/pwned.txt", "owned")
    result = extract_archive(evil, tmp_path / "out")
    assert result.status is ExtractStatus.UNSAFE_PATH


def test_too_many_entries_is_rejected(tmp_path: Path) -> None:
    many = tmp_path / "many.zip"
    with zipfile.ZipFile(many, "w") as zf:
        for index in range(20):
            zf.writestr(f"f{index}.txt", "x")
    result = extract_archive(many, tmp_path / "out", limits=Limits(max_entries=5))
    assert result.status is ExtractStatus.TOO_MANY_ENTRIES


def test_decompression_bomb_is_rejected(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.bin", b"\x00" * (3 * 1024 * 1024))
    result = extract_archive(bomb, tmp_path / "out", limits=Limits(max_total_bytes=1024 * 1024))
    assert result.status is ExtractStatus.TOO_LARGE


def test_verify_password_true_and_false(zipcrypto_zip: Path, secret: str) -> None:
    assert verify_password(zipcrypto_zip, secret) is True
    assert verify_password(zipcrypto_zip, "khong-phai") is False


def test_verify_password_on_7z(encrypted_7z: Path, secret: str) -> None:
    assert verify_password(encrypted_7z, secret) is True
    assert verify_password(encrypted_7z, "nope") is False


def test_artifacts_carry_sha256_and_size(plain_zip: Path, tmp_path: Path) -> None:
    result = extract_archive(plain_zip, tmp_path / "out")
    for artifact in result.artifacts:
        assert len(artifact.sha256) == 64
        assert artifact.size > 0
        assert artifact.from_archive == plain_zip.name
        assert artifact.depth == 1


def test_unsupported_input_returns_not_archive(not_an_archive: Path, tmp_path: Path) -> None:
    result = extract_archive(not_an_archive, tmp_path / "out")
    assert result.status is ExtractStatus.NOT_ARCHIVE


@pytest.mark.parametrize("password", ["", None])
def test_blank_password_treated_as_absent(zipcrypto_zip: Path, tmp_path: Path, password) -> None:
    result = extract_archive(zipcrypto_zip, tmp_path / "out", password=password)
    assert result.status is ExtractStatus.NEED_PASSWORD


# ----------------------------------------------------- truong hop bien khac
@pytest.mark.parametrize(
    "name",
    [
        "../escape.txt", "../../etc/passwd", "/etc/passwd", "\\\\server\\share",
        "C:/Windows/evil.dll", "", "a/../../b",
    ],
)
def test_unsafe_member_names_are_recognised(name: str) -> None:
    """Bo loc ten entry - dung chung cho zip/7z/rar."""
    from amp.archive.extract import _is_safe_member

    assert _is_safe_member(name) is False


@pytest.mark.parametrize("name", ["a.txt", "folder/a.txt", "a/b/c/d.bin", "ten co dau.txt"])
def test_safe_member_names_are_accepted(name: str) -> None:
    from amp.archive.extract import _is_safe_member

    assert _is_safe_member(name) is True


def test_7z_entry_limit(tmp_path: Path) -> None:
    import py7zr

    archive = tmp_path / "many.7z"
    with py7zr.SevenZipFile(archive, "w") as sz:
        for index in range(8):
            sz.writestr("x", f"f{index}.txt")
    result = extract_archive(archive, tmp_path / "out", limits=Limits(max_entries=3))
    assert result.status is ExtractStatus.TOO_MANY_ENTRIES


def test_7z_size_limit(tmp_path: Path) -> None:
    import py7zr

    archive = tmp_path / "big.7z"
    with py7zr.SevenZipFile(archive, "w") as sz:
        sz.writestr("A" * 300_000, "big.txt")
    result = extract_archive(archive, tmp_path / "out", limits=Limits(max_total_bytes=1000))
    assert result.status is ExtractStatus.TOO_LARGE


def test_malformed_rar_does_not_raise(tmp_path: Path) -> None:
    """File RAR hong hoac thieu binary unrar: tra ve trang thai, khong nem ngoai le."""
    rar = tmp_path / "x.rar"
    rar.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 64)
    result = extract_archive(rar, tmp_path / "out")
    assert result.archive_type == "rar"
    # Khong co file nao lay ra duoc -> pipeline se xep vao nhom "unscannable".
    assert result.artifacts == ()


def test_verify_password_rejects_empty_password(zipcrypto_zip: Path) -> None:
    assert verify_password(zipcrypto_zip, "") is False


def test_directory_entries_are_ignored(tmp_path: Path) -> None:
    archive = tmp_path / "dirs.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("folder/", "")
        zf.writestr("folder/inner.txt", "noi dung")
    result = extract_archive(archive, tmp_path / "out")
    assert result.status is ExtractStatus.OK
    assert [a.filename for a in result.artifacts] == ["folder/inner.txt"]


def test_nested_directories_are_preserved(tmp_path: Path) -> None:
    archive = tmp_path / "deep.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("a/b/c/deep.txt", "x")
    result = extract_archive(archive, tmp_path / "out")
    assert result.ok
    assert Path(result.artifacts[0].path).read_text() == "x"


# ------------------------------------------------------- hoi quy (regression)
def test_zipcrypto_check_byte_collision_does_not_crash(tmp_path: Path) -> None:
    """Hoi quy: ZipCrypto chi kiem tra mat khau bang MOT byte.

    Khoang 1/256 mat khau sai van qua duoc byte kiem tra do, sau do du lieu
    giai ra la rac va tang giai nen nem ``zlib.error`` - mot loai ngoai le
    khong phai OSError/RuntimeError/ValueError. Truoc khi sua, ngoai le nay
    bay thang ra ngoai va lam sap request cua nguoi dung.

    Fixture ``zipcrypto_collision.zip`` duoc tao san va co dinh de mat khau
    'wrong312' luon roi dung vao nhanh nay (neu tao zip moi moi lan chay thi
    header ma hoa doi, test se chi thinh thoang cham vao loi).
    """
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "zipcrypto_collision.zip"
    result = extract_archive(fixture, tmp_path / "out", password="wrong312")
    assert result.status is ExtractStatus.WRONG_PASSWORD
    assert result.artifacts == ()
    assert not (tmp_path / "out").exists()


def test_the_collision_fixture_still_opens_with_the_right_password(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "zipcrypto_collision.zip"
    result = extract_archive(fixture, tmp_path / "out", password="S3cret!")
    assert result.status is ExtractStatus.OK
    assert len(result.artifacts) == 1


def test_error_detail_does_not_leak_absolute_paths(tmp_path: Path) -> None:
    """Chuoi loi co the di den trinh duyet nguoi dung - khong duoc lo duong dan."""
    from amp.archive.extract import _short

    text = _short(OSError("khong mo duoc /home/hau/Downloads/quarantine/abc/secret.zip"))
    assert "/home/hau" not in text
    assert "secret.zip" in text
