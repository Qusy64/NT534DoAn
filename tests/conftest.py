"""Fixture dung chung: tao san cac file nen that de kiem thu."""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path

import pytest

PAYLOAD = b"MZ\x90\x00" + b"this-is-a-fake-pe-payload" * 40
SECRET = "S3cret!"


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True)


# py7zr va pyzipper deu la dependency BAT BUOC (requirements.txt), nen tao file
# nen bang chung thay vi goi binary "7z". Binary do khong co san o moi may -
# vi du may CAPE khong cai duoc p7zip qua apt - va khi thieu no thi 48 bai test
# bao loi FileNotFound, trong khi ban than tinh nang van chay tot.
def _make_7z(path: Path, source: Path, password: str | None = None,
             header_encryption: bool = False) -> None:
    try:
        import py7zr

        kw = {"password": password} if password else {}
        if header_encryption:
            kw["header_encryption"] = True
        with py7zr.SevenZipFile(path, "w", **kw) as archive:
            archive.write(source, source.name)
    except Exception:                               # du phong: dung binary 7z
        cmd = ["7z", "a"]
        if header_encryption:
            cmd.append("-mhe=on")
        if password:
            cmd.append(f"-p{password}")
        _run(cmd + [str(path), str(source)])


def _make_aes_zip(path: Path, source: Path, password: str) -> None:
    """ZIP ma hoa WinZip AES-256 - stdlib zipfile KHONG giai nen duoc."""
    try:
        import pyzipper

        with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED,
                                 encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(password.encode())
            archive.writestr(source.name, source.read_bytes())
    except Exception:
        _run(["7z", "a", "-tzip", "-mem=AES256", f"-p{password}",
              str(path), str(source)])


@pytest.fixture(scope="session")
def payload_bytes() -> bytes:
    return PAYLOAD


@pytest.fixture(scope="session")
def secret() -> str:
    return SECRET


@pytest.fixture(scope="session")
def plain_zip(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("arch") / "plain.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "hello")
        zf.writestr("payload.exe", PAYLOAD)
    return path


@pytest.fixture(scope="session")
def zipcrypto_zip(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """ZIP ma hoa kieu ZipCrypto co dien (zip -P)."""
    work = tmp_path_factory.mktemp("zc")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "zipcrypto.zip"
    _run(["zip", "-j", "-P", SECRET, str(path), str(work / "payload.exe")])
    return path


@pytest.fixture(scope="session")
def aes_zip(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """ZIP ma hoa AES-256 (WinZip AES) - stdlib zipfile KHONG giai nen duoc."""
    work = tmp_path_factory.mktemp("aes")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "aes.zip"
    _make_aes_zip(path, work / "payload.exe", SECRET)
    return path


@pytest.fixture(scope="session")
def encrypted_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("sz")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "secret.7z"
    _make_7z(path, work / "payload.exe", password=SECRET)
    return path


@pytest.fixture(scope="session")
def header_encrypted_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """7z -mhe=on: ca ten file ben trong cung bi ma hoa."""
    work = tmp_path_factory.mktemp("szh")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "secret_mhe.7z"
    _make_7z(path, work / "payload.exe", password=SECRET, header_encryption=True)
    return path


@pytest.fixture(scope="session")
def plain_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("sz2")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "plain.7z"
    _make_7z(path, work / "payload.exe")
    return path


@pytest.fixture(scope="session")
def not_an_archive(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("raw") / "sample.exe"
    path.write_bytes(PAYLOAD)
    return path
