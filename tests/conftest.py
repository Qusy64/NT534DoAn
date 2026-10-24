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
    _run(["7z", "a", "-tzip", "-mem=AES256", f"-p{SECRET}", str(path), str(work / "payload.exe")])
    return path


@pytest.fixture(scope="session")
def encrypted_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("sz")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "secret.7z"
    _run(["7z", "a", f"-p{SECRET}", str(path), str(work / "payload.exe")])
    return path


@pytest.fixture(scope="session")
def header_encrypted_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """7z -mhe=on: ca ten file ben trong cung bi ma hoa."""
    work = tmp_path_factory.mktemp("szh")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "secret_mhe.7z"
    _run(["7z", "a", "-mhe=on", f"-p{SECRET}", str(path), str(work / "payload.exe")])
    return path


@pytest.fixture(scope="session")
def plain_7z(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("sz2")
    (work / "payload.exe").write_bytes(PAYLOAD)
    path = work / "plain.7z"
    _run(["7z", "a", str(path), str(work / "payload.exe")])
    return path


@pytest.fixture(scope="session")
def not_an_archive(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("raw") / "sample.exe"
    path.write_bytes(PAYLOAD)
    return path
