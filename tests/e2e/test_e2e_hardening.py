"""KIEM THU DAU-CUOI cho cac nhanh phong thu ma bo e2e dau tien con bo sot.

Audit lai bo e2e cu cho thay no moi phu duong di "dep": HTTP thuong, ZIP,
CAPE tra loi ngay. Mot gateway that se gap: file qua lon, zip long zip, 7z,
CAPE cham hoac chet, nhieu nguoi tai cung luc, phien het han. Day la nhung
nhanh do - chay tren tien trinh mitmdump that nhu cac test e2e khac.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import re
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

requests = pytest.importorskip("requests")

from tests.e2e.servers import (  # noqa: E402
    MALWARE_MARKER,
    make_cape_server,
    make_origin_server,
    make_slow_cape_server,
    make_virustotal_server,
)
from tests.e2e.test_e2e_gateway import Gateway  # noqa: E402

pytestmark = pytest.mark.e2e

PASSWORD = "BiMat@2026"
MALWARE = b"MZ\x90\x00" + MALWARE_MARKER + b"\x00payload" * 50
CLEAN = b"tai lieu binh thuong\n" * 50


# ----------------------------------------------------------------- tien ich
def plain_zip(tmp: Path, name: str, data: bytes) -> bytes:
    path = tmp / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(name, data)
    return path.read_bytes()


def nested_zip(tmp: Path, depth: int, payload: bytes) -> bytes:
    """Tao zip long nhau ``depth`` lop, trong cung la ``payload``."""
    blob = payload
    name = "payload.exe"
    for level in range(depth):
        path = tmp / f"nest{level}.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr(name, blob)
        blob = path.read_bytes()
        name = f"inner{level}.zip"
    return blob


def encrypted_7z(tmp: Path, data: bytes, password: str) -> bytes:
    work = tmp / "sz"
    work.mkdir(parents=True, exist_ok=True)
    (work / "payload.exe").write_bytes(data)
    archive = work / "locked.7z"
    archive.unlink(missing_ok=True)
    try:
        # py7zr la dependency bat buoc; binary "7z" thi khong co o moi may.
        import py7zr

        with py7zr.SevenZipFile(archive, "w", password=password) as sz:
            sz.write(work / "payload.exe", "payload.exe")
    except Exception:
        subprocess.run(
            ["7z", "a", f"-p{password}", str(archive), str(work / "payload.exe")],
            check=True, capture_output=True,
        )
    return archive.read_bytes()


def session_id_of(html: str) -> str:
    match = re.search(r'name="session_id" value="([^"]+)"', html)
    assert match, f"khong tim thay form mat khau:\n{html[:300]}"
    return match.group(1)


# ----------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def cape_state() -> dict:
    return {}


@pytest.fixture(scope="module")
def cape(cape_state: dict):
    server = make_cape_server(cape_state).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def payloads(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    tmp = tmp_path_factory.mktemp("payloads")
    return {
        "oversize": b"X" * (3 * 1024 * 1024),
        "nested2": nested_zip(tmp / "n2" if (tmp / "n2").mkdir() or True else tmp, 2, MALWARE),
        "nested4": nested_zip(tmp / "n4" if (tmp / "n4").mkdir() or True else tmp, 4, MALWARE),
        "sevenzip": encrypted_7z(tmp, MALWARE, PASSWORD),
        "clean_zip": plain_zip(tmp, "report.txt", CLEAN),
        "malware": MALWARE,
        "clean": CLEAN,
    }


@pytest.fixture(scope="module")
def origin(payloads: dict[str, bytes]):
    server = make_origin_server({
        "/oversize.bin": (payloads["oversize"], "application/octet-stream"),
        "/nested2.zip": (payloads["nested2"], "application/zip"),
        "/nested4.zip": (payloads["nested4"], "application/zip"),
        "/locked.7z": (payloads["sevenzip"], "application/x-7z-compressed"),
        "/clean.zip": (payloads["clean_zip"], "application/zip"),
        "/malware.exe": (payloads["malware"], "application/octet-stream"),
        "/clean.txt": (payloads["clean"], "text/plain"),
    }).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def virustotal():
    known_bad = {hashlib.sha256(MALWARE).hexdigest()}
    server = make_virustotal_server(known_bad).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def gateway(cape, virustotal, tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("gw-hardening")
    gw = Gateway(
        {
            "AMP_ML_ENABLED": "0",
            "AMP_SANDBOX_BACKEND": "cape",
            "AMP_CAPE_URL": cape.url,
            "AMP_CAPE_TOKEN": "HARDEN",
            "AMP_SANDBOX_TIMEOUT": "60",
            "AMP_SANDBOX_POLL_INTERVAL": "1",
            "AMP_QUARANTINE_DIR": str(workdir / "q"),
            "AMP_EXTRACT_DIR": str(workdir / "x"),
            "AMP_MAX_ARCHIVE_MB": "2",
            "AMP_MAX_NESTED_DEPTH": "3",
            "AMP_SESSION_TTL": "3",
            "AMP_DEFAULT_PASSWORDS": "",
            "AMP_PROXY_UNLOCK_HOST": "amp.local",
            "AMP_VT_API_KEY": "fake-key",
            "AMP_VT_URL": virustotal.url + "/files/{sha256}",
        },
        workdir,
    )
    gw.quarantine_dir = workdir / "q"
    yield gw
    gw.stop()


def fetch(gateway: Gateway, url: str, **kwargs):
    return requests.get(url, proxies=gateway.proxies, timeout=120, **kwargs)


# ======================================================================= TESTS
# --------------------------------------------------- file qua lon (fail-open)
def test_oversized_file_is_not_delivered_unscanned(
    gateway: Gateway, origin, payloads: dict[str, bytes]
) -> None:
    """Hoi quy CRITICAL: file vuot nguong quet tung di thang toi nguoi dung."""
    response = fetch(gateway, f"{origin.url}/oversize.bin")
    assert response.content != payloads["oversize"]
    assert "qua lon" in response.text.lower()


# ------------------------------------------------------- goi nen long nhau
def test_zip_inside_zip_is_unpacked_and_blocked(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/nested2.zip")
    assert response.status_code == 403, response.text[:300]


def test_nesting_deeper_than_the_limit_is_flagged(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/nested4.zip")
    assert response.status_code == 200
    assert "khong quet" in response.text.lower() or "vuot gioi han" in response.text.lower()


# -------------------------------------------------------------- dinh dang 7z
def test_encrypted_7z_also_asks_for_a_password(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/locked.7z")
    assert 'type="password"' in response.text


def test_encrypted_7z_unlocks_and_blocks_the_payload(gateway: Gateway, origin) -> None:
    session = session_id_of(fetch(gateway, f"{origin.url}/locked.7z").text)
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=120,
    )
    assert response.status_code == 403, response.text[:300]


# ------------------------------------------------------------- threat intel
def test_virustotal_hit_blocks_without_touching_the_sandbox(
    gateway: Gateway, origin, cape_state: dict
) -> None:
    before = len(cape_state.get("submissions", []))
    response = fetch(gateway, f"{origin.url}/malware.exe")
    assert response.status_code == 403
    assert "VirusTotal" in response.text
    assert len(cape_state.get("submissions", [])) == before, (
        "da trung threat intel ma van ton 3 phut detonate"
    )


def test_blocked_response_names_the_layer_that_decided(
    gateway: Gateway, origin
) -> None:
    """Trang HTML khong noi duoc TANG NAO da chan - header phai noi.

    Can cho phep do do ben truoc mau doi ma bam: khi threat intel truot, phai
    chung minh duoc tang nao that su da chan thay no, chu khong doan tu chu
    nghia trong trang.
    """
    response = fetch(gateway, f"{origin.url}/malware.exe")
    assert response.status_code == 403
    assert response.headers.get("X-AMP-Verdict") == "block"
    assert response.headers.get("X-AMP-Stage") == "threat_intel"


# ---------------------------------------------------------------- phien het han
def test_expired_session_cannot_be_unlocked(gateway: Gateway, origin) -> None:
    session = session_id_of(fetch(gateway, f"{origin.url}/locked.7z").text)
    time.sleep(4)                      # AMP_SESSION_TTL = 3 giay
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=60,
    )
    assert "het han" in response.text.lower()


# --------------------------------------------------------------- dong thoi
def test_parallel_downloads_do_not_interfere(gateway: Gateway, origin) -> None:
    """He thong cu dung bien report_id tang dan trong bo nho - hai luot tai
    cung luc la lech bao cao. Ban moi phai chiu duoc tai song song."""
    urls = [f"{origin.url}/clean.txt", f"{origin.url}/nested2.zip",
            f"{origin.url}/clean.zip", f"{origin.url}/nested2.zip",
            f"{origin.url}/clean.txt", f"{origin.url}/clean.zip"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        responses = list(pool.map(lambda u: fetch(gateway, u), urls))
    codes = [r.status_code for r in responses]
    assert codes == [200, 403, 200, 403, 200, 200], codes


def test_parallel_wrong_passwords_all_count(gateway: Gateway, origin) -> None:
    """Hoi quy: bo dem nhap sai tung bi dua, 8 lan thu song song chi tinh 1."""
    session = session_id_of(fetch(gateway, f"{origin.url}/locked.7z").text)

    def guess(index: int):
        return requests.post(
            "http://amp.local/amp/unlock",
            data={"session_id": session, "password": f"doan-{index}"},
            proxies=gateway.proxies, timeout=60,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(guess, range(8)))

    final = guess(99)
    # Qua 5 lan -> phien bi chan han, khong con cho doan tiep.
    assert "chan" in final.text.lower() or "het han" in final.text.lower(), final.text[:300]


# ------------------------------------------------------ don dep kho cach ly
def test_quarantine_is_emptied_after_a_blocked_unlock(
    gateway: Gateway, origin
) -> None:
    session = session_id_of(fetch(gateway, f"{origin.url}/locked.7z").text)
    requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=120,
    )
    assert not (gateway.quarantine_dir / session).exists(), (
        "file doc hai van nam lai trong kho cach ly sau khi da chan"
    )
