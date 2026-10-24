"""KIEM THU DAU-CUOI tren HTTPS - che do thuc te cua phong lab.

Bo e2e dau tien chi chay HTTP thuong. Nhung trong thuc te gan nhu moi luot tai
file deu di qua HTTPS, va mitmproxy phai boc lop TLS ra thi addon moi nhin
thay duoc noi dung. Neu khau do hong thi ca he thong vo dung ma cac test HTTP
van xanh - nen phai co rieng nhom test nay.

Luong: client --TLS(CA cua mitmproxy)--> mitmdump --TLS(chung chi tu ky)--> origin
"""

from __future__ import annotations

import re
import time
import zipfile
from pathlib import Path

import pytest

requests = pytest.importorskip("requests")

from tests.e2e.servers import (  # noqa: E402
    MALWARE_MARKER,
    make_cape_server,
    make_tls_origin_server,
)
from tests.e2e.test_e2e_gateway import Gateway  # noqa: E402

pytestmark = pytest.mark.e2e

PASSWORD = "BiMat@2026"
MALWARE = b"MZ\x90\x00" + MALWARE_MARKER + b"\x00payload" * 50
CLEAN = b"tai lieu sach qua TLS\n" * 40
CA_WAIT_SECONDS = 20


@pytest.fixture(scope="module")
def cape():
    server = make_cape_server({}).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def tls_origin(tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("tls-origin")
    locked = workdir / "locked.zip"
    (workdir / "payload.exe").write_bytes(MALWARE)
    import subprocess

    subprocess.run(
        ["zip", "-j", "-P", PASSWORD, str(locked), str(workdir / "payload.exe")],
        check=True, capture_output=True,
    )
    plain = workdir / "plain.zip"
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("note.txt", CLEAN)

    server, _cert = make_tls_origin_server(
        {
            "/clean.txt": (CLEAN, "text/plain"),
            "/malware.exe": (MALWARE, "application/octet-stream"),
            "/locked.zip": (locked.read_bytes(), "application/zip"),
            "/plain.zip": (plain.read_bytes(), "application/zip"),
        },
        workdir,
    )
    server.start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def gateway(cape, tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("gw-https")
    gw = Gateway(
        {
            "AMP_ML_ENABLED": "0",
            "AMP_SANDBOX_BACKEND": "cape",
            "AMP_CAPE_URL": cape.url,
            "AMP_CAPE_TOKEN": "TLS",
            "AMP_SANDBOX_TIMEOUT": "60",
            "AMP_SANDBOX_POLL_INTERVAL": "1",
            "AMP_QUARANTINE_DIR": str(workdir / "q"),
            "AMP_EXTRACT_DIR": str(workdir / "x"),
            "AMP_DEFAULT_PASSWORDS": "",
            "AMP_PROXY_UNLOCK_HOST": "amp.local",
        },
        workdir,
        # origin dung chung chi tu ky -> proxy phai chap nhan nguoc len tren
        extra_args=["--ssl-insecure"],
    )
    # Cho mitmproxy sinh xong CA cua no.
    ca = gw.confdir / "mitmproxy-ca-cert.pem"
    deadline = time.monotonic() + CA_WAIT_SECONDS
    while not ca.is_file() and time.monotonic() < deadline:
        time.sleep(0.2)
    gw.ca_bundle = ca
    yield gw
    gw.stop()


def fetch(gateway: Gateway, url: str):
    return requests.get(
        url, proxies=gateway.proxies, verify=str(gateway.ca_bundle), timeout=120
    )


# ======================================================================= TESTS
def test_mitmproxy_generates_its_own_ca(gateway: Gateway) -> None:
    assert gateway.ca_bundle.is_file(), (
        "mitmproxy chua sinh duoc CA - may khach se khong tin tuong duoc proxy"
    )


def test_clean_file_over_https_arrives_intact(gateway: Gateway, tls_origin) -> None:
    response = fetch(gateway, f"{tls_origin.url}/clean.txt")
    assert response.status_code == 200
    assert response.content == CLEAN


def test_malware_over_https_is_blocked(gateway: Gateway, tls_origin) -> None:
    """Day la nhanh quan trong nhat: TLS khong duoc tro thanh diem mu."""
    response = fetch(gateway, f"{tls_origin.url}/malware.exe")
    assert response.status_code == 403
    assert "Trojan.Win32.Stealer" in response.text


def test_plain_zip_over_https_is_unpacked(gateway: Gateway, tls_origin) -> None:
    response = fetch(gateway, f"{tls_origin.url}/plain.zip")
    assert response.status_code == 200
    assert response.content != b""


def test_encrypted_zip_over_https_prompts_for_password(
    gateway: Gateway, tls_origin
) -> None:
    response = fetch(gateway, f"{tls_origin.url}/locked.zip")
    assert 'type="password"' in response.text


def test_full_unlock_flow_works_over_https(gateway: Gateway, tls_origin) -> None:
    page = fetch(gateway, f"{tls_origin.url}/locked.zip").text
    session = re.search(r'name="session_id" value="([^"]+)"', page).group(1)
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=120,
    )
    assert response.status_code == 403, response.text[:300]
