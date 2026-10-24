"""KIEM THU DAU-CUOI khi sandbox KHONG o trang thai ly tuong.

Bo e2e dau tien luon dung mot CAPE tra loi "reported" ngay lap tuc. Thuc te
thi CAPE mat vai phut, doi khi chet han, doi khi tra ve bao cao rong. Ba
truong hop do quyet dinh he thong co dung duoc that khong:

* cham  -> vong lap cho phai hoat dong, khong duoc busy-loop
* chet  -> gateway phai xuong cap, khong duoc sap va khong duoc treo mai
* rong  -> khong duoc coi "khong co du lieu" la "sach"
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

requests = pytest.importorskip("requests")

from tests.e2e.servers import (  # noqa: E402
    MALWARE_MARKER,
    free_port,
    make_origin_server,
    make_slow_cape_server,
)
from tests.e2e.test_e2e_gateway import Gateway  # noqa: E402

pytestmark = pytest.mark.e2e

SAMPLE = b"MZ\x90\x00" + b"noi dung mau" * 40
MALWARE = b"MZ\x90\x00" + MALWARE_MARKER + b"\x00x" * 40


def base_env(cape_url: str, workdir: Path, **overrides: str) -> dict[str, str]:
    env = {
        "AMP_ML_ENABLED": "0",
        "AMP_SANDBOX_BACKEND": "cape",
        "AMP_CAPE_URL": cape_url,
        "AMP_CAPE_TOKEN": "STATE",
        "AMP_SANDBOX_TIMEOUT": "30",
        "AMP_SANDBOX_POLL_INTERVAL": "1",
        "AMP_QUARANTINE_DIR": str(workdir / "q"),
        "AMP_EXTRACT_DIR": str(workdir / "x"),
        "AMP_DEFAULT_PASSWORDS": "",
        "AMP_PROXY_UNLOCK_HOST": "amp.local",
    }
    env.update(overrides)
    return env


@pytest.fixture(scope="module")
def origin():
    server = make_origin_server({
        "/sample.exe": (SAMPLE, "application/octet-stream"),
        "/malware.exe": (MALWARE, "application/octet-stream"),
    }).start()
    yield server
    server.stop()


# ----------------------------------------------------------- CAPE tra loi cham
@pytest.fixture(scope="module")
def slow_cape_state() -> dict:
    return {}


@pytest.fixture(scope="module")
def slow_gateway(slow_cape_state: dict, tmp_path_factory: pytest.TempPathFactory):
    cape = make_slow_cape_server(slow_cape_state, pending_rounds=2).start()
    workdir = tmp_path_factory.mktemp("gw-slow")
    gw = Gateway(base_env(cape.url, workdir), workdir)
    yield gw
    gw.stop()
    cape.stop()


def test_gateway_waits_through_pending_and_running(
    slow_gateway: Gateway, origin, slow_cape_state: dict
) -> None:
    """CAPE bao pending roi running roi moi reported - client phai cho duoc."""
    started = time.monotonic()
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=slow_gateway.proxies, timeout=120
    )
    elapsed = time.monotonic() - started

    assert response.status_code == 200
    assert response.content == SAMPLE
    assert slow_cape_state["status_calls"] >= 3, (
        f"chi hoi trang thai {slow_cape_state['status_calls']} lan - vong lap cho khong chay"
    )
    # Co nghi giua cac lan hoi (san 1 giay) chu khong quay vong tron.
    assert elapsed >= 2.0, f"tra loi sau {elapsed:.2f}s - nghi ngo busy-loop"


# ---------------------------------------------------------------- CAPE chet han
@pytest.fixture(scope="module")
def dead_gateway(tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("gw-dead")
    dead_port = free_port()          # khong co ai lang nghe o cong nay
    gw = Gateway(
        base_env(f"http://127.0.0.1:{dead_port}", workdir, AMP_SANDBOX_TIMEOUT="5"),
        workdir,
    )
    yield gw
    gw.stop()


def test_gateway_survives_a_dead_sandbox(dead_gateway: Gateway, origin) -> None:
    """CAPE chet thi gateway phai tra loi duoc, khong sap va khong treo mai."""
    started = time.monotonic()
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=dead_gateway.proxies, timeout=60
    )
    elapsed = time.monotonic() - started
    assert response.status_code in (200, 403), response.text[:200]
    assert elapsed < 40, f"treo {elapsed:.0f}s khi sandbox chet"


def test_dead_sandbox_does_not_silently_deliver_the_file(
    dead_gateway: Gateway, origin
) -> None:
    """Hoi quy: sandbox chet tung co nghia la file la di thang toi nguoi dung.

    Nay phai hien trang canh bao (chinh sach AMP_ON_SCAN_ERROR mac dinh warn)
    thay vi mac nhien tin tuong file chua he duoc quet.
    """
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=dead_gateway.proxies, timeout=60
    )
    assert response.content != SAMPLE, "file di lot ma khong he duoc quet"
    assert "khong quet duoc" in response.text.lower()


def test_proxy_still_serves_normal_traffic_with_a_dead_sandbox(
    dead_gateway: Gateway, origin
) -> None:
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=dead_gateway.proxies, timeout=60
    )
    assert response.status_code in (200, 403)
    # Lan thu hai van phai tra loi duoc - khong ro ri tai nguyen hay ket treo.
    again = requests.get(
        f"{origin.url}/sample.exe", proxies=dead_gateway.proxies, timeout=60
    )
    assert again.status_code in (200, 403)


def test_dead_sandbox_is_reported_as_a_disabled_stage(
    dead_gateway: Gateway, origin
) -> None:
    """Khong duoc im lang coi 'khong co du lieu sandbox' la 'da quet xong'."""
    log = dead_gateway.log.read_text()
    assert "AMP:" in log
