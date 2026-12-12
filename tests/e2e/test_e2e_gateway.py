"""KIEM THU DAU-CUOI THAT: mitmdump that + CAPEv2 API that (gia lap) + HTTP that.

Khac voi test tich hop, o day **khong co mock nao trong tien trinh**:

* ``mitmdump`` chay nhu mot tien trinh rieng, nap dung addon that.
* Client goi qua proxy bang HTTP that (``requests`` voi ``proxies=``).
* Sandbox la mot may chu HTTP noi dung REST API ``/apiv2/...`` cua CAPEv2;
  addon that su gui file len va doc bao cao ve.

Nho vay neu luong co sai o bat ky mat ghep nao - header, form, phien, ma
HTTP, mat khau truyen sang sandbox - test o day se bat duoc.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

requests = pytest.importorskip("requests")

from tests.e2e.servers import (  # noqa: E402
    MALWARE_MARKER,
    free_port,
    make_cape_server,
    make_origin_server,
    wait_for_port,
)

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
ENTRY = SRC / "amp" / "proxy" / "mitm_entry.py"
def _tim_mitmdump() -> str:
    """shutil.which chi doc PATH; venv chua "activate" thi bin cua no khong
    nam trong PATH, nen phai tim them canh trinh thong dich dang chay."""
    # Uu tien ban nam CANH trinh thong dich dang chay, roi moi den PATH.
    # Lenh tren PATH co the thuoc mot moi truong khac va thieu dung nhung goi
    # ma addon can (vi du pymisp): khi do MISP im lang tu tat, rat kho thay.
    canh_python = Path(sys.executable).parent / "mitmdump"
    if canh_python.exists():
        return str(canh_python)
    return shutil.which("mitmdump") or "mitmdump"


MITMDUMP = _tim_mitmdump()

CLEAN_BYTES = b"Day la mot file tai lieu hoan toan binh thuong.\n" * 20
MALWARE_BYTES = b"MZ\x90\x00" + MALWARE_MARKER + b"\x00payload" * 50
PASSWORD = "BiMat@2026"

pytestmark = pytest.mark.e2e


# ---------------------------------------------------------------------- helpers
def _encrypted_zip(tmp_path: Path, inner_name: str, inner_bytes: bytes, password: str) -> bytes:
    work = tmp_path / f"mk-{inner_name}"
    work.mkdir(parents=True, exist_ok=True)
    (work / inner_name).write_bytes(inner_bytes)
    archive = work / "secret.zip"
    subprocess.run(
        ["zip", "-j", "-P", password, str(archive), str(work / inner_name)],
        check=True, capture_output=True,
    )
    return archive.read_bytes()


def _plain_zip(tmp_path: Path, inner_name: str, inner_bytes: bytes) -> bytes:
    path = tmp_path / "plain.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(inner_name, inner_bytes)
    return path.read_bytes()


def _session_id(html: str) -> str:
    match = re.search(r'name="session_id" value="([^"]+)"', html)
    assert match, f"Trang tra ve khong co form mat khau:\n{html[:400]}"
    return match.group(1)


class Gateway:
    """Boc tien trinh mitmdump that."""

    def __init__(
        self, env: dict[str, str], workdir: Path, extra_args: list[str] | None = None
    ) -> None:
        self.port = free_port()
        self.log = workdir / "mitmdump.log"
        self.confdir = workdir / "mitmconf"
        self._handle = subprocess.Popen(
            [MITMDUMP, "-s", str(ENTRY), "--listen-host", "127.0.0.1",
             "--listen-port", str(self.port),
             "--set", f"confdir={self.confdir}"] + (extra_args or []),
            env={**os.environ, **env, "PYTHONPATH": str(SRC)},
            stdout=self.log.open("w"), stderr=subprocess.STDOUT,
            cwd=str(REPO), start_new_session=True,
        )
        try:
            wait_for_port(self.port, timeout=40)
        except TimeoutError:
            raise AssertionError(
                f"mitmdump khong khoi dong duoc:\n{self.log.read_text()[-3000:]}"
            ) from None

    @property
    def proxies(self) -> dict[str, str]:
        url = f"http://127.0.0.1:{self.port}"
        return {"http": url, "https": url}

    def stop(self) -> None:
        if self._handle.poll() is None:
            os.killpg(os.getpgid(self._handle.pid), signal.SIGTERM)
            try:
                self._handle.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                os.killpg(os.getpgid(self._handle.pid), signal.SIGKILL)


# --------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def cape_state() -> dict:
    return {}


@pytest.fixture(scope="module")
def cape(cape_state: dict):
    server = make_cape_server(cape_state).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def artefacts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    tmp = tmp_path_factory.mktemp("artefacts")
    return {
        "clean": CLEAN_BYTES,
        "malware": MALWARE_BYTES,
        "enc_malware_zip": _encrypted_zip(tmp, "payload.exe", MALWARE_BYTES, PASSWORD),
        "enc_clean_zip": _encrypted_zip(tmp, "report.txt", CLEAN_BYTES, PASSWORD),
        "plain_malware_zip": _plain_zip(tmp, "payload.exe", MALWARE_BYTES),
    }


@pytest.fixture(scope="module")
def origin(artefacts: dict[str, bytes]):
    server = make_origin_server({
        "/clean.txt": (artefacts["clean"], "text/plain"),
        "/malware.exe": (artefacts["malware"], "application/octet-stream"),
        "/enc-malware.zip": (artefacts["enc_malware_zip"], "application/zip"),
        "/enc-clean.zip": (artefacts["enc_clean_zip"], "application/zip"),
        "/plain-malware.zip": (artefacts["plain_malware_zip"], "application/zip"),
        "/index.html": (b"<html><body>trang web binh thuong</body></html>", "text/html"),
    }).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def gateway(cape, tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("gw-rules")
    gw = Gateway(
        {
            "AMP_ML_ENABLED": "0",
            "AMP_SANDBOX_BACKEND": "cape",
            "AMP_CAPE_URL": cape.url,
            "AMP_CAPE_TOKEN": "E2E-TOKEN",
            "AMP_SANDBOX_TIMEOUT": "30",
            "AMP_SANDBOX_POLL_INTERVAL": "0",
            "AMP_QUARANTINE_DIR": str(workdir / "q"),
            "AMP_EXTRACT_DIR": str(workdir / "x"),
            "AMP_DEFAULT_PASSWORDS": "infected",
            "AMP_PROXY_UNLOCK_HOST": "amp.local",
        },
        workdir,
    )
    yield gw
    gw.stop()


def fetch(gateway: Gateway, url: str, **kwargs):
    return requests.get(url, proxies=gateway.proxies, timeout=90, **kwargs)


# ======================================================================= TESTS
def test_normal_web_page_is_untouched(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/index.html")
    assert response.status_code == 200
    assert "trang web binh thuong" in response.text


def test_clean_download_arrives_byte_identical(
    gateway: Gateway, origin, artefacts: dict[str, bytes]
) -> None:
    response = fetch(gateway, f"{origin.url}/clean.txt")
    assert response.status_code == 200
    assert response.content == artefacts["clean"]


def test_malicious_download_is_blocked_with_403(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/malware.exe")
    assert response.status_code == 403
    assert "bi chan" in response.text.lower()


def test_cape_really_received_the_sample(gateway: Gateway, origin, cape_state: dict) -> None:
    fetch(gateway, f"{origin.url}/malware.exe")
    assert cape_state["submissions"], "CAPE khong nhan duoc mau nao"
    last = cape_state["submissions"][-1]
    assert last["authorization"] == "Token E2E-TOKEN"
    assert last["body_size"] > len(MALWARE_BYTES)


def test_block_page_quotes_the_cape_findings(gateway: Gateway, origin) -> None:
    text = fetch(gateway, f"{origin.url}/malware.exe").text
    assert "Trojan.Win32.Stealer" in text
    assert "185.11.61.125:28978" in text          # C2 do CAPE boc tach
    assert "T1055" in text                         # MITRE ATT&CK


def test_plain_zip_is_unpacked_and_its_content_scanned(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/plain-malware.zip")
    assert response.status_code == 403


# -------------------------------------------------- CAI TIEN 2: zip co mat khau
def test_encrypted_zip_returns_a_password_form(gateway: Gateway, origin) -> None:
    response = fetch(gateway, f"{origin.url}/enc-malware.zip")
    assert response.status_code == 200
    assert 'type="password"' in response.text
    assert "secret.zip" in response.text or "enc-malware.zip" in response.text


def test_wrong_password_is_rejected_and_counted(gateway: Gateway, origin) -> None:
    page = fetch(gateway, f"{origin.url}/enc-malware.zip").text
    session = _session_id(page)
    first = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": "sai-mat-khau"},
        proxies=gateway.proxies, timeout=60,
    )
    assert "Con 4 lan thu" in first.text
    second = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": "van-sai"},
        proxies=gateway.proxies, timeout=60,
    )
    assert "Con 3 lan thu" in second.text


def test_correct_password_unlocks_and_blocks_malware_inside(
    gateway: Gateway, origin, cape_state: dict
) -> None:
    page = fetch(gateway, f"{origin.url}/enc-malware.zip").text
    session = _session_id(page)
    before = len(cape_state["submissions"])
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=90,
    )
    assert response.status_code == 403
    assert "Trojan.Win32.Stealer" in response.text
    assert len(cape_state["submissions"]) > before, "khong gui mau da giai nen sang CAPE"
    assert cape_state["submissions"][-1]["has_password_option"] is True


def test_correct_password_on_clean_archive_returns_the_file(
    gateway: Gateway, origin, artefacts: dict[str, bytes]
) -> None:
    page = fetch(gateway, f"{origin.url}/enc-clean.zip").text
    session = _session_id(page)
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": session, "password": PASSWORD},
        proxies=gateway.proxies, timeout=90,
    )
    assert response.status_code == 200
    assert response.headers.get("X-AMP-Verdict") == "allow"
    assert response.content == artefacts["enc_clean_zip"]   # tra dung file goc


def test_session_cannot_be_reused_after_success(gateway: Gateway, origin) -> None:
    page = fetch(gateway, f"{origin.url}/enc-clean.zip").text
    session = _session_id(page)
    requests.post("http://amp.local/amp/unlock",
                  data={"session_id": session, "password": PASSWORD},
                  proxies=gateway.proxies, timeout=90)
    again = requests.post("http://amp.local/amp/unlock",
                          data={"session_id": session, "password": PASSWORD},
                          proxies=gateway.proxies, timeout=60)
    assert again.status_code in (400, 410)


def test_forged_session_id_is_refused(gateway: Gateway) -> None:
    response = requests.post(
        "http://amp.local/amp/unlock",
        data={"session_id": "../../etc/passwd", "password": "x"},
        proxies=gateway.proxies, timeout=60,
    )
    assert response.status_code in (400, 410)
    assert "passwd" not in response.text.lower() or "het han" in response.text.lower()


def test_default_password_infected_needs_no_prompt(
    gateway: Gateway, origin, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Mau malware thuong duoc nen voi mat khau 'infected' - he thong tu mo."""
    tmp = tmp_path_factory.mktemp("infected")
    blob = _encrypted_zip(tmp, "payload.exe", MALWARE_BYTES, "infected")
    server = make_origin_server({"/infected.zip": (blob, "application/zip")}).start()
    try:
        response = fetch(gateway, f"{server.url}/infected.zip")
        assert response.status_code == 403
        assert 'type="password"' not in response.text
    finally:
        server.stop()
