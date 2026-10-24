"""KIEM THU DAU-CUOI cho cong tac ML: cung mot he thong, hai che do.

Chay hai tien trinh mitmdump that tren cung mot mau:

* ``AMP_ML_ENABLED=0`` -> ban "do an thuc hanh": khong co the diem ML nao.
* ``AMP_ML_ENABLED=1`` -> ban "do an mon hoc": co the diem ML tinh (dung
  dung file ``models/static_pe.joblib`` da huan luyen tren tap ClaMP).

Day la bang chung cho thay ML that su la mot lop co the thao ra lap vao, chu
khong phai bi han vao duong chay chinh.
"""

from __future__ import annotations

from pathlib import Path

import pytest

requests = pytest.importorskip("requests")
pytest.importorskip("sklearn")

from tests.e2e.servers import make_cape_server, make_origin_server  # noqa: E402
from tests.e2e.test_e2e_gateway import Gateway  # noqa: E402
from tests.fixtures.minipe import build_mini_pe  # noqa: E402

pytestmark = pytest.mark.e2e

REPO = Path(__file__).resolve().parents[2]
STATIC_MODEL = REPO / "models" / "static_pe.joblib"
SAMPLE = build_mini_pe(sections=((".text", bytes(range(256)) * 8), ("UPX1", b"\xff" * 512)))


def _base_env(cape_url: str, workdir: Path) -> dict[str, str]:
    return {
        "AMP_SANDBOX_BACKEND": "cape",
        "AMP_CAPE_URL": cape_url,
        "AMP_CAPE_TOKEN": "ML-TOKEN",
        "AMP_SANDBOX_TIMEOUT": "30",
        "AMP_SANDBOX_POLL_INTERVAL": "0",
        "AMP_QUARANTINE_DIR": str(workdir / "q"),
        "AMP_EXTRACT_DIR": str(workdir / "x"),
        "AMP_MODEL_DIR": str(REPO / "models"),
        "AMP_PROXY_UNLOCK_HOST": "amp.local",
    }


@pytest.fixture(scope="module")
def cape():
    server = make_cape_server({}).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def origin():
    server = make_origin_server({"/sample.exe": (SAMPLE, "application/octet-stream")}).start()
    yield server
    server.stop()


@pytest.fixture(scope="module")
def gateway_ml_off(cape, tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("ml-off")
    gw = Gateway({**_base_env(cape.url, workdir), "AMP_ML_ENABLED": "0"}, workdir)
    yield gw
    gw.stop()


@pytest.fixture(scope="module")
def gateway_ml_on(cape, tmp_path_factory: pytest.TempPathFactory):
    workdir = tmp_path_factory.mktemp("ml-on")
    gw = Gateway(
        {
            **_base_env(cape.url, workdir),
            "AMP_ML_ENABLED": "1",
            "AMP_ML_BLOCK_THRESHOLD": "0.80",
            # Nguong canh bao = 0 de trang ket qua LUON duoc hien ra. Nhom test
            # nay kiem tra "tang ML co chay va co bao cao khong", khong kiem
            # tra "mau nay doc hai hay khong" - neu de nguong that thi test se
            # vo moi lan mo hinh duoc huan luyen lai, nhu da xay ra khi them
            # buoc hieu chinh xac suat (diem tut tu >0.3 xuong 0.07).
            "AMP_ML_WARN_THRESHOLD": "0.0",
            "AMP_ML_STATIC_FASTPATH": "0",
        },
        workdir,
    )
    yield gw
    gw.stop()


def test_the_trained_static_model_file_exists() -> None:
    assert STATIC_MODEL.is_file(), (
        "Chua co models/static_pe.joblib - chay: make train-static"
    )


def test_ml_off_page_has_no_ml_scorecard(gateway_ml_off, origin) -> None:
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=gateway_ml_off.proxies, timeout=90
    )
    assert "ML tinh" not in response.text
    assert "ML dong" not in response.text


def test_ml_on_page_shows_the_static_model_score(gateway_ml_on, origin) -> None:
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=gateway_ml_on.proxies, timeout=90
    )
    # Mau duoc dung co section la (UPX1) + entropy cao -> mo hinh phai len tieng.
    assert "ML tinh (PE header)" in response.text, response.text[:600]
    assert "xac suat ma doc" in response.text


def test_ml_on_falls_back_to_rules_when_dynamic_model_is_absent(
    gateway_ml_on, origin
) -> None:
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=gateway_ml_on.proxies, timeout=90
    )
    if not (REPO / "models" / "dynamic_behaviour.joblib").is_file():
        assert "ML dong chua san sang" in response.text
    else:
        assert "ML dong (hanh vi)" in response.text


def test_ml_on_reports_suspicious_section_names(gateway_ml_on, origin) -> None:
    response = requests.get(
        f"{origin.url}/sample.exe", proxies=gateway_ml_on.proxies, timeout=90
    )
    assert "section ten khong chuan" in response.text
