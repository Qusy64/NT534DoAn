"""Nop hang loat mau len CAPE roi thu bao cao ve de huan luyen lai tang dong.

Kiem bang CAPE gia lap (FakeSession) - khong can may CAPE that.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from amp.config import SandboxConfig
from amp.sandbox.cape import CapeSandbox
from tests.fixtures.fake_http import FakeResponse, FakeSession

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "cape_batch.py"


@pytest.fixture(scope="module")
def batch():
    spec = importlib.util.spec_from_file_location("cape_batch", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_sandbox(session: FakeSession) -> CapeSandbox:
    return CapeSandbox(
        SandboxConfig(backend="cape", cape_url="http://cape.lab:8000", cape_token="",
                      timeout=30, poll_interval=0),
        session=session,
    )


def cape_routes(report: dict, status: str = "reported") -> dict:
    counter = {"n": 0}

    def create(**kwargs):
        counter["n"] += 1
        return FakeResponse(payload={"error": False, "data": {"task_ids": [counter["n"]]}})

    return {
        "/apiv2/tasks/create/file/": create,
        "/apiv2/tasks/status/": lambda **kw: FakeResponse(payload={"error": False, "data": status}),
        "/apiv2/tasks/get/report/": lambda **kw: FakeResponse(payload=report),
    }


MINIMAL_REPORT = {
    "info": {"id": 1},
    "malscore": 0.0,
    "signatures": [],
    "behavior": {"processes": [{"calls": [{"api": "CreateFileW"}]}], "summary": {}},
}


def write_samples(directory: Path, names: list[str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        (directory / name).write_bytes(b"MZ noi dung mau " + name.encode())
    return directory


def test_every_sample_is_submitted_and_report_saved(batch, tmp_path: Path) -> None:
    samples = write_samples(tmp_path / "in", ["a.exe", "b.exe"])
    out = tmp_path / "out"
    rows = batch.run_batch(make_sandbox(FakeSession(routes=cape_routes(MINIMAL_REPORT))),
                           sorted(samples.iterdir()), label=0, out_dir=out)
    assert len(rows) == 2
    assert sorted(p.name for p in out.glob("*.json")) == ["1.json", "2.json"]
    assert json.loads((out / "1.json").read_text())["malscore"] == 0.0


def test_labels_csv_is_appended_not_overwritten(batch, tmp_path: Path) -> None:
    out = tmp_path / "out"
    first = write_samples(tmp_path / "s1", ["a.exe"])
    batch.run_batch(make_sandbox(FakeSession(routes=cape_routes(MINIMAL_REPORT))),
                    sorted(first.iterdir()), label=0, out_dir=out)
    second = write_samples(tmp_path / "s2", ["b.exe"])
    batch.run_batch(make_sandbox(FakeSession(routes=cape_routes(MINIMAL_REPORT))),
                    sorted(second.iterdir()), label=1, out_dir=out)
    lines = (out / "labels.csv").read_text().strip().splitlines()
    # Cot "sample" la cot thu ba: de lan chay sau biet mau nao da phan tich.
    # train_dynamic doc bang DictReader nen cot thua khong anh huong.
    assert lines[0] == "report,label,sample"
    assert len(lines) == 3
    assert ",0," in lines[1] and ",1," in lines[2]


def test_output_is_readable_by_the_trainer(batch, tmp_path: Path) -> None:
    from amp.ml.dataset import load_report_corpus

    out = tmp_path / "out"
    benign = write_samples(tmp_path / "b", ["clean.exe"])
    evil = write_samples(tmp_path / "m", ["evil.exe"])
    batch.run_batch(make_sandbox(FakeSession(routes=cape_routes(MINIMAL_REPORT))),
                    sorted(benign.iterdir()), label=0, out_dir=out)
    batch.run_batch(make_sandbox(FakeSession(routes=cape_routes(MINIMAL_REPORT))),
                    sorted(evil.iterdir()), label=1, out_dir=out)
    vectors, labels = load_report_corpus(out, out / "labels.csv")
    assert len(vectors) == 2 and sorted(labels) == [0, 1]


def test_failed_sample_does_not_stop_the_batch(batch, tmp_path: Path) -> None:
    samples = write_samples(tmp_path / "in", ["ok.exe", "bad.exe"])
    routes = cape_routes(MINIMAL_REPORT)
    calls = {"n": 0}

    def flaky_status(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(payload={"error": False, "data": "failed_analysis"})
        return FakeResponse(payload={"error": False, "data": "reported"})

    routes["/apiv2/tasks/status/"] = flaky_status
    rows = batch.run_batch(make_sandbox(FakeSession(routes=routes)),
                           sorted(samples.iterdir()), label=1, out_dir=tmp_path / "out")
    assert [r["ok"] for r in rows] == [False, True]
    assert sum(r["ok"] for r in rows) == 1


def test_already_analysed_sample_is_skipped(batch, tmp_path: Path) -> None:
    samples = write_samples(tmp_path / "in", ["a.exe"])
    out = tmp_path / "out"
    session = FakeSession(routes=cape_routes(MINIMAL_REPORT))
    sandbox = make_sandbox(session)
    batch.run_batch(sandbox, sorted(samples.iterdir()), label=0, out_dir=out)
    submits = sum(1 for m, u, _ in session.calls if "create/file" in u)
    batch.run_batch(sandbox, sorted(samples.iterdir()), label=0, out_dir=out)
    assert sum(1 for m, u, _ in session.calls if "create/file" in u) == submits
    assert len((out / "labels.csv").read_text().strip().splitlines()) == 2
