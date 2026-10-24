"""Kiem thu giao dien dong lenh."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from amp.cli import main
from amp.models import AnalysisResult, Decision, FileArtifact, ScoreCard, Stage


class FakePipeline:
    ml_enabled = True

    def __init__(self, result: AnalysisResult, resumed: AnalysisResult | None = None) -> None:
        self._result = result
        self._resumed = resumed
        self.resume_calls: list[tuple[str, str]] = []

    def analyse_download(self, content, filename, url=""):
        return self._result

    def resume_with_password(self, session_id, password, release=True):
        self.resume_calls.append((session_id, password))
        return self._resumed or self._result


def install(monkeypatch: pytest.MonkeyPatch, pipeline: FakePipeline) -> None:
    import amp.pipeline

    monkeypatch.setattr(amp.pipeline, "build_pipeline", lambda settings: pipeline)


def allow_result() -> AnalysisResult:
    return AnalysisResult(
        decision=Decision.ALLOW, summary="Sach",
        artifact=FileArtifact(path="/x", filename="x.bin", size=1, sha256="a" * 64),
        scores=(ScoreCard(stage=Stage.RULES, probability=0.0, label="clean", reasons=("ok",)),),
        ml_enabled=True,
    )


def block_result() -> AnalysisResult:
    return AnalysisResult(decision=Decision.BLOCK, summary="Doc hai", confidence=0.95)


def test_scan_clean_file_exits_zero(tmp_path: Path, monkeypatch, capsys) -> None:
    install(monkeypatch, FakePipeline(allow_result()))
    sample = tmp_path / "x.bin"
    sample.write_bytes(b"abc")
    assert main(["scan", str(sample)]) == 0
    assert "CHO PHEP" in capsys.readouterr().out


def test_scan_malicious_file_exits_one(tmp_path: Path, monkeypatch, capsys) -> None:
    install(monkeypatch, FakePipeline(block_result()))
    sample = tmp_path / "x.bin"
    sample.write_bytes(b"abc")
    assert main(["scan", str(sample)]) == 1
    assert "CHAN" in capsys.readouterr().out


def test_scan_json_output(tmp_path: Path, monkeypatch, capsys) -> None:
    install(monkeypatch, FakePipeline(allow_result()))
    sample = tmp_path / "x.bin"
    sample.write_bytes(b"abc")
    main(["scan", str(sample), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "allow"
    assert payload["ml_enabled"] is True


def test_password_is_forwarded_when_archive_is_locked(tmp_path: Path, monkeypatch) -> None:
    locked = AnalysisResult(decision=Decision.NEED_PASSWORD, session_id="S1", summary="can mk")
    pipeline = FakePipeline(locked, resumed=allow_result())
    install(monkeypatch, pipeline)
    sample = tmp_path / "a.zip"
    sample.write_bytes(b"PK\x03\x04")
    assert main(["scan", str(sample), "--password", "BiMat"]) == 0
    assert pipeline.resume_calls == [("S1", "BiMat")]


def test_info_reports_the_ml_switch(monkeypatch, capsys) -> None:
    monkeypatch.setenv("AMP_ML_ENABLED", "0")
    assert main(["info"]) == 0
    assert "Machine Learning: TAT" in capsys.readouterr().out
