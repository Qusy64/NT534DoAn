"""Kiem thu viec dung tap du lieu cho mo hinh dong."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from amp.ml.dataset import load_report_corpus, synthesise_dynamic_corpus
from amp.ml.schema import DYNAMIC_FEATURES

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "cuckoo_report_trojan.json"


def test_corpus_reads_reports_and_labels(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "a.json").write_text(FIXTURE.read_text())
    (reports / "b.json").write_text(json.dumps({"info": {"score": 0.0}}))
    labels = tmp_path / "labels.csv"
    labels.write_text("report,label\na.json,1\nb.json,0\n")

    vectors, targets = load_report_corpus(reports, labels)
    assert targets == [1, 0]
    assert len(vectors[0]) == len(DYNAMIC_FEATURES)


def test_corpus_skips_missing_files(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    labels = tmp_path / "labels.csv"
    labels.write_text("report,label\nkhong-co.json,1\n")
    vectors, targets = load_report_corpus(reports, labels)
    assert vectors == [] and targets == []


def test_corpus_skips_bad_label_rows(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "a.json").write_text(FIXTURE.read_text())
    labels = tmp_path / "labels.csv"
    labels.write_text("report,label\na.json,khong-phai-so\n,1\n")
    vectors, _ = load_report_corpus(reports, labels)
    assert vectors == []


def test_synthetic_corpus_shape_and_balance() -> None:
    vectors, labels = synthesise_dynamic_corpus(200, seed=1)
    assert len(vectors) == len(labels) == 200
    assert all(len(v) == len(DYNAMIC_FEATURES) for v in vectors)
    assert 0 in labels and 1 in labels


def test_synthetic_corpus_is_deterministic() -> None:
    first = synthesise_dynamic_corpus(50, seed=7)
    second = synthesise_dynamic_corpus(50, seed=7)
    assert first == second


def test_synthetic_corpus_contains_label_noise() -> None:
    """Co y tron nhan sai de con so danh gia khong dep gia tao."""
    _, labels = synthesise_dynamic_corpus(1000, seed=3)
    assert 0.35 < sum(labels) / len(labels) < 0.65


def test_synthetic_api_ratios_sum_to_one() -> None:
    vectors, _ = synthesise_dynamic_corpus(10, seed=2)
    indices = [i for i, name in enumerate(DYNAMIC_FEATURES) if name.startswith("api_ratio_")]
    for vector in vectors:
        assert sum(vector[i] for i in indices) == pytest.approx(1.0, abs=1e-9)
