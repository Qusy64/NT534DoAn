"""Man hinh tong hop de trinh bay/quay video - gom so lieu that da do duoc.

Dashboard chi DOC ket qua co san (eval_results.json, fpr_results.json, model
metadata). Khong tu bia so: thieu file nao thi phan do hien "chua chay".
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo_dashboard.py"


@pytest.fixture(scope="module")
def dash():
    spec = importlib.util.spec_from_file_location("demo_dashboard", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_missing_results_are_reported_not_invented(dash, tmp_path: Path) -> None:
    data = dash.collect(tmp_path)
    for card in data["testcases"]:
        assert card["status"] == "chua chay"
        assert card["metrics"] == {}


def test_reads_ember_results(dash, tmp_path: Path) -> None:
    out = tmp_path / "external" / "ember2024"
    out.mkdir(parents=True)
    (out / "eval_results.json").write_text(json.dumps({
        "test": {"roc_auc": 0.9981, "n_benign": 11939, "n_malicious": 12061},
        "challenge": {"n": 4868},
        "at_fpr": {"0.01": {"recall_test": 0.9614, "recall_challenge": 0.5409,
                            "fpr_real": 0.0099, "threshold": 0.689}},
    }))
    card = next(c for c in dash.collect(tmp_path)["testcases"] if c["id"] == 3)
    assert card["status"] == "da chay"
    assert "54.1%" in card["metrics"]["Recall tap challenge"]
    assert "96.1%" in card["metrics"]["Recall tap test"]


def test_reads_fpr_results_with_both_directions(dash, tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir(parents=True)
    (reports / "fpr_results.json").write_text(json.dumps({
        "n_benign": 7, "n_malicious": 150, "empty_reports": 15, "failures": 0,
        "rules": {"fpr": 0.2857, "recall": 1.0, "false_positives": 2, "true_positives": 150},
        "legacy": {"fpr": 0.2857, "recall": 1.0, "false_positives": 2, "true_positives": 150},
        "rows": [{"sample": "ADExplorer64.exe", "label": 0, "rules": "block",
                  "malscore": 8.0, "signatures": 16, "api_calls": 1982}],
    }))
    card = next(c for c in dash.collect(tmp_path)["testcases"] if c["id"] == 5)
    assert card["status"] == "da chay"
    assert "28.6%" in card["metrics"]["Chan nham (FPR)"]
    assert "100.0%" in card["metrics"]["Phat hien (recall)"]
    assert card["false_positives"][0]["sample"] == "ADExplorer64.exe"


def test_html_escapes_sample_names(dash, tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir(parents=True)
    (reports / "fpr_results.json").write_text(json.dumps({
        "n_benign": 1, "n_malicious": 0, "empty_reports": 0, "failures": 0,
        "rules": {"fpr": 1.0, "recall": None, "false_positives": 1, "true_positives": 0},
        "rows": [{"sample": "<img src=x onerror=alert(1)>", "label": 0,
                  "rules": "block", "malscore": 9.0, "signatures": 1, "api_calls": 5}],
    }))
    html = dash.render(dash.collect(tmp_path))
    assert "<img src=x" not in html
    assert "&lt;img" in html


def test_html_contains_every_testcase(dash, tmp_path: Path) -> None:
    html = dash.render(dash.collect(tmp_path)).lower()
    for n in (1, 2, 3, 4, 5):
        assert f"testcase {n}" in html


def test_model_card_reads_metadata(dash, tmp_path: Path) -> None:
    joblib = pytest.importorskip("joblib")
    models = tmp_path / "models"
    models.mkdir()
    joblib.dump({"metadata": {"accuracy": 0.9933, "roc_auc": 0.9994,
                              "dataset_rows": 5210, "model_type": "RandomForestClassifier"}},
                models / "static_pe.joblib")
    data = dash.collect(tmp_path)
    assert data["models"]["static"]["accuracy"] == 0.9933


def test_missing_model_is_reported_not_invented(dash, tmp_path: Path) -> None:
    data = dash.collect(tmp_path)
    assert data["models"]["static"] is None


def test_signal_breakdown_is_read_from_testcase_4(dash, tmp_path: Path) -> None:
    """Bang 'tin hieu nao that su bat duoc ma doc' - phan dat gia nhat de trinh bay."""
    out = tmp_path / "external" / "hf_cape"
    out.mkdir(parents=True)
    (out / "eval_results.json").write_text(json.dumps({"rows": [
        {"legacy": "Malicious", "rules": "block",
         "signals": {"severity": True, "malscore": True, "behaviour": False}},
        {"legacy": "Malicious", "rules": "block",
         "signals": {"severity": True, "malscore": False, "behaviour": False}},
    ]}))
    sig = dash.collect(tmp_path)["signals"]
    assert sig["total"] == 2
    by_name = {s["name"]: s for s in sig["rows"]}
    assert by_name["severity"]["hit"] == 2
    assert by_name["severity"]["alone"] == 1     # mau thu hai chi co tin hieu nay
    assert by_name["malscore"]["alone"] == 0


def test_signal_breakdown_absent_when_testcase_4_not_run(dash, tmp_path: Path) -> None:
    assert dash.collect(tmp_path)["signals"] is None


def test_standalone_html_is_a_complete_document(dash, tmp_path: Path) -> None:
    # File mo truc tiep tu o dia nen phai la tai lieu HTML day du.
    html = dash.render(dash.collect(tmp_path))
    assert html.lstrip().startswith("<!doctype html>")
    assert "</html>" in html
    assert 'lang="vi"' in html
