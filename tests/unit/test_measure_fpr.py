"""Do ty le chan nham tren bao cao CAPE cua chinh phong lab.

Day la con so ma ca ba testcase du lieu ngoai KHONG do duoc, vi chung chi co
ma doc. Script doc labels.csv (0 = lanh tinh, 1 = ma doc) va cham tung bao cao
bang ca ba bo quyet dinh.
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "measure_fpr.py"


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("measure_fpr", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def report(malscore: float = 0.0, severities: tuple[int, ...] = (), apis: tuple[str, ...] = ()) -> dict:
    return {
        "malscore": malscore,
        "signatures": [{"name": f"sig{i}", "severity": s} for i, s in enumerate(severities)],
        "behavior": {"processes": [{"calls": [{"api": a} for a in apis]}], "summary": {}},
    }


def make_corpus(tmp_path: Path, rows: list[tuple[str, int, dict]]) -> Path:
    out = tmp_path / "reports"
    out.mkdir()
    with open(out / "labels.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["report", "label", "sample"])
        for name, label, payload in rows:
            (out / name).write_text(json.dumps(payload))
            writer.writerow([name, label, name.replace(".json", ".exe")])
    return out


def test_clean_benign_report_is_not_blocked(mod, tmp_path: Path) -> None:
    corpus = make_corpus(tmp_path, [("1.json", 0, report(malscore=0.5, severities=(1,)))])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["n_benign"] == 1
    assert result["rules"]["false_positives"] == 0


def test_noisy_benign_report_counts_as_false_positive(mod, tmp_path: Path) -> None:
    # malscore 7.0 vuot nguong chan 6.0 cua bo luat - dung truong hop putty.exe.
    corpus = make_corpus(tmp_path, [("1.json", 0, report(malscore=7.0, severities=(3,)))])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["rules"]["false_positives"] == 1
    assert result["rules"]["fpr"] == pytest.approx(1.0)


def test_malicious_report_counts_towards_recall_not_fpr(mod, tmp_path: Path) -> None:
    corpus = make_corpus(tmp_path, [("1.json", 1, report(malscore=9.0, severities=(3,)))])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["n_malicious"] == 1 and result["n_benign"] == 0
    assert result["rules"]["true_positives"] == 1
    assert result["rules"]["fpr"] is None       # khong co mau lanh tinh -> khong do duoc


def test_both_classes_give_fpr_and_recall(mod, tmp_path: Path) -> None:
    corpus = make_corpus(tmp_path, [
        ("1.json", 0, report(malscore=0.2)),
        ("2.json", 0, report(malscore=8.0, severities=(3,))),
        ("3.json", 1, report(malscore=9.0, severities=(3,))),
    ])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["rules"]["fpr"] == pytest.approx(0.5)
    assert result["rules"]["recall"] == pytest.approx(1.0)


def test_unreadable_report_is_counted_not_crashed(mod, tmp_path: Path) -> None:
    corpus = make_corpus(tmp_path, [("1.json", 0, report())])
    (corpus / "2.json").write_text("{ khong phai json")
    with open(corpus / "labels.csv", "a", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerow(["2.json", 0, "x.exe"])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["failures"] == 1 and result["n_benign"] == 1


def test_empty_report_is_flagged_as_unusable(mod, tmp_path: Path) -> None:
    # Bao cao khong co loi goi API nao = mau khong chay duoc trong may ao.
    corpus = make_corpus(tmp_path, [("1.json", 0, report())])
    result = mod.measure(corpus, corpus / "labels.csv")
    assert result["empty_reports"] == 1


def test_extra_malware_dir_is_merged(mod, tmp_path: Path) -> None:
    """Bao cao ma doc (testcase 4) gop voi bao cao lanh tinh cua lab.

    Can thiet vi mot ben chi co ma doc, ben kia chi co phan mem that; chi khi
    gop lai moi cham duoc ca hai chieu tren cung mot thang do.
    """
    corpus = make_corpus(tmp_path, [("1.json", 0, report(malscore=0.3))])
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "a.json").write_text(json.dumps(report(malscore=9.0, severities=(3,))))
    (evil / "b.json").write_text(json.dumps(report(malscore=0.1)))
    result = mod.measure(corpus, corpus / "labels.csv", malware_dir=evil)
    assert result["n_benign"] == 1 and result["n_malicious"] == 2
    assert result["rules"]["recall"] == pytest.approx(0.5)
    assert result["rules"]["fpr"] == pytest.approx(0.0)


def test_extra_malware_dir_missing_is_ignored(mod, tmp_path: Path) -> None:
    corpus = make_corpus(tmp_path, [("1.json", 0, report())])
    result = mod.measure(corpus, corpus / "labels.csv", malware_dir=tmp_path / "khong-co")
    assert result["n_malicious"] == 0
