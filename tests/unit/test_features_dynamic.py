"""Kiem thu bo trich xuat dac trung hanh vi - tang ML thu hai.

Mot phan test chay tren bao cao Cuckoo **that** cua chinh do an (mau trojan
trong demo, da duoc rut gon de dua vao repo) de chac chan bo trich xuat doc
duoc dinh dang thuc te chu khong chi doc duoc du lieu gia.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from amp.ml.features_dynamic import dynamic_features_to_vector, extract_dynamic_features
from amp.ml.schema import DYNAMIC_FEATURES
from amp.models import SandboxReport
from amp.sandbox.cuckoo_legacy import normalise_cuckoo_report

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "cuckoo_report_trojan.json"


@pytest.fixture(scope="module")
def real_report() -> SandboxReport:
    return normalise_cuckoo_report(2, json.loads(FIXTURE.read_text()))


def test_every_schema_feature_is_produced(real_report: SandboxReport) -> None:
    features = extract_dynamic_features(real_report)
    assert set(features) == set(DYNAMIC_FEATURES)


def test_real_trojan_report_signature_counts(real_report: SandboxReport) -> None:
    features = extract_dynamic_features(real_report)
    assert features["n_signatures"] == 37
    assert features["max_severity"] == 7
    assert features["n_sig_sev3plus"] == 19


def test_real_trojan_report_shows_injection_and_persistence(
    real_report: SandboxReport,
) -> None:
    features = extract_dynamic_features(real_report)
    assert features["has_injection_api"] == 1.0
    assert features["has_persistence_regkey"] == 1.0
    assert features["has_credential_access"] == 1.0


def test_api_ratios_sum_to_one_when_calls_exist(real_report: SandboxReport) -> None:
    features = extract_dynamic_features(real_report)
    total = sum(v for k, v in features.items() if k.startswith("api_ratio_"))
    assert total == pytest.approx(1.0, abs=1e-6)


def test_empty_report_yields_all_zero_features() -> None:
    features = extract_dynamic_features(SandboxReport(backend="cape", task_id=1))
    assert set(features) == set(DYNAMIC_FEATURES)
    assert all(value == 0.0 for value in features.values())


def test_cape_only_fields_are_counted() -> None:
    report = SandboxReport(
        backend="cape",
        task_id=1,
        score=9.0,
        ttps=("T1055", "T1547.001"),
        malware_families=("RedLine",),
        c2_indicators=("1.2.3.4:80",),
    )
    features = extract_dynamic_features(report)
    assert features["n_ttps"] == 2
    assert features["n_families"] == 1
    assert features["n_c2_indicators"] == 1
    assert features["sandbox_score"] == 9.0


def test_apistats_used_when_no_call_details() -> None:
    report = SandboxReport(
        backend="cape",
        task_id=1,
        raw={"behavior": {"apistats": {"1234": {"RegSetValueExA": 10, "CreateFileW": 5}}}},
    )
    features = extract_dynamic_features(report)
    assert features["n_api_calls"] == 15
    assert features["n_api_distinct"] == 2
    assert features["api_ratio_registry"] == pytest.approx(10 / 15)
    assert features["api_ratio_file"] == pytest.approx(5 / 15)


def test_suspicious_domain_detection() -> None:
    report = SandboxReport(
        backend="cape",
        task_id=1,
        raw={"network": {"domains": [{"domain": "pay-now.xyz"}, {"domain": "update.microsoft.com"}]}},
    )
    features = extract_dynamic_features(report)
    assert features["n_suspicious_domains"] == 1


def test_dropped_entropy_is_taken_from_cape_reports() -> None:
    report = SandboxReport(
        backend="cape",
        task_id=1,
        raw={"dropped": [{"name": "a.bin", "entropy": 7.91}, {"name": "b.bin", "entropy": 3.2}]},
    )
    features = extract_dynamic_features(report)
    assert features["n_dropped_files"] == 2
    assert features["entropy_dropped_max"] == pytest.approx(7.91)


def test_malformed_report_does_not_raise() -> None:
    report = SandboxReport(
        backend="cape",
        task_id=1,
        raw={"behavior": "day la chuoi chu khong phai dict", "network": None, "dropped": 5},
    )
    features = extract_dynamic_features(report)
    assert features["n_api_calls"] == 0.0


def test_vector_matches_schema_order(real_report: SandboxReport) -> None:
    vector = dynamic_features_to_vector(extract_dynamic_features(real_report))
    assert len(vector) == len(DYNAMIC_FEATURES)
    assert vector[DYNAMIC_FEATURES.index("n_signatures")] == 37.0
