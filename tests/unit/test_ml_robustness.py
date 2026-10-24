"""Kiem thu cac phep bien doi ne tranh dung trong danh gia do ben."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("sklearn")

from amp.ml.features_static import extract_static_features  # noqa: E402
from amp.ml.robustness import (  # noqa: E402
    MUTATIONS,
    RobustnessRow,
    bump_toolchain_versions,
    combined_attack,
    evaluate_robustness,
    pad_with_entropy,
    pad_with_zeros,
    rename_suspicious_sections,
    set_modern_security_flags,
    summarise,
    zero_checksum,
)
from tests.fixtures.minipe import build_mini_pe  # noqa: E402

pytestmark = pytest.mark.ml

PACKED_LIKE = build_mini_pe(
    sections=((".text", bytes(range(256)) * 8), ("UPX1", b"\xff" * 512)),
    dll_characteristics=0x0000, checksum=0, major_linker=6,
)


def features_of(data: bytes, tmp_path: Path, name: str = "s.exe") -> dict:
    path = tmp_path / name
    path.write_bytes(data)
    return extract_static_features(path)


def test_padding_changes_size_and_entropy(tmp_path: Path) -> None:
    before = features_of(PACKED_LIKE, tmp_path, "a.exe")
    after = features_of(pad_with_zeros(PACKED_LIKE, 4096), tmp_path, "b.exe")
    assert after["filesize"] > before["filesize"]
    assert after["E_file"] < before["E_file"]


def test_entropy_padding_raises_file_entropy(tmp_path: Path) -> None:
    before = features_of(PACKED_LIKE, tmp_path, "a.exe")
    after = features_of(pad_with_entropy(PACKED_LIKE, 8192), tmp_path, "b.exe")
    assert after["E_file"] > before["E_file"]


def test_renaming_sections_hides_the_suspicious_count(tmp_path: Path) -> None:
    before = features_of(PACKED_LIKE, tmp_path, "a.exe")
    after = features_of(rename_suspicious_sections(PACKED_LIKE), tmp_path, "b.exe")
    assert before["sus_sections"] == 1
    assert after["sus_sections"] == 0
    assert after["non_sus_sections"] > before["non_sus_sections"]


def test_zero_checksum_mutation(tmp_path: Path) -> None:
    data = build_mini_pe(checksum=999999)
    assert features_of(data, tmp_path, "a.exe")["CheckSum"] == 999999
    assert features_of(zero_checksum(data), tmp_path, "b.exe")["CheckSum"] == 0


def test_modern_flags_turn_on_aslr_and_dep(tmp_path: Path) -> None:
    after = features_of(set_modern_security_flags(PACKED_LIKE), tmp_path, "b.exe")
    assert after["OH_DLLchar0"] == 1          # DYNAMIC_BASE
    assert after["OH_DLLchar2"] == 1          # NX_COMPAT


def test_version_bump_changes_toolchain_fields(tmp_path: Path) -> None:
    after = features_of(bump_toolchain_versions(PACKED_LIKE), tmp_path, "b.exe")
    assert after["MajorLinkerVersion"] == 14
    assert after["MajorOperatingSystemVersion"] == 10


def test_combined_attack_applies_everything(tmp_path: Path) -> None:
    after = features_of(combined_attack(PACKED_LIKE), tmp_path, "b.exe")
    assert after["sus_sections"] == 0
    assert after["OH_DLLchar0"] == 1
    assert after["filesize"] > len(PACKED_LIKE)


def test_mutations_never_destroy_the_pe(tmp_path: Path) -> None:
    """Bien doi ma lam hong PE thi phep do vo nghia - mo hinh se bo qua file."""
    for mutation in MUTATIONS:
        data = mutation.apply(PACKED_LIKE)
        assert extract_static_features_ok(data, tmp_path, mutation.name), mutation.name


def extract_static_features_ok(data: bytes, tmp_path: Path, name: str) -> bool:
    path = tmp_path / f"{name}.exe"
    path.write_bytes(data)
    return extract_static_features(path) is not None


def test_mutation_on_a_non_pe_returns_input_unchanged() -> None:
    junk = b"day khong phai PE"
    assert rename_suspicious_sections(junk) == junk
    assert zero_checksum(junk) == junk


def test_summarise_counts_label_flips() -> None:
    rows = [
        RobustnessRow("a", 0.9, "pad_zeros", 0.2),     # lat nhan
        RobustnessRow("b", 0.9, "pad_zeros", 0.8),     # chi tut nhe
    ]
    summary = summarise(rows)
    assert summary["pad_zeros"]["flipped"] == 1
    assert summary["pad_zeros"]["samples"] == 2
    assert summary["pad_zeros"]["max_drop"] == pytest.approx(0.7)


@pytest.mark.skipif(
    not (Path(__file__).resolve().parents[2] / "models" / "static_pe.joblib").is_file(),
    reason="chua huan luyen mo hinh tinh",
)
def test_evaluate_robustness_runs_against_the_real_model(tmp_path: Path) -> None:
    from amp.ml.predict import StaticPredictor

    model = Path(__file__).resolve().parents[2] / "models" / "static_pe.joblib"
    rows = evaluate_robustness(
        StaticPredictor(model), {"packed": PACKED_LIKE}, tmp_path / "work"
    )
    assert len(rows) == len(MUTATIONS)
    assert all(0.0 <= row.mutated <= 1.0 for row in rows)


def test_pose_as_dll_flips_the_models_top_feature(tmp_path: Path) -> None:
    """FH_char12 la dac trung quan trong nhat (17%) nhung chi la thien lech
    cua tap du lieu: 56.3% mau lanh tinh la DLL, 1.8% mau doc hai la DLL.
    Gia mao no chi la lat mot bit."""
    from amp.ml.robustness import pose_as_dll

    before = features_of(PACKED_LIKE, tmp_path, "a.exe")
    after = features_of(pose_as_dll(PACKED_LIKE), tmp_path, "b.exe")
    assert before["FH_char12"] == 0
    assert after["FH_char12"] == 1


def test_fix_checksum_produces_a_nonzero_value(tmp_path: Path) -> None:
    """59.2% mau doc hai de CheckSum = 0 - tinh lai cho dung la mot dong lenh."""
    from amp.ml.robustness import plausible_checksum

    data = build_mini_pe(checksum=0)
    assert features_of(data, tmp_path, "a.exe")["CheckSum"] == 0
    assert features_of(plausible_checksum(data), tmp_path, "b.exe")["CheckSum"] != 0


def test_combined_attack_now_includes_the_new_mutations(tmp_path: Path) -> None:
    after = features_of(combined_attack(PACKED_LIKE), tmp_path, "b.exe")
    assert after["FH_char12"] == 1       # gia dang DLL
    assert after["CheckSum"] != 0        # checksum hop le
    assert after["sus_sections"] == 0    # ten section da doi
