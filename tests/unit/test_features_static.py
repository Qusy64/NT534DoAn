"""Kiem thu bo trich xuat dac trung tinh - tang ML thu nhat."""

from __future__ import annotations

from pathlib import Path

import pytest

from amp.ml.features_static import (
    extract_static_features,
    features_to_vector,
    shannon_entropy,
)
from amp.ml.schema import STATIC_FEATURES
from tests.fixtures.minipe import build_mini_pe


@pytest.fixture()
def pe_file(tmp_path: Path) -> Path:
    path = tmp_path / "mini.exe"
    path.write_bytes(build_mini_pe())
    return path


def test_entropy_of_uniform_bytes_is_zero() -> None:
    assert shannon_entropy(b"\x00" * 100) == pytest.approx(0.0)


def test_entropy_of_all_byte_values_is_eight() -> None:
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_entropy_of_empty_input() -> None:
    assert shannon_entropy(b"") == 0.0


def test_extract_returns_every_schema_feature(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    assert features is not None
    assert set(features) == set(STATIC_FEATURES)


def test_extracted_header_values_match_the_binary(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    assert features["e_cblp"] == 144
    assert features["e_lfanew"] == 0x80
    assert features["NumberOfSections"] == 2
    assert features["MajorLinkerVersion"] == 14
    assert features["Subsystem"] == 3
    assert features["AddressOfEntryPoint"] == 0x1000


def test_section_counting_marks_standard_sections_as_benign(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    assert features["non_sus_sections"] == 2      # .text + .data
    assert features["sus_sections"] == 0


def test_unusual_section_name_counts_as_suspicious(tmp_path: Path) -> None:
    path = tmp_path / "packed.exe"
    path.write_bytes(build_mini_pe(sections=((".text", b"\x90" * 64), ("UPX1", b"\xff" * 64))))
    features = extract_static_features(path)
    assert features["sus_sections"] == 1
    assert features["non_sus_sections"] == 1


def test_characteristics_bits_are_split_into_flags(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    assert features["FH_char1"] == 1              # IMAGE_FILE_EXECUTABLE_IMAGE
    assert features["FH_char7"] == 1              # IMAGE_FILE_32BIT_MACHINE
    assert features["FH_char12"] == 0             # khong phai DLL


def test_dll_characteristics_flags(tmp_path: Path) -> None:
    path = tmp_path / "hardened.exe"
    path.write_bytes(build_mini_pe(dll_characteristics=0x0140))   # DYNAMIC_BASE | NX_COMPAT
    features = extract_static_features(path)
    assert features["OH_DLLchar0"] == 1           # DYNAMIC_BASE
    assert features["OH_DLLchar2"] == 1           # NX_COMPAT
    assert features["OH_DLLchar4"] == 0           # NO_SEH


def test_entropy_fields_are_populated(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    assert 0.0 <= features["E_text"] <= 8.0
    assert 0.0 < features["E_file"] <= 8.0
    assert features["filesize"] == pe_file.stat().st_size


def test_non_pe_file_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "notpe.txt"
    path.write_text("day khong phai PE")
    assert extract_static_features(path) is None


def test_missing_file_returns_none(tmp_path: Path) -> None:
    assert extract_static_features(tmp_path / "khong-ton-tai.exe") is None


def test_vector_follows_schema_order(pe_file: Path) -> None:
    features = extract_static_features(pe_file)
    vector = features_to_vector(features)
    assert len(vector) == len(STATIC_FEATURES)
    index = STATIC_FEATURES.index("NumberOfSections")
    assert vector[index] == 2.0


def test_vector_fills_missing_feature_with_zero() -> None:
    vector = features_to_vector({"e_cblp": 7})
    assert vector[STATIC_FEATURES.index("e_cblp")] == 7.0
    assert vector[STATIC_FEATURES.index("CheckSum")] == 0.0


def test_extract_accepts_raw_bytes_without_touching_disk(pe_file: Path) -> None:
    # Testcase MalwareBazaar giai nen mau THAT trong RAM - khong duoc ghi ra dia.
    assert extract_static_features(pe_file.read_bytes()) == extract_static_features(pe_file)


def test_extract_rejects_non_pe_bytes() -> None:
    assert extract_static_features(b"PK\x03\x04 khong phai PE") is None
