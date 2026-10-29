"""Kiem thu ba dau hieu hanh vi va - quan trong hon - rang chung du HEP.

Mot dau hieu kich hoat tren gan het phan mem sach thi vo gia tri. Danh sach
``INJECTION_APIS`` ban dau rong hon nhieu va do duoc 89.4% duong tinh gia tren
2.570 mau Cuckoo that; cac test o day khoa lai ket qua sau khi siet.
"""

from __future__ import annotations

import pytest

from amp.behaviour import (
    CREDENTIAL_MARKERS,
    INJECTION_APIS,
    PERSISTENCE_MARKERS,
    extract_behaviour_markers,
)


def test_persistence_run_key_is_detected() -> None:
    summary = {"regkey_written": [
        "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftStartupData"
    ]}
    assert extract_behaviour_markers(summary, set())["has_persistence_regkey"] == 1.0


def test_ordinary_registry_write_is_not_persistence() -> None:
    summary = {"regkey_written": ["HKEY_CURRENT_USER\\Software\\MyApp\\Settings\\Theme"]}
    assert extract_behaviour_markers(summary, set())["has_persistence_regkey"] == 0.0


def test_browser_credential_store_access_is_detected() -> None:
    summary = {"file_opened": [
        "C:\\Users\\Hau\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
    ]}
    assert extract_behaviour_markers(summary, set())["has_credential_access"] == 1.0


def test_ordinary_file_access_is_not_credential_access() -> None:
    summary = {"file_opened": ["C:\\Windows\\System32\\kernel32.dll"]}
    assert extract_behaviour_markers(summary, set())["has_credential_access"] == 0.0


@pytest.mark.parametrize(
    "api", ["writeprocessmemory", "createremotethread", "queueuserapc", "virtualallocex"]
)
def test_cross_process_apis_count_as_injection(api: str) -> None:
    assert extract_behaviour_markers({}, {api})["has_injection_api"] == 1.0


@pytest.mark.parametrize(
    "api",
    [
        "ntallocatevirtualmemory",   # 79.7% mau lanh tinh cung goi
        "ntresumethread",            # 21.9%
        "ntmapviewofsection",        # 72.0%
        "ntunmapviewofsection",      # 60.5%
        "ntcreatethreadex",          # 16.1%
        "setwindowshookexw",         # 11.9% va lech NGUOC chieu
    ],
)
def test_common_apis_must_not_count_as_injection(api: str) -> None:
    """Hoi quy: cac API nay tung nam trong danh sach, lam dau hieu vo dung.

    Do tren tap MalBehavD-V1 (2.570 mau Cuckoo that): voi danh sach cu, dau
    hieu kich hoat tren 89.4% mau LANH TINH va 89.9% mau doc hai - khong phan
    biet duoc gi. Sau khi siet con 4.0% / 13.5%.
    """
    assert api not in INJECTION_APIS
    assert extract_behaviour_markers({}, {api})["has_injection_api"] == 0.0


def test_injection_api_list_stays_small() -> None:
    """Danh sach phinh to lai la cach de nhat de dau hieu mat gia tri."""
    assert len(INJECTION_APIS) <= 12


def test_empty_report_has_no_markers() -> None:
    markers = extract_behaviour_markers({}, set())
    assert all(value == 0.0 for value in markers.values())


def test_malformed_summary_does_not_raise() -> None:
    markers = extract_behaviour_markers(
        {"regkey_written": "day la chuoi", "file_opened": None}, set()
    )
    assert markers["has_persistence_regkey"] == 0.0


def test_marker_lists_are_lowercase() -> None:
    """So khop lam tren chuoi da ha chu thuong - danh sach phai dong bo."""
    assert all(m == m.lower() for m in PERSISTENCE_MARKERS)
    assert all(m == m.lower() for m in CREDENTIAL_MARKERS)
    assert all(a == a.lower() for a in INJECTION_APIS)


# CAPEv2 that dat ten khoa summary khac Cuckoo: write_keys / files /
# read_files / write_files (kiem chung tren 150 bao cao that, xem docs/07).
def test_cape_write_keys_run_key_is_persistence() -> None:
    summary = {"write_keys": [
        "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"]}
    assert extract_behaviour_markers(summary, set())["has_persistence_regkey"] == 1.0


def test_cape_keys_only_opened_are_not_persistence() -> None:
    # "keys" cua CAPE la khoa chi duoc MO/DOC - doc khoa Run khong phai cai dat.
    summary = {"keys": ["HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]}
    assert extract_behaviour_markers(summary, set())["has_persistence_regkey"] == 0.0


@pytest.mark.parametrize("key", ["files", "read_files", "write_files"])
def test_cape_file_keys_show_credential_access(key: str) -> None:
    summary = {key: ["C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"]}
    assert extract_behaviour_markers(summary, set())["has_credential_access"] == 1.0
