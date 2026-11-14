"""Bo mau LANH TINH - phan con thieu de do duoc ty le chan nham (FPR).

Ba testcase du lieu ngoai (docs/08) deu chi co ma doc, nen moi chi do duoc
recall. Muon biet he thong co chan nham phan mem that hay khong thi phai co
mau lanh tinh chay qua cung duong ong.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fetch_benign_samples.py"


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("fetch_benign_samples", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    # @dataclass phai tra cuu duoc module trong sys.modules luc dinh nghia lop.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_catalogue_entries_are_well_formed(mod) -> None:
    assert len(mod.CATALOGUE) >= 8
    for item in mod.CATALOGUE:
        assert item.url.startswith("https://"), item.url
        assert item.name.endswith((".exe", ".msi", ".zip")), item.name
        assert item.publisher


def test_catalogue_names_are_unique(mod) -> None:
    names = [i.name for i in mod.CATALOGUE]
    assert len(names) == len(set(names))


def test_manifest_records_hash_and_source(mod, tmp_path: Path) -> None:
    payload = b"MZ gia lap trinh cai dat"
    target = tmp_path / "putty.exe"
    target.write_bytes(payload)
    mod.record(tmp_path, mod.CATALOGUE[0], target)
    rows = (tmp_path / "manifest.csv").read_text().strip().splitlines()
    assert rows[0] == "name,sha256,bytes,publisher,url"
    assert hashlib.sha256(payload).hexdigest() in rows[1]


def test_rerun_does_not_duplicate_manifest_rows(mod, tmp_path: Path) -> None:
    target = tmp_path / "putty.exe"
    target.write_bytes(b"MZ x")
    mod.record(tmp_path, mod.CATALOGUE[0], target)
    mod.record(tmp_path, mod.CATALOGUE[0], target)
    rows = (tmp_path / "manifest.csv").read_text().strip().splitlines()
    assert len(rows) == 2


def test_pe_payload_is_rejected_when_not_a_pe(mod, tmp_path: Path) -> None:
    good = tmp_path / "a.exe"
    good.write_bytes(b"MZ" + b"\x00" * 100)
    bad = tmp_path / "b.exe"
    bad.write_bytes(b"<!DOCTYPE html><html>trang loi 404</html>")
    assert mod.looks_like_windows_binary(good) is True
    assert mod.looks_like_windows_binary(bad) is False


def test_zip_payload_is_accepted(mod, tmp_path: Path) -> None:
    # Mot so cong cu phat hanh dang .zip (vi du Sysinternals) - van hop le.
    z = tmp_path / "c.zip"
    z.write_bytes(b"PK\x03\x04" + b"\x00" * 40)
    assert mod.looks_like_windows_binary(z) is True


def make_zip(path: Path, names: dict[str, bytes]) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in names.items():
            archive.writestr(name, payload)
    return path


def test_expand_zip_takes_only_executables(mod, tmp_path: Path) -> None:
    z = make_zip(tmp_path / "suite.zip", {
        "procexp64.exe": b"MZ" + b"\x00" * 50,
        "Eula.txt": b"dieu khoan su dung",
        "procmon.chm": b"tai lieu",
    })
    taken = mod.expand_zip(z, tmp_path / "out", limit=10)
    assert [p.name for p in taken] == ["procexp64.exe"]
    assert (tmp_path / "out" / "procexp64.exe").read_bytes().startswith(b"MZ")


def test_expand_zip_respects_limit(mod, tmp_path: Path) -> None:
    z = make_zip(tmp_path / "s.zip", {f"t{i}.exe": b"MZ" + bytes([i]) for i in range(9)})
    assert len(mod.expand_zip(z, tmp_path / "o", limit=4)) == 4


def test_expand_zip_ignores_paths_outside_target(mod, tmp_path: Path) -> None:
    # Khong de mot kho nen doc hai ghi file ra ngoai thu muc dich (zip-slip).
    z = make_zip(tmp_path / "evil.zip", {"../../escape.exe": b"MZ xau"})
    assert mod.expand_zip(z, tmp_path / "out", limit=5) == []
    assert not (tmp_path.parent / "escape.exe").exists()
