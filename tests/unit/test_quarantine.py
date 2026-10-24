"""Kiem thu kho cach ly: noi giu file trong luc cho nguoi dung nhap mat khau."""

from __future__ import annotations

import time
from pathlib import Path

from amp.archive.quarantine import QuarantineStore


def make_store(tmp_path: Path, ttl: int = 900) -> QuarantineStore:
    return QuarantineStore(root=tmp_path / "q", ttl_seconds=ttl)


def test_hold_returns_session_and_persists_bytes(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"noi-dung", filename="a.zip", url="http://x/a.zip")
    assert held.session_id
    assert Path(held.path).read_bytes() == b"noi-dung"
    assert held.filename == "a.zip"


def test_session_id_is_unguessable_and_unique(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ids = {store.hold(b"x", filename="a.zip", url="u").session_id for _ in range(50)}
    assert len(ids) == 50
    assert all(len(i) >= 20 for i in ids)


def test_get_returns_held_file(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="a.zip", url="u")
    again = store.get(held.session_id)
    assert again is not None
    assert again.session_id == held.session_id
    assert again.url == "u"


def test_get_unknown_session_returns_none(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    assert store.get("khong-ton-tai") is None


def test_path_traversal_in_session_id_is_rejected(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    assert store.get("../../etc/passwd") is None
    assert store.get("a/b") is None


def test_expired_session_is_not_returned(tmp_path: Path) -> None:
    store = make_store(tmp_path, ttl=1)
    held = store.hold(b"x", filename="a.zip", url="u")
    time.sleep(1.1)
    assert store.get(held.session_id) is None


def test_release_removes_files(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="a.zip", url="u")
    store.release(held.session_id)
    assert store.get(held.session_id) is None
    assert not Path(held.path).exists()


def test_purge_expired_cleans_disk(tmp_path: Path) -> None:
    store = make_store(tmp_path, ttl=0)
    held = store.hold(b"x", filename="a.zip", url="u")
    removed = store.purge_expired()
    assert removed >= 1
    assert not Path(held.path).exists()


def test_attempt_counter_increments(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="a.zip", url="u")
    assert store.record_attempt(held.session_id) == 1
    assert store.record_attempt(held.session_id) == 2
    assert store.get(held.session_id).attempts == 2


def test_attempts_are_capped(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="a.zip", url="u", max_attempts=3)
    for _ in range(3):
        store.record_attempt(held.session_id)
    assert store.get(held.session_id).exhausted is True


def test_stored_file_is_not_world_readable(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="a.zip", url="u")
    mode = Path(held.path).stat().st_mode & 0o077
    assert mode == 0


def test_filename_is_sanitised(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    held = store.hold(b"x", filename="../../evil.zip", url="u")
    assert "/" not in held.filename
    assert Path(held.path).resolve().is_relative_to((tmp_path / "q").resolve())
