"""Kho cach ly: giu file da chan lai trong luc cho nguoi dung nhap mat khau.

Day la trang thai duy nhat ma cai tien so 2 them vao proxy. Vi vay no duoc
thiet ke co y bao thu:

* ``session_id`` sinh bang ``secrets.token_urlsafe`` - khong doan duoc, nguoi
  dung khac khong mo duoc phien cua nguoi nay.
* Moi phien co thoi han (TTL) va so lan nhap sai toi da.
* File ghi voi quyen 0600, ten file do he thong dat (khong lay tu mang).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import shutil
import time
from dataclasses import dataclass, replace
from pathlib import Path

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")
MAX_NAME_LEN = 120
DEFAULT_MAX_ATTEMPTS = 5


def sanitise_filename(name: str) -> str:
    """Bo duong dan va ky tu la, chi giu lai mot ten file phang."""
    base = Path(name.replace("\\", "/")).name or "download.bin"
    cleaned = SAFE_NAME_RE.sub("_", base).lstrip(".") or "download.bin"
    return cleaned[:MAX_NAME_LEN]


@dataclass(frozen=True, slots=True)
class HeldFile:
    session_id: str
    path: str
    filename: str
    url: str
    created_at: float
    attempts: int = 0
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    archive_type: str | None = None
    content_type: str = "application/octet-stream"

    @property
    def exhausted(self) -> bool:
        return self.attempts >= self.max_attempts

    def age(self, now: float | None = None) -> float:
        return (time.time() if now is None else now) - self.created_at


class QuarantineStore:
    """Luu tru file cach ly tren dia, mot thu muc cho moi phien."""

    def __init__(self, root: Path | str, ttl_seconds: int = 900) -> None:
        self._root = Path(root)
        self._ttl = max(0, int(ttl_seconds))
        self._root.mkdir(parents=True, exist_ok=True)
        os.chmod(self._root, 0o700)

    @property
    def root(self) -> Path:
        return self._root

    # ------------------------------------------------------------------ helpers
    def _session_dir(self, session_id: str) -> Path | None:
        if not SESSION_ID_RE.match(session_id or ""):
            return None
        candidate = (self._root / session_id).resolve()
        if not candidate.is_relative_to(self._root.resolve()):
            return None
        return candidate

    @staticmethod
    def _meta_path(session_dir: Path) -> Path:
        return session_dir / "meta.json"

    def _write_meta(self, held: HeldFile) -> None:
        session_dir = Path(held.path).parent
        payload = {
            "session_id": held.session_id,
            "path": held.path,
            "filename": held.filename,
            "url": held.url,
            "created_at": held.created_at,
            "attempts": held.attempts,
            "max_attempts": held.max_attempts,
            "archive_type": held.archive_type,
            "content_type": held.content_type,
        }
        meta = self._meta_path(session_dir)
        meta.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(meta, 0o600)

    # --------------------------------------------------------------------- API
    def hold(
        self,
        content: bytes,
        *,
        filename: str,
        url: str,
        archive_type: str | None = None,
        content_type: str = "application/octet-stream",
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ) -> HeldFile:
        """Giu ``content`` lai va tra ve phien tuong ung."""
        session_id = secrets.token_urlsafe(24)
        session_dir = self._root / session_id
        session_dir.mkdir(parents=True, exist_ok=False)
        os.chmod(session_dir, 0o700)

        safe_name = sanitise_filename(filename)
        target = session_dir / safe_name
        target.write_bytes(content)
        os.chmod(target, 0o600)

        held = HeldFile(
            session_id=session_id,
            path=str(target),
            filename=safe_name,
            url=url,
            created_at=time.time(),
            max_attempts=max_attempts,
            archive_type=archive_type,
            content_type=content_type,
        )
        self._write_meta(held)
        return held

    def _read_meta(self, session_dir: Path) -> HeldFile | None:
        """Doc metadata cua mot phien; None neu hong hoac khong co."""
        meta = self._meta_path(session_dir)
        if not meta.is_file():
            return None
        try:
            return HeldFile(**json.loads(meta.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None

    def get(self, session_id: str) -> HeldFile | None:
        """Lay phien con hieu luc; tra ve None neu khong co hoac da het han."""
        session_dir = self._session_dir(session_id)
        if session_dir is None or not session_dir.is_dir():
            return None
        held = self._read_meta(session_dir)
        if held is None:
            return None
        if self._ttl and held.age() > self._ttl:
            self.release(session_id)
            return None
        if not Path(held.path).is_file():
            return None
        return held

    def record_attempt(self, session_id: str) -> int:
        """Tang bo dem nhap sai, tra ve so lan da thu.

        Doc - sua - ghi duoc bao ve bang khoa file (``flock``). Neu khong,
        nhieu request POST song song cung mot phien deu doc duoc cung mot gia
        tri cu, va gioi han "toi da 5 lan thu" bi vo hoan toan.
        """
        session_dir = self._session_dir(session_id)
        if session_dir is None or not session_dir.is_dir():
            return 0
        lock_path = session_dir / ".lock"
        try:
            with open(lock_path, "a+") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                try:
                    held = self.get(session_id)
                    if held is None:
                        return 0
                    updated = replace(held, attempts=held.attempts + 1)
                    self._write_meta(updated)
                    return updated.attempts
                finally:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        except OSError:
            return 0

    def release(self, session_id: str) -> None:
        """Xoa han phien va file dinh kem."""
        session_dir = self._session_dir(session_id)
        if session_dir is not None and session_dir.is_dir():
            shutil.rmtree(session_dir, ignore_errors=True)

    def purge_expired(self, now: float | None = None) -> int:
        """Don cac phien qua han; tra ve so phien da xoa."""
        now = time.time() if now is None else now
        removed = 0
        for session_dir in self._root.iterdir():
            if not session_dir.is_dir():
                continue
            held = self._read_meta(session_dir)
            # Thu muc khong doc duoc metadata coi nhu rac -> don luon.
            if held is None or held.age(now) >= self._ttl:
                shutil.rmtree(session_dir, ignore_errors=True)
                removed += 1
        return removed
