"""Giao dien chung cho moi sandbox.

Nho lop truu tuong nay ma viec doi Cuckoo -> CAPEv2 chi la doi mot dong cau
hinh (``AMP_SANDBOX_BACKEND``), phan con lai cua pipeline khong he biet ben
duoi la sandbox nao.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from amp.models import SandboxReport


@runtime_checkable
class Sandbox(Protocol):
    """Hop dong toi thieu ma moi backend sandbox phai dap ung."""

    name: str

    def submit(self, sample: Path | str, archive_password: str | None = None) -> int | str:
        """Nop mau, tra ve task id."""

    def wait_for_report(self, task_id: int | str) -> SandboxReport:
        """Cho den khi co bao cao va tra ve ban da chuan hoa."""

    def analyze(self, sample: Path | str, archive_password: str | None = None) -> SandboxReport:
        """Nop mau roi cho ket qua."""


class SandboxError(RuntimeError):
    """Loi khi lam viec voi sandbox."""
