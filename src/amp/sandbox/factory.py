"""Chon backend sandbox theo cau hinh - diem duy nhat biet ten cac backend."""

from __future__ import annotations

from typing import Any

from amp.config import SandboxConfig
from amp.sandbox.base import Sandbox, SandboxError
from amp.sandbox.cape import CapeSandbox
from amp.sandbox.cuckoo_legacy import CuckooSandbox

_BACKENDS = {"cape": CapeSandbox, "cuckoo": CuckooSandbox}


def build_sandbox(config: SandboxConfig, session: Any | None = None) -> Sandbox:
    backend = (config.backend or "cape").lower()
    try:
        factory = _BACKENDS[backend]
    except KeyError:
        raise SandboxError(
            f"Backend sandbox khong ho tro: {backend!r} (chon: {', '.join(_BACKENDS)})"
        ) from None
    return factory(config, session=session)
