"""Diem nap cho mitmproxy.

    mitmdump -s src/amp/proxy/mitm_entry.py

Tach rieng khoi ``addon.py`` de module addon van import duoc trong unit test
ma khong tu dung ca pipeline (can mang, can model).
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[2]
if str(_SRC) not in sys.path:  # cho phep chay truc tiep tu repo chua cai dat
    sys.path.insert(0, str(_SRC))

from amp.proxy.addon import AmpAddon  # noqa: E402

addons = [AmpAddon()]
