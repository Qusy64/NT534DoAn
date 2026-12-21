#!/usr/bin/env python3
"""CAPEv2 GIA LAP chay lau dai - de demo truc tiep ma khong lam sap may lab.

    python scripts/cape_stub_service.py           # nghe 127.0.0.1:8900
    python scripts/cape_stub_service.py --port 8901

VI SAO CAN:
    Tren may lab hien tai, nop mot mau cho CAPEv2 THAT se khien no co khoi
    dong may ao phan tich, va vi dang chay ao hoa long (Windows ->
    VirtualBox -> KVM) nen CA MAY BI KHOI DONG LAI. Da do: hai lan thu, hai
    lan may reboot, task ket o trang thai "pending".

    Vi vay khi demo truc tiep (quay video, trinh bay), tro AMP sang ban gia
    lap nay. No noi DUNG REST API cua CAPEv2 - cung duong di du lieu, cung
    ma xu ly trong src/amp/sandbox/cape.py - chi khac la khong co may ao nao
    that su chay mau.

KHONG DUOC trinh bay ban nay nhu sandbox that. Noi ro trong video va bao cao.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

from demo import cape_stub  # noqa: E402

MAC_DINH = 8900


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=MAC_DINH)
    args = parser.parse_args()

    state: dict = {}
    server, port = cape_stub(state, port=args.port)
    print(f"CAPEv2 GIA LAP dang nghe tren http://127.0.0.1:{port}", flush=True)
    print("  Day KHONG phai sandbox that - khong co may ao nao chay mau.", flush=True)
    print("  Dung de demo truc tiep ma khong lam sap may lab.", flush=True)
    print(f"  Tro AMP sang day:  AMP_CAPE_URL=http://127.0.0.1:{port}", flush=True)
    try:
        import threading

        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
