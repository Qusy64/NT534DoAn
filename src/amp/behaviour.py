"""Phat hien dau hieu hanh vi dac trung cua ma doc tu bao cao sandbox.

Module nay **khong thuoc ve ML**. No nam rieng vi hai ly do:

1. Day la phan tich hanh vi thuan tuy - doi chieu duong dan va ten API voi
   danh sach da biet, anh xa sang ky thuat MITRE ATT&CK. Khong co mo hinh nao.
2. Bo luat (``amp.verdict.rules``) can dung no, ma bo luat phai chay duoc khi
   ``AMP_ML_ENABLED=0``. Neu de trong goi ``amp.ml`` thi ban "do an thuc hanh"
   se keo theo ca goi ML - pha vo dung dieu kien ma cai tien 3 cam ket.

Cac danh sach duoi day duoc choc bang do dac tren du lieu that, khong phai
doan - xem ghi chu tai tung hang so.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _sequence(value: Any) -> Sequence[Any]:
    return value if isinstance(value, (list, tuple)) else ()


INJECTION_APIS = frozenset({
    "writeprocessmemory",      # ghi vao bo nho tien trinh khac
    "ntwritevirtualmemory",
    "createremotethread",      # tao luong trong tien trinh khac
    "rtlcreateuserthread",
    "ntsetcontextthread",      # doi thanh ghi cua luong khac (thread hijack)
    "queueuserapc",            # tiem qua hang doi APC
    "virtualallocex",          # cap phat bo nho TRONG tien trinh khac
    "setwindowshookexa",       # hook toan he thong -> nap DLL vao tien trinh khac
})

PERSISTENCE_MARKERS = (
    "currentversion\\run",
    "currentversion\\runonce",
    "currentversion\\policies\\explorer\\run",
    "currentcontrolset\\services",
    "\\startup\\",
    "schedule\\taskcache",
    "winlogon\\shell",
)

CREDENTIAL_MARKERS = (
    "login data", "cookies", "web data", "key3.db", "key4.db", "logins.json",
    "wallet.dat", "\\credentials", "signons.sqlite", "formhistory.sqlite",
)

#: Ten khoa trong behavior.summary: Cuckoo 2.x truoc, CAPEv2 sau. CAPE con co
#: "keys" (khoa chi duoc mo/doc) - co y KHONG dung cho dau hieu cai dat.
REGKEY_WRITTEN_KEYS = ("regkey_written", "write_keys")
FILE_TOUCHED_KEYS = ("file_opened", "file_read", "file_created",
                     "files", "read_files", "write_files")


def extract_behaviour_markers(
    summary: Mapping[str, Any], distinct_apis: set[str]
) -> dict[str, float]:
    """Ba dau hieu hanh vi, moi dau hieu ung voi mot ky thuat MITRE ATT&CK."""
    regkeys = " ".join(
        str(k).lower() for key in REGKEY_WRITTEN_KEYS for k in _sequence(summary.get(key))
    )
    files_touched = " ".join(
        str(k).lower() for key in FILE_TOUCHED_KEYS for k in _sequence(summary.get(key))
    )
    return {
        # T1055 - Process Injection
        "has_injection_api": float(bool(distinct_apis & INJECTION_APIS)),
        # T1547.001 - Registry Run Keys / Startup Folder
        "has_persistence_regkey": float(
            any(marker in regkeys for marker in PERSISTENCE_MARKERS)
        ),
        # T1555.003 - Credentials from Web Browsers
        "has_credential_access": float(
            any(marker in files_touched for marker in CREDENTIAL_MARKERS)
        ),
    }
