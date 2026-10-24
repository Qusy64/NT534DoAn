"""Tai hien NGUYEN VAN luat phan loai cua he thong cu, de so sanh cho cong bang.

Nguon: ``legacy/cuckoo_socket_server.py``, ham ``analyze_report()``:

    dt = data['signatures']
    for item in dt:
        if item['severity'] > 1:
            list_level.append(item['severity'])
            list_describ.append(item['description'])
    if len(list_level) == 0:
        return "Clean"
    list_level.sort()
    if list_level[-1] > 2 or list_level.count(2) > 2:
        return ",".join(list_describ)
    else:
        return "Warning"

Module nay **khong sua loi gi cua ban goc** - do la toan bo diem cua no. Doi
chieu cong bang thi phai chay dung doan ma cu, ke ca cho no se nem ngoai le.

Hai hanh vi cua ban goc duoc giu nguyen va danh dau ro:

* Bao cao khong co khoa ``signatures`` -> ``KeyError``. Trong ban goc, ngoai le
  nay bay ra giua ham ``response()`` cua mitmproxy, lam chet luong xu ly va
  **file di qua ma khong he duoc quet**.
* Khong he dung den ``info.score`` cua Cuckoo. Mau bi Cuckoo cham 0.0 diem ma
  khong sinh signature nao se duoc ket luan la "Clean".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from amp.models import Decision


@dataclass(frozen=True, slots=True)
class LegacyVerdict:
    """Ket qua chay luat cu, kem thong tin ban goc co sap hay khong."""

    raw_result: str
    decision: Decision
    crashed: bool = False
    crash_reason: str = ""

    @property
    def label(self) -> str:
        if self.crashed:
            return "CRASH"
        if self.raw_result == "Clean":
            return "Clean"
        if self.raw_result == "Warning":
            return "Warning"
        return "Malicious"


def legacy_analyze_report(report: Mapping[str, Any]) -> LegacyVerdict:
    """Chay dung luat cu tren mot bao cao Cuckoo/CAPE dang dict."""
    try:
        signatures = report["signatures"]
    except (KeyError, TypeError) as exc:
        # Ban goc khong bat loi nay: ngoai le bay len mitmproxy, luong xu ly
        # chet, va file duoc tra ve cho nguoi dung ma khong qua buoc nao.
        return LegacyVerdict(
            raw_result="",
            decision=Decision.ALLOW,
            crashed=True,
            crash_reason=f"{type(exc).__name__}: bao cao khong co khoa 'signatures'",
        )

    levels: list[int] = []
    descriptions: list[str] = []
    for item in signatures:
        try:
            severity = item["severity"]
        except (KeyError, TypeError):
            continue
        if severity > 1:
            levels.append(severity)
            descriptions.append(str(item.get("description", "")))

    if not levels:
        return LegacyVerdict(raw_result="Clean", decision=Decision.ALLOW)

    levels.sort()
    if levels[-1] > 2 or levels.count(2) > 2:
        return LegacyVerdict(raw_result=",".join(descriptions), decision=Decision.BLOCK)
    return LegacyVerdict(raw_result="Warning", decision=Decision.WARN)


def legacy_proxy_decision(verdict: LegacyVerdict) -> Decision:
    """Quyet dinh cuoi cung cua PROXY cu, ke ca loi logic trong do.

    ``legacy/misp_mitmproxy.py`` viet:

        if ("Clean" not in result) or ("Warning" not in result):
            flow.response = ... 403 BLOCKED

    Dung ``or`` giua hai phu dinh khien bieu thuc **luon dung**: chuoi "Clean"
    khong chua "Warning" nen ve phai da dung; chuoi "Warning" khong chua
    "Clean" nen ve trai dung. Ket qua la moi file khong trung MISP deu bi chan
    403 - ke ca file hoan toan sach. Day la mot loi that trong ban goc, giu
    lai o day de bao cao doi chieu duoc.
    """
    if verdict.crashed:
        return Decision.ALLOW          # ngoai le -> khong co phan hoi thay the
    result = verdict.raw_result
    if ("Clean" not in result) or ("Warning" not in result):
        return Decision.BLOCK
    return Decision.ALLOW              # nhanh nay khong bao gio chay duoc
