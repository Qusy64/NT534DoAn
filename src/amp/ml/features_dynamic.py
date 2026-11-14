"""Trich xuat dac trung hanh vi tu bao cao sandbox (tang ML thu hai).

Doc duoc ca bao cao CAPEv2 lan Cuckoo 2.0.7 vi hai dinh dang chia se chung
khung ``behavior / network / signatures``. Nhung truong chi CAPE moi co
(``ttps``, ``CAPE.configs``) duoc lay qua ``SandboxReport`` da chuan hoa, nen
khi chay voi Cuckoo cac dac trung do don gian bang 0.

Day la tang thay the luat tay ``severity > 2 or count(2) > 2`` cua ban goc:
thay vi 2 nguong do nguoi dat, mo hinh hoc tu ca 44 chieu hanh vi.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from amp.behaviour import extract_behaviour_markers
from amp.models import SandboxReport
from amp.ml.schema import DYNAMIC_FEATURES

MAX_CALLS_SCANNED = 200_000

API_CATEGORIES = (
    "process",
    "registry",
    "file",
    "network",
    "synchronisation",
    "crypto",
    "services",
    "system",
    "misc",
)

#: Vai API mang ten gay nham, phai xet TRUOC bang tu khoa ben duoi.
#:
#: ``GetSystemTimeAsFileTime`` co chu "file" nhung chi lay gio he thong - xep
#: no vao nhom file thi tinh sai ty le thao tac tep, ma do lai la dac trung
#: nang nhat cua mo hinh dong.
API_NAME_EXCEPTIONS = (
    ("system", ("getsystemtimeasfiletime", "getfileversioninfo")),
)

#: Tu khoa de xep mot API vao nhom chuc nang.
#:
#: PHAI phu CA HAI tang ten goi, vi hai sandbox ghi khac nhau:
#:   * Cuckoo (tap MalBehavD dung de huan luyen) ghi ten tang Win32:
#:     ``CreateFileW``, ``ReadFile``, ``RegQueryValueExA``...
#:   * CAPEv2 (chay that) hook sau hon va ghi ten tang Nt*:
#:     ``NtOpenFile``, ``NtQueryInformationFile``, ``NtQueryKey``...
#:
#: Bang dau tien chi co tu khoa tang Win32. Hau qua do duoc tren 60 bao cao
#: CAPE that: 7.401 lan goi ``ntsetinformationfile``, 6.868 lan ``ntopenfile``,
#: 3.219 lan ``ntqueryinformationfile`` deu roi vao nhom "misc" thay vi "file".
#: Cung mot hanh vi doc ghi tep bi dem vao hai nhom khac nhau tuy sandbox, nen
#: ``api_ratio_file`` - dac trung chiem hon nua trong so cua mo hinh dong -
#: tut tu 0,1384 (luc huan luyen) xuong 0,0259 (luc chay that).
API_NAME_HINTS = (
    ("process", ("createprocess", "openprocess", "terminateprocess", "createremotethread",
                 "writeprocessmemory", "virtualalloc", "ntopenprocess", "resumethread",
                 # tang Nt* cua CAPE
                 "ntcreateuserprocess", "ntterminateprocess", "ntallocatevirtualmemory",
                 "ntprotectvirtualmemory", "ntreadvirtualmemory", "ntwritevirtualmemory",
                 "ntmapviewofsection", "ntunmapviewofsection", "ntcreatethread",
                 "ntresumethread", "ntsuspendthread", "ntsetcontextthread",
                 "ldrloaddll", "ldrgetdllhandle", "ldrgetprocedureaddress")),
    ("registry", ("regopen", "regset", "regquery", "regcreate", "regdelete", "ntopenkey",
                  "ntsetvalue", "ntqueryvalue",
                  # tang Nt* cua CAPE
                  "regclose", "regenum", "ntcreatekey", "ntdeletekey", "ntquerykey",
                  "ntenumeratekey", "ntenumeratevaluekey", "ntdeletevaluekey",
                  "ntqueryvaluekey", "ntsetvaluekey", "ntrenamekey")),
    ("file", ("createfile", "readfile", "writefile", "deletefile", "findfirstfile",
              "movefile", "copyfile", "ntcreatefile", "setfile",
              # tang Nt* cua CAPE
              "ntopenfile", "ntreadfile", "ntwritefile", "ntdeletefile",
              "ntsetinformationfile", "ntqueryinformationfile", "ntqueryattributesfile",
              "ntqueryfullattributesfile", "ntquerydirectoryfile", "ntdeviceiocontrolfile",
              "ntopendirectoryobject", "getfileattributes", "getfilesize", "getfiletype")),
    ("network", ("internet", "httpopen", "httpsend", "wsasend", "wsarecv", "connect",
                 "send", "recv", "getaddrinfo", "dnsquery", "urldownload",
                 "wsastartup", "wsasocket", "closesocket", "gethostby", "winhttp")),
    ("synchronisation", ("createmutex", "openmutex", "createevent", "waitforsingle",
                         "ntcreatemutant", "ntopenmutant", "ntreleasemutant",
                         "ntcreateevent", "ntwaitfor", "ntdelayexecution")),
    ("crypto", ("crypt", "bcrypt", "ncrypt", "cryptacquire", "cryptencrypt", "cryptdecrypt")),
    ("services", ("openservice", "createservice", "startservice", "openscmanager",
                  "controlservice", "deleteservice", "enumservices")),
    ("system", ("isdebuggerpresent", "getsystem", "ntquerysystem", "getcomputername",
                "getusername", "loadlibrary", "getprocaddress",
                "ntqueryinformationtoken", "gettickcount", "queryperformancecounter",
                "getlocaltime", "getsystemtime", "getversion", "getnativesysteminfo")),
)

#: Chi giu cac API thuc su thao tac LEN TIEN TRINH KHAC.
#:
#: Danh sach dau tien cua file nay rong hon nhieu (co ca
#: ``NtAllocateVirtualMemory``, ``NtResumeThread``, ``NtMapViewOfSection``).
#: Do tren 2.570 mau Cuckoo that cua tap MalBehavD-V1 thi danh sach rong do
#: kich hoat tren **89.4% mau lanh tinh** va 89.9% mau doc hai - tuc la khong
#: phan biet duoc gi, vi moi tien trinh binh thuong deu cap phat bo nho va
#: tao luong. Danh sach duoi day do duoc 4.0% / 13.5%, ty le 3.4 lan.
#:
#: Dau hieu nay co y DO BAO PHU THAP: no la mot dau hieu, khong phai mot bo
#: phan loai. Khi no kich hoat thi phai co y nghia.
ANTIVM_SIGNATURE_MARKERS = ("antivm", "antisandbox", "antidbg", "checks_debugger", "stealth")
PACKER_SIGNATURE_MARKERS = ("packer", "peid", "obfuscat", "entropy")

SUSPICIOUS_TLDS = (".top", ".xyz", ".tk", ".ru", ".su", ".cc", ".pw", ".icu", ".click")
BENIGN_DOMAIN_MARKERS = ("microsoft.com", "windowsupdate", "msftncsi", "digicert",
                         "verisign", "pki.goog", "windows.com", "msedge")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _sequence(value: Any) -> Sequence[Any]:
    return value if isinstance(value, (list, tuple)) else ()


def _count(summary: Mapping[str, Any], key: str) -> int:
    return len(_sequence(summary.get(key)))


def categorise_api(name: str) -> str:
    """Xep mot ten API vao nhom chuc nang, phu ca ten Win32 lan ten Nt* cua CAPE."""
    lowered = name.lower()
    for category, exceptions in API_NAME_EXCEPTIONS:
        if any(word in lowered for word in exceptions):
            return category
    for category, hints in API_NAME_HINTS:
        if any(hint in lowered for hint in hints):
            return category
    return "misc"


#: Giu ten cu de khong pha ma goi noi bo.
_classify_api = categorise_api


def _iter_calls(behavior: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    scanned = 0
    for process in _sequence(behavior.get("processes")):
        for call in _sequence(_mapping(process).get("calls")):
            if not isinstance(call, Mapping):
                continue
            scanned += 1
            if scanned > MAX_CALLS_SCANNED:
                return
            yield call


def _api_statistics(behavior: Mapping[str, Any]) -> tuple[int, set[str], dict[str, int]]:
    """Tra ve (tong so call, tap API khac nhau, so call theo tung nhom)."""
    per_category = {category: 0 for category in API_CATEGORIES}
    distinct: set[str] = set()
    total = 0

    for call in _iter_calls(behavior):
        api = str(call.get("api", ""))
        if not api:
            continue
        total += 1
        distinct.add(api.lower())
        category = str(call.get("category") or "").lower()
        if category not in per_category:
            category = _classify_api(api)
        per_category[category] += 1

    if total == 0:
        # Khong co chi tiet call -> dung apistats (CAPE/Cuckoo deu xuat truong nay).
        for _pid, stats in _mapping(behavior.get("apistats")).items():
            for api, count in _mapping(stats).items():
                try:
                    count = int(count)
                except (TypeError, ValueError):
                    continue
                total += count
                distinct.add(str(api).lower())
                per_category[_classify_api(str(api))] += count

    return total, distinct, per_category


def _network_features(network: Mapping[str, Any]) -> dict[str, float]:
    domains = []
    for item in _sequence(network.get("domains")):
        if isinstance(item, Mapping):
            domains.append(str(item.get("domain", "")))
        elif isinstance(item, str):
            domains.append(item)
    for item in _sequence(network.get("dns")):
        if isinstance(item, Mapping):
            domains.append(str(item.get("request", "")))

    suspicious = sum(
        1
        for domain in domains
        if domain
        and not any(marker in domain.lower() for marker in BENIGN_DOMAIN_MARKERS)
        and any(domain.lower().endswith(tld) for tld in SUSPICIOUS_TLDS)
    )
    return {
        "n_dns": float(len(_sequence(network.get("dns")))),
        "n_http": float(
            len(_sequence(network.get("http"))) + len(_sequence(network.get("http_ex")))
        ),
        "n_tcp": float(len(_sequence(network.get("tcp")))),
        "n_udp": float(len(_sequence(network.get("udp")))),
        "n_hosts": float(len(_sequence(network.get("hosts")))),
        "n_suspicious_domains": float(suspicious),
    }


def _dropped_features(raw: Mapping[str, Any]) -> dict[str, float]:
    dropped = _sequence(raw.get("dropped"))
    entropies = []
    for item in dropped:
        value = _mapping(item).get("entropy")
        try:
            entropies.append(float(value))
        except (TypeError, ValueError):
            continue
    return {
        "n_dropped_files": float(len(dropped)),
        "entropy_dropped_max": max(entropies) if entropies else 0.0,
    }


def _signature_features(report: SandboxReport) -> dict[str, float]:
    severities: list[int] = []
    names: list[str] = []
    for signature in report.signatures:
        names.append(str(signature.get("name", "")).lower())
        try:
            severities.append(int(signature.get("severity", 0)))
        except (TypeError, ValueError):
            severities.append(0)
    joined = " ".join(names)
    return {
        "n_signatures": float(len(report.signatures)),
        "n_sig_sev1": float(sum(1 for s in severities if s == 1)),
        "n_sig_sev2": float(sum(1 for s in severities if s == 2)),
        "n_sig_sev3plus": float(sum(1 for s in severities if s >= 3)),
        "max_severity": float(max(severities)) if severities else 0.0,
        "mean_severity": float(sum(severities) / len(severities)) if severities else 0.0,
        "has_antivm_signature": float(
            any(marker in joined for marker in ANTIVM_SIGNATURE_MARKERS)
        ),
        "has_packer_signature": float(
            any(marker in joined for marker in PACKER_SIGNATURE_MARKERS)
        ),
    }


def extract_dynamic_features(report: SandboxReport) -> dict[str, float]:
    """Chuyen mot bao cao sandbox thanh vector dac trung hanh vi."""
    raw = report.raw
    behavior = _mapping(raw.get("behavior"))
    summary = _mapping(behavior.get("summary"))
    network = _mapping(raw.get("network"))

    total_calls, distinct_apis, per_category = _api_statistics(behavior)
    denominator = float(total_calls) or 1.0

    features: dict[str, float] = {
        "sandbox_score": float(report.score),
        "n_ttps": float(len(report.ttps)),
        "n_families": float(len(report.malware_families)),
        "n_c2_indicators": float(len(report.c2_indicators)),
        "n_processes": float(len(_sequence(behavior.get("processes")))),
        "n_api_calls": float(total_calls),
        "n_api_distinct": float(len(distinct_apis)),
        "n_dll_loaded": float(_count(summary, "dll_loaded")),
        "n_file_created": float(_count(summary, "file_created")),
        "n_file_written": float(_count(summary, "file_written")),
        "n_file_deleted": float(_count(summary, "file_deleted")),
        "n_file_opened": float(_count(summary, "file_opened")),
        "n_regkey_written": float(_count(summary, "regkey_written")),
        "n_regkey_opened": float(_count(summary, "regkey_opened")),
        "n_command_line": float(_count(summary, "command_line")),
        "n_mutexes": float(_count(summary, "mutex")),
    }
    features.update(_signature_features(report))
    features.update(_network_features(network))
    features.update(_dropped_features(raw))
    features.update(extract_behaviour_markers(summary, distinct_apis))
    for category in API_CATEGORIES:
        features[f"api_ratio_{category}"] = per_category[category] / denominator

    return {name: float(features.get(name, 0.0)) for name in DYNAMIC_FEATURES}


def dynamic_features_to_vector(features: Mapping[str, float]) -> list[float]:
    return [float(features.get(name, 0.0)) for name in DYNAMIC_FEATURES]


# --------------------------------------------------------------------------
# Dac trung theo TEN API cu the
# --------------------------------------------------------------------------
#: Dac trung DEM so lan goi mot API. Phu thuoc do dai bao cao.
API_FEATURE_PREFIX = "api:"

#: Dac trung CO/KHONG goi mot API. Bat bien theo do dai bao cao, nen dung
#: duoc khi tap huan luyen va bao cao that co do dai rat khac nhau.
API_PRESENCE_PREFIX = "has_api:"


def extract_api_counts(report: SandboxReport) -> dict[str, int]:
    """Dem so lan goi tung API trong bao cao (ten API viet thuong).

    Uu tien duyet chi tiet tung call; neu bao cao chi co ``apistats`` thi lay
    tu do. Hai nguon nay CAPE va Cuckoo deu xuat.
    """
    behavior = _mapping(report.raw.get("behavior"))
    counts: dict[str, int] = {}

    for call in _iter_calls(behavior):
        api = str(call.get("api", "")).lower()
        if api:
            counts[api] = counts.get(api, 0) + 1

    if not counts:
        for _pid, stats in _mapping(behavior.get("apistats")).items():
            for api, count in _mapping(stats).items():
                try:
                    counts[str(api).lower()] = counts.get(str(api).lower(), 0) + int(count)
                except (TypeError, ValueError):
                    continue
    return counts


def report_from_api_sequence(sequence: Sequence[str]) -> SandboxReport:
    """Dung mot bao cao toi thieu tu chuoi ten API.

    Dung luc HUAN LUYEN tren cac tap du lieu chi co chuoi API (vi du
    MalBehavD-V1). Nho di qua dung ``SandboxReport`` nhu luc chay that, dac
    trung duoc tinh bang **cung mot doan ma** o ca hai phia - cach chac chan
    nhat de khong bi lech train/serve.
    """
    return SandboxReport(
        backend="dataset",
        task_id=0,
        raw={"behavior": {"processes": [{"calls": [{"api": name} for name in sequence]}]}},
    )


def build_vector(
    report: SandboxReport, feature_names: Sequence[str]
) -> list[float]:
    """Dung vector dac trung theo DUNG danh sach ten ma mo hinh da hoc.

    ``feature_names`` co the tron hai loai: ten trong ``DYNAMIC_FEATURES`` va
    ten dang ``api:<ten_api>``. Mo hinh quyet dinh no can gi, khong phai schema
    cung quyet dinh - nho vay doi tap huan luyen khong phai sua ma nguon.
    """
    summary = extract_dynamic_features(report)
    api_counts: dict[str, int] | None = None
    vector: list[float] = []
    for name in feature_names:
        if name.startswith(API_PRESENCE_PREFIX):
            if api_counts is None:
                api_counts = extract_api_counts(report)
            vector.append(
                1.0 if name[len(API_PRESENCE_PREFIX):] in api_counts else 0.0
            )
        elif name.startswith(API_FEATURE_PREFIX):
            if api_counts is None:
                api_counts = extract_api_counts(report)
            vector.append(float(api_counts.get(name[len(API_FEATURE_PREFIX):], 0)))
        else:
            vector.append(float(summary.get(name, 0.0)))
    return vector
