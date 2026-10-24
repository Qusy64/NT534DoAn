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

# Dung khi bao cao chi co apistats (khong co chi tiet tung call).
API_NAME_HINTS = (
    ("process", ("createprocess", "openprocess", "terminateprocess", "createremotethread",
                 "writeprocessmemory", "virtualalloc", "ntopenprocess", "resumethread")),
    ("registry", ("regopen", "regset", "regquery", "regcreate", "regdelete", "ntopenkey",
                  "ntsetvalue", "ntqueryvalue")),
    ("file", ("createfile", "readfile", "writefile", "deletefile", "findfirstfile",
              "movefile", "copyfile", "ntcreatefile", "setfile")),
    ("network", ("internet", "httpopen", "httpsend", "wsasend", "wsarecv", "connect",
                 "send", "recv", "getaddrinfo", "dnsquery", "urldownload")),
    ("synchronisation", ("createmutex", "openmutex", "createevent", "waitforsingle",
                         "ntcreatemutant")),
    ("crypto", ("crypt", "bcrypt", "ncrypt", "cryptacquire", "cryptencrypt", "cryptdecrypt")),
    ("services", ("openservice", "createservice", "startservice", "openscmanager",
                  "controlservice")),
    ("system", ("isdebuggerpresent", "getsystem", "ntquerysystem", "getcomputername",
                "getusername", "loadlibrary", "getprocaddress")),
)

INJECTION_APIS = frozenset({
    "writeprocessmemory", "ntwritevirtualmemory", "createremotethread",
    "ntcreatethreadex", "ntmapviewofsection", "setwindowshookexa",
    "setwindowshookexw", "queueuserapc", "ntunmapviewofsection",
    "virtualallocex", "ntallocatevirtualmemory", "ntresumethread",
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


def _classify_api(name: str) -> str:
    lowered = name.lower()
    for category, hints in API_NAME_HINTS:
        if any(hint in lowered for hint in hints):
            return category
    return "misc"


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


def _behaviour_markers(summary: Mapping[str, Any], distinct_apis: set[str]) -> dict[str, float]:
    regkeys = " ".join(
        str(k).lower() for k in _sequence(summary.get("regkey_written"))
    )
    files_touched = " ".join(
        str(k).lower()
        for key in ("file_opened", "file_read", "file_created")
        for k in _sequence(summary.get(key))
    )
    return {
        "has_injection_api": float(bool(distinct_apis & INJECTION_APIS)),
        "has_persistence_regkey": float(
            any(marker in regkeys for marker in PERSISTENCE_MARKERS)
        ),
        "has_credential_access": float(
            any(marker in files_touched for marker in CREDENTIAL_MARKERS)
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
    features.update(_behaviour_markers(summary, distinct_apis))
    for category in API_CATEGORIES:
        features[f"api_ratio_{category}"] = per_category[category] / denominator

    return {name: float(features.get(name, 0.0)) for name in DYNAMIC_FEATURES}


def dynamic_features_to_vector(features: Mapping[str, float]) -> list[float]:
    return [float(features.get(name, 0.0)) for name in DYNAMIC_FEATURES]
