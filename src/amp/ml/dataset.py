"""Dung tap du lieu cho mo hinh dong (tang ML thu hai).

Co hai duong:

1. **That** - ``load_report_corpus``: doc mot thu muc bao cao JSON cua
   CAPE/Cuckoo kem file nhan ``labels.csv`` (``report,label``). Day la cach
   dung trong bao cao: nhan lay tu VirusTotal (>= 5 engine bao doc hai = 1,
   0 engine = 0) hoac tu MISP.

2. **Mo phong** - ``synthesise_dynamic_corpus``: sinh du lieu theo hai ho
   hanh vi (lanh tinh / doc hai) de he thong chay duoc ngay khi chua co kho
   bao cao. Mo hinh huan luyen tu day **chi de chay thu**, metadata se mang
   co ``synthetic=True`` va giao dien se hien canh bao.
"""

from __future__ import annotations

import csv
import json
import random
from pathlib import Path
from typing import Iterator

from amp.ml.features_dynamic import dynamic_features_to_vector, extract_dynamic_features
from amp.ml.schema import DYNAMIC_FEATURES
from amp.models import SandboxReport


def _report_from_json(path: Path) -> SandboxReport:
    raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    backend = "cape" if ("CAPE" in raw or "cape" in raw or "ttps" in raw) else "cuckoo"
    if backend == "cape":
        from amp.sandbox.cape import normalise_cape_report

        return normalise_cape_report(path.stem, raw)
    from amp.sandbox.cuckoo_legacy import normalise_cuckoo_report

    return normalise_cuckoo_report(path.stem, raw)


def iter_labelled_reports(
    reports_dir: Path, labels_csv: Path
) -> Iterator[tuple[list[float], int]]:
    with open(labels_csv, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            name = (row.get("report") or "").strip()
            if not name:
                continue
            path = reports_dir / name
            if not path.is_file():
                continue
            try:
                label = int(row.get("label", "0"))
            except ValueError:
                continue
            features = extract_dynamic_features(_report_from_json(path))
            yield dynamic_features_to_vector(features), label


def load_report_corpus(
    reports_dir: Path, labels_csv: Path
) -> tuple[list[list[float]], list[int]]:
    vectors: list[list[float]] = []
    labels: list[int] = []
    for vector, label in iter_labelled_reports(reports_dir, labels_csv):
        vectors.append(vector)
        labels.append(label)
    return vectors, labels


# --------------------------------------------------------------- mo phong
#: Khoang gia tri quan sat duoc tu bao cao that cua do an va tu tai lieu
#: Cuckoo/CAPE. Dang (trung binh_lanh, lech_lanh, trung binh_doc, lech_doc).
_PROFILES: dict[str, tuple[float, float, float, float]] = {
    # Co y de hai phan bo CHONG LAN manh: neu tach bach qua, mo hinh chi hoc
    # mot dac trung (vi du sandbox_score) va con so dep se danh lua nguoi doc.
    "sandbox_score": (1.6, 2.0, 4.8, 3.0),
    "n_signatures": (6, 5, 18, 11),
    "n_sig_sev1": (2.5, 2.0, 4.5, 3.0),
    "n_sig_sev2": (1.5, 2.0, 7.0, 5.5),
    "n_sig_sev3plus": (0.6, 1.2, 6.0, 5.0),
    "max_severity": (1.8, 1.3, 4.0, 2.2),
    "mean_severity": (1.2, 0.7, 2.2, 1.0),
    "n_ttps": (1.2, 2.0, 6.0, 5.0),
    "n_families": (0.05, 0.25, 0.8, 0.8),
    "n_c2_indicators": (0.05, 0.3, 1.1, 1.5),
    "n_processes": (1.5, 0.8, 4.5, 2.5),
    "n_api_calls": (12000, 14000, 48000, 42000),
    "n_api_distinct": (45, 20, 120, 40),
    "n_dll_loaded": (12, 6, 24, 10),
    "n_file_created": (12, 15, 700, 600),
    "n_file_written": (120, 300, 1400, 1800),
    "n_file_deleted": (1, 2, 20, 30),
    "n_file_opened": (90, 60, 1800, 1200),
    "n_regkey_written": (2, 3, 25, 20),
    "n_regkey_opened": (20, 15, 90, 60),
    "n_command_line": (0.3, 0.6, 3, 3),
    "n_dropped_files": (20, 60, 500, 900),
    "n_mutexes": (1.5, 1.5, 8, 6),
    "n_dns": (2, 2, 14, 10),
    "n_http": (1.5, 2, 22, 18),
    "n_tcp": (3, 3, 25, 18),
    "n_udp": (2, 2, 18, 14),
    "n_hosts": (2, 2, 14, 10),
    "n_suspicious_domains": (0.0, 0.2, 2.2, 2.0),
    "entropy_dropped_max": (4.6, 2.0, 6.6, 1.6),
}

_RATIO_PROFILES: dict[str, tuple[float, float]] = {
    # (ty le trung binh o mau lanh, ty le trung binh o mau doc)
    "api_ratio_process": (0.10, 0.30),
    "api_ratio_registry": (0.18, 0.08),
    "api_ratio_file": (0.30, 0.34),
    "api_ratio_network": (0.02, 0.05),
    "api_ratio_synchronisation": (0.06, 0.03),
    "api_ratio_crypto": (0.01, 0.04),
    "api_ratio_services": (0.01, 0.02),
    "api_ratio_system": (0.30, 0.13),
    "api_ratio_misc": (0.02, 0.01),
}

_FLAG_PROFILES: dict[str, tuple[float, float]] = {
    # (xac suat bang 1 o mau lanh, o mau doc)
    "has_injection_api": (0.12, 0.62),
    "has_persistence_regkey": (0.18, 0.60),
    "has_antivm_signature": (0.10, 0.52),
    "has_packer_signature": (0.16, 0.48),
    "has_credential_access": (0.06, 0.44),
}


LABEL_NOISE = 0.06


def synthesise_dynamic_corpus(
    n_samples: int = 2000, seed: int = 42, label_noise: float = LABEL_NOISE
) -> tuple[list[list[float]], list[int]]:
    """Sinh kho mau mo phong - CHI de chay thu pipeline, khong phai ket qua that.

    Co tron ``label_noise`` nhan sai de con so danh gia khong dep gia tao:
    mot bo du lieu mo phong "sach se" se cho accuracy 100% va lam nguoi doc
    bao cao hieu nham ve chat luong mo hinh.
    """
    rng = random.Random(seed)
    vectors: list[list[float]] = []
    labels: list[int] = []

    for index in range(n_samples):
        malicious = index % 2 == 0
        row: dict[str, float] = {}
        for name, (mean_b, std_b, mean_m, std_m) in _PROFILES.items():
            mean, std = (mean_m, std_m) if malicious else (mean_b, std_b)
            row[name] = max(0.0, rng.gauss(mean, std))
        ratios = {
            name: max(0.0, rng.gauss(pair[1] if malicious else pair[0], 0.05))
            for name, pair in _RATIO_PROFILES.items()
        }
        total = sum(ratios.values()) or 1.0
        row.update({name: value / total for name, value in ratios.items()})
        for name, (p_benign, p_malicious) in _FLAG_PROFILES.items():
            row[name] = float(rng.random() < (p_malicious if malicious else p_benign))

        vectors.append([float(row.get(name, 0.0)) for name in DYNAMIC_FEATURES])
        label = 1 if malicious else 0
        if rng.random() < label_noise:
            label = 1 - label
        labels.append(label)

    return vectors, labels
