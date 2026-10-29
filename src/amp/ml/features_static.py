"""Trich xuat dac trung tinh tu file PE (tang ML thu nhat).

Chay trong vai chuc mili giay ngay tai gateway, truoc khi detonate. Dinh nghia
tung dac trung bam sat script ``integrated_features_extraction.py`` cua tap
ClaMP de mo hinh huan luyen tren ClaMP dung duoc trong thuc te.

Ham ``extract_static_features`` khong bao gio nem ngoai le: file khong phai PE
tra ve ``None`` de pipeline biet ma bo qua tang nay.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Mapping

from amp.ml.schema import BENIGN_SECTION_NAMES, STATIC_FEATURES

FILE_HEADER_CHAR_FLAGS = (
    "IMAGE_FILE_RELOCS_STRIPPED",
    "IMAGE_FILE_EXECUTABLE_IMAGE",
    "IMAGE_FILE_LINE_NUMS_STRIPPED",
    "IMAGE_FILE_LOCAL_SYMS_STRIPPED",
    "IMAGE_FILE_AGGRESIVE_WS_TRIM",
    "IMAGE_FILE_LARGE_ADDRESS_AWARE",
    "IMAGE_FILE_BYTES_REVERSED_LO",
    "IMAGE_FILE_32BIT_MACHINE",
    "IMAGE_FILE_DEBUG_STRIPPED",
    "IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP",
    "IMAGE_FILE_NET_RUN_FROM_SWAP",
    "IMAGE_FILE_SYSTEM",
    "IMAGE_FILE_DLL",
    "IMAGE_FILE_UP_SYSTEM_ONLY",
    "IMAGE_FILE_BYTES_REVERSED_HI",
)

DLL_CHAR_FLAGS = (
    "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE",
    "IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY",
    "IMAGE_DLLCHARACTERISTICS_NX_COMPAT",
    "IMAGE_DLLCHARACTERISTICS_NO_ISOLATION",
    "IMAGE_DLLCHARACTERISTICS_NO_SEH",
    "IMAGE_DLLCHARACTERISTICS_NO_BIND",
    "IMAGE_DLLCHARACTERISTICS_WDM_DRIVER",
    "IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE",
    "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA",
    "IMAGE_DLLCHARACTERISTICS_APPCONTAINER",
    "IMAGE_DLLCHARACTERISTICS_GUARD_CF",
)

VALID_IMAGE_BASES = frozenset({0x10000000, 0x00010000, 0x00400000})


def shannon_entropy(data: bytes) -> float:
    """Entropy Shannon cua chuoi byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    size = len(data)
    return -sum(
        (count / size) * math.log2(count / size) for count in counts.values()
    )


def _section_name(section) -> str:
    return section.Name.split(b"\x00")[0].decode("utf-8", "replace")


def _has_version_info(pe) -> int:
    try:
        file_info = getattr(pe, "FileInfo", None)
        if not file_info or not getattr(pe, "VS_FIXEDFILEINFO", None):
            return 0
        for entry in file_info[0] if isinstance(file_info[0], list) else file_info:
            for table in getattr(entry, "StringTable", []) or []:
                keys = {k.decode("utf-8", "replace") for k in table.entries}
                if {"FileVersion", "ProductName", "CompanyName"} & keys:
                    return 1
    except Exception:
        return 0
    return 0


def extract_static_features(source: Path | str | bytes) -> dict[str, float] | None:
    """Doc file PE (duong dan hoac bytes) -> dict dac trung; ``None`` neu khong phai PE.

    Nhan ``bytes`` de co the cham mau ma doc that ngay trong RAM ma khong ghi ra dia.
    """
    try:
        import pefile
    except ImportError:  # pragma: no cover - chi khi chua cai extras ML
        return None

    try:
        raw = bytes(source) if isinstance(source, (bytes, bytearray)) else Path(source).read_bytes()
        pe = pefile.PE(data=raw, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        )
    except Exception:
        return None

    try:
        dos, fh, oh = pe.DOS_HEADER, pe.FILE_HEADER, pe.OPTIONAL_HEADER

        section_names = [_section_name(s) for s in pe.sections]
        non_sus = len(set(section_names) & BENIGN_SECTION_NAMES)
        entropies = {name: s.get_entropy() for name, s in zip(section_names, pe.sections)}

        features: dict[str, float] = {
            "e_cblp": dos.e_cblp,
            "e_cp": dos.e_cp,
            "e_cparhdr": dos.e_cparhdr,
            "e_maxalloc": dos.e_maxalloc,
            "e_sp": dos.e_sp,
            "e_lfanew": dos.e_lfanew,
            "NumberOfSections": fh.NumberOfSections,
            "MajorLinkerVersion": oh.MajorLinkerVersion,
            "MinorLinkerVersion": oh.MinorLinkerVersion,
            "SizeOfCode": oh.SizeOfCode,
            "SizeOfInitializedData": oh.SizeOfInitializedData,
            "SizeOfUninitializedData": oh.SizeOfUninitializedData,
            "AddressOfEntryPoint": oh.AddressOfEntryPoint,
            "BaseOfCode": oh.BaseOfCode,
            "BaseOfData": getattr(oh, "BaseOfData", 0),
            "ImageBase": int(
                oh.ImageBase % (64 * 1024) == 0 and oh.ImageBase in VALID_IMAGE_BASES
            ),
            "SectionAlignment": int(oh.SectionAlignment >= oh.FileAlignment),
            "FileAlignment": _file_alignment_flag(oh.SectionAlignment, oh.FileAlignment),
            "MajorOperatingSystemVersion": oh.MajorOperatingSystemVersion,
            "MinorOperatingSystemVersion": oh.MinorOperatingSystemVersion,
            "MajorImageVersion": oh.MajorImageVersion,
            "MinorImageVersion": oh.MinorImageVersion,
            "MajorSubsystemVersion": oh.MajorSubsystemVersion,
            "MinorSubsystemVersion": oh.MinorSubsystemVersion,
            "SizeOfImage": int(
                oh.SectionAlignment > 0 and oh.SizeOfImage % oh.SectionAlignment == 0
            ),
            "SizeOfHeaders": int(
                oh.FileAlignment > 0 and oh.SizeOfHeaders % oh.FileAlignment == 0
            ),
            "CheckSum": oh.CheckSum,
            "Subsystem": oh.Subsystem,
            "SizeOfStackReserve": oh.SizeOfStackReserve,
            "SizeOfStackCommit": oh.SizeOfStackCommit,
            "SizeOfHeapReserve": oh.SizeOfHeapReserve,
            "SizeOfHeapCommit": oh.SizeOfHeapCommit,
            "LoaderFlags": int(oh.LoaderFlags == 0),
            "sus_sections": len(section_names) - non_sus,
            "non_sus_sections": non_sus,
            "E_text": entropies.get(".text", 0.0),
            "E_data": entropies.get(".data", 0.0),
            "filesize": len(raw),
            "E_file": shannon_entropy(raw),
            "fileinfo": _has_version_info(pe),
        }
        for index, flag in enumerate(FILE_HEADER_CHAR_FLAGS):
            features[f"FH_char{index}"] = int(bool(getattr(fh, flag, 0)))
        for index, flag in enumerate(DLL_CHAR_FLAGS):
            features[f"OH_DLLchar{index}"] = int(bool(getattr(oh, flag, 0)))
    except Exception:
        return None
    finally:
        pe.close()

    return features


def _file_alignment_flag(section_alignment: int, file_alignment: int) -> int:
    if section_alignment >= 512:
        return int(file_alignment % 2 == 0 and 512 <= file_alignment <= 65536)
    return int(file_alignment == section_alignment)


def features_to_vector(features: Mapping[str, float]) -> list[float]:
    """Sap xep dict dac trung theo dung thu tu da thoa thuan trong schema."""
    return [float(features.get(name, 0.0)) for name in STATIC_FEATURES]
