"""Dinh nghia thu tu dac trung - hop dong giua luc huan luyen va luc chay that.

Sai lech giua tap huan luyen va du lieu luc chay (*train/serve skew*) la loi
am tham nguy hiem nhat cua mot he thong ML. O day ta chong lai bang cach:

* Chi co **mot** danh sach ten dac trung, dung chung cho ca hai phia.
* Ten dac trung duoc luu kem trong file model; luc nap se doi chieu lai.

Bo dac trung tinh bam theo dung dinh nghia cua tap **ClaMP**
(Kumar et al., ``urwithajit9/ClaMP``) de co the huan luyen tren tap do.
Ba cot cua ClaMP bi co y loai bo - xem ``docs/04-cai-tien-3-machine-learning.md``:

* ``CreationYear``  - ClaMP dinh nghia la "nam bien dich nam trong 1980..2015",
  mau sau nam 2016 deu bi gan 0 nen se lam lech ket qua tren mau hien dai.
* ``packer`` / ``packer_type`` - can bo luat PEiD duoi dang yara, khong co san.
"""

from __future__ import annotations

DOS_HEADER_FEATURES = ("e_cblp", "e_cp", "e_cparhdr", "e_maxalloc", "e_sp", "e_lfanew")

FILE_HEADER_FEATURES = ("NumberOfSections",) + tuple(f"FH_char{i}" for i in range(15))

OPTIONAL_HEADER_FEATURES = (
    "MajorLinkerVersion",
    "MinorLinkerVersion",
    "SizeOfCode",
    "SizeOfInitializedData",
    "SizeOfUninitializedData",
    "AddressOfEntryPoint",
    "BaseOfCode",
    "BaseOfData",
    "ImageBase",              # co: ImageBase hop le
    "SectionAlignment",       # co: SectionAlignment >= FileAlignment
    "FileAlignment",          # co: FileAlignment hop le
    "MajorOperatingSystemVersion",
    "MinorOperatingSystemVersion",
    "MajorImageVersion",
    "MinorImageVersion",
    "MajorSubsystemVersion",
    "MinorSubsystemVersion",
    "SizeOfImage",            # co: chia het cho SectionAlignment
    "SizeOfHeaders",          # co: chia het cho FileAlignment
    "CheckSum",
    "Subsystem",
)

DLL_CHARACTERISTICS_FEATURES = tuple(f"OH_DLLchar{i}" for i in range(11))

OPTIONAL_HEADER_TAIL_FEATURES = (
    "SizeOfStackReserve",
    "SizeOfStackCommit",
    "SizeOfHeapReserve",
    "SizeOfHeapCommit",
    "LoaderFlags",            # co: LoaderFlags == 0
)

DERIVED_FEATURES = (
    "sus_sections",
    "non_sus_sections",
    "E_text",
    "E_data",
    "filesize",
    "E_file",
    "fileinfo",               # co: co khoi version info hop le
)

STATIC_FEATURES: tuple[str, ...] = (
    DOS_HEADER_FEATURES
    + FILE_HEADER_FEATURES
    + OPTIONAL_HEADER_FEATURES
    + DLL_CHARACTERISTICS_FEATURES
    + OPTIONAL_HEADER_TAIL_FEATURES
    + DERIVED_FEATURES
)

# Cot cua ClaMP khong dung den (xem giai thich o dau file).
CLAMP_EXCLUDED_COLUMNS = ("CreationYear", "packer", "packer_type")

BENIGN_SECTION_NAMES = frozenset(
    {".text", ".data", ".rdata", ".idata", ".edata", ".rsrc", ".bss", ".crt", ".tls"}
)

DYNAMIC_FEATURES: tuple[str, ...] = (
    # --- tong quan ---
    "sandbox_score",
    "n_signatures",
    "n_sig_sev1",
    "n_sig_sev2",
    "n_sig_sev3plus",
    "max_severity",
    "mean_severity",
    "n_ttps",
    "n_families",
    "n_c2_indicators",
    # --- hanh vi tren may ---
    "n_processes",
    "n_api_calls",
    "n_api_distinct",
    "n_dll_loaded",
    "n_file_created",
    "n_file_written",
    "n_file_deleted",
    "n_file_opened",
    "n_regkey_written",
    "n_regkey_opened",
    "n_command_line",
    "n_dropped_files",
    "n_mutexes",
    # --- mang ---
    "n_dns",
    "n_http",
    "n_tcp",
    "n_udp",
    "n_hosts",
    "n_suspicious_domains",
    # --- nhom API theo chuc nang (ty le tren tong so call) ---
    "api_ratio_process",
    "api_ratio_registry",
    "api_ratio_file",
    "api_ratio_network",
    "api_ratio_synchronisation",
    "api_ratio_crypto",
    "api_ratio_services",
    "api_ratio_system",
    "api_ratio_misc",
    # --- co hanh vi dac trung cua ma doc ---
    "has_injection_api",
    "has_persistence_regkey",
    "has_antivm_signature",
    "has_packer_signature",
    "has_credential_access",
    "entropy_dropped_max",
)
