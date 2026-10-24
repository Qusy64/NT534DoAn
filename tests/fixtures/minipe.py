"""Sinh mot file PE32 hop le toi thieu de kiem thu bo trich xuat dac trung tinh.

Khong dung file .exe that trong test: vua khong di dong, vua khong an toan.
File sinh ra du cau truc de ``pefile`` doc duoc moi truong header can thiet.
"""

from __future__ import annotations

import struct

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
PE_OFFSET = 0x80
OPTIONAL_HEADER_SIZE = 224


def build_mini_pe(
    *,
    sections: tuple[tuple[str, bytes], ...] = ((".text", b"\x90" * 64), (".data", b"A" * 64)),
    subsystem: int = 3,
    dll_characteristics: int = 0x0140,
    characteristics: int = 0x0102,
    checksum: int = 0,
    major_linker: int = 14,
    minor_linker: int = 0,
) -> bytes:
    n_sections = len(sections)
    headers_size = PE_OFFSET + 4 + 20 + OPTIONAL_HEADER_SIZE + 40 * n_sections
    size_of_headers = (
        (headers_size + FILE_ALIGNMENT - 1) // FILE_ALIGNMENT
    ) * FILE_ALIGNMENT

    dos = bytearray(PE_OFFSET)
    dos[0:2] = b"MZ"
    struct.pack_into("<H", dos, 2, 0x0090)      # e_cblp
    struct.pack_into("<H", dos, 4, 0x0003)      # e_cp
    struct.pack_into("<H", dos, 8, 0x0004)      # e_cparhdr
    struct.pack_into("<H", dos, 12, 0xFFFF)     # e_maxalloc
    struct.pack_into("<H", dos, 16, 0x00B8)     # e_sp
    struct.pack_into("<I", dos, 0x3C, PE_OFFSET)

    size_of_code = sum(len(data) for name, data in sections if name == ".text")
    size_of_init = sum(len(data) for name, data in sections if name != ".text")

    file_header = struct.pack(
        "<HHIIIHH",
        0x014C,              # Machine = i386
        n_sections,
        0x5F000000,          # TimeDateStamp
        0, 0,
        OPTIONAL_HEADER_SIZE,
        characteristics,
    )

    raw_offset = size_of_headers
    virtual_offset = SECTION_ALIGNMENT
    section_headers = bytearray()
    body = bytearray()
    for name, data in sections:
        raw_size = ((len(data) + FILE_ALIGNMENT - 1) // FILE_ALIGNMENT) * FILE_ALIGNMENT
        section_headers += struct.pack(
            "<8sIIIIIIHHI",
            name.encode().ljust(8, b"\x00"),
            len(data),
            virtual_offset,
            raw_size,
            raw_offset,
            0, 0, 0, 0,
            0xE0000020 if name == ".text" else 0xC0000040,
        )
        body += data.ljust(raw_size, b"\x00")
        raw_offset += raw_size
        virtual_offset += (
            (len(data) + SECTION_ALIGNMENT - 1) // SECTION_ALIGNMENT
        ) * SECTION_ALIGNMENT

    optional_header = struct.pack(
        "<HBBIIIIII",
        0x010B,              # PE32
        major_linker, minor_linker,
        size_of_code, size_of_init, 0,
        0x1000,              # AddressOfEntryPoint
        0x1000,              # BaseOfCode
        0x2000,              # BaseOfData
    ) + struct.pack(
        "<IIIHHHHHHIIIIHH",
        0x00400000,          # ImageBase
        SECTION_ALIGNMENT, FILE_ALIGNMENT,
        6, 0,                # OS version
        0, 0,                # Image version
        6, 0,                # Subsystem version
        0,                   # Win32VersionValue
        virtual_offset,      # SizeOfImage
        size_of_headers,
        checksum,
        subsystem,
        dll_characteristics,
    ) + struct.pack(
        "<IIIIII",
        0x00100000, 0x1000,  # stack reserve / commit
        0x00100000, 0x1000,  # heap reserve / commit
        0,                   # LoaderFlags
        16,                  # NumberOfRvaAndSizes
    ) + b"\x00" * (16 * 8)

    assert len(optional_header) == OPTIONAL_HEADER_SIZE, len(optional_header)

    header_blob = bytes(dos) + b"PE\x00\x00" + file_header + optional_header + bytes(section_headers)
    return header_blob.ljust(size_of_headers, b"\x00") + bytes(body)
