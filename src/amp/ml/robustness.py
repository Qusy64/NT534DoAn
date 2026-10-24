"""Do do ben cua mo hinh tinh truoc cac phep bien doi ne tranh.

Mot mo hinh dat 99% tren tap kiem thu van co the vo dung neu ke tan cong chi
can doi vai byte trong header la diem so tut xuong duoi nguong. Voi mon hoc ve
an toan thong tin, do do ben con quan trong hon do chinh xac: ke tan cong
khong gui mau ngau nhien, ho gui mau da duoc chinh sua co chu dich.

Cac phep bien doi o day deu la **sua header**, khong doi hanh vi khi chay -
dung loai bien doi re tien nhat ma ke tan cong se thu dau tien:

* don them byte vao duoi file (doi ``filesize``, ``E_file``)
* doi ten section la (``UPX1`` -> ``.text``) de giam ``sus_sections``
* xoa / dat lai ``CheckSum``
* bat cac co bao mat hien dai (ASLR, DEP) cho giong file duoc bien dich tu te
* nang phien ban linker / he dieu hanh cho giong trinh bien dich moi

Ket qua can doc theo huong: **diem tut cang nhieu thi mo hinh cang de bi qua
mat** bang cac thu doan re tien.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from amp.ml.schema import BENIGN_SECTION_NAMES

#: Co DllCharacteristics cua mot file duoc bien dich "tu te" thoi nay.
MODERN_DLL_CHARACTERISTICS = 0x8160   # DYNAMIC_BASE|NX_COMPAT|GUARD_CF|TS_AWARE


@dataclass(frozen=True, slots=True)
class Mutation:
    """Mot phep bien doi ne tranh, kem ten de in ra bao cao."""

    name: str
    description: str
    apply: Callable[[bytes], bytes]


@dataclass(frozen=True, slots=True)
class RobustnessRow:
    sample: str
    baseline: float
    mutation: str
    mutated: float

    @property
    def drop(self) -> float:
        """Diem tut bao nhieu (duong = mo hinh bi lam cho bot nghi ngo)."""
        return self.baseline - self.mutated


def _with_pe(data: bytes, mutate) -> bytes:
    """Mo PE, goi ``mutate(pe)``, tra ve byte da sua. Loi thi tra ve nguyen ban."""
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return data
    try:
        mutate(pe)
        return pe.write()
    except Exception:
        return data
    finally:
        pe.close()


def pad_with_zeros(data: bytes, size: int = 512 * 1024) -> bytes:
    """Don 512 KB byte 0 vao duoi file - ha entropy toan file, doi filesize."""
    return data + b"\x00" * size


def pad_with_entropy(data: bytes, size: int = 512 * 1024) -> bytes:
    """Don du lieu ngau nhien - day entropy toan file len gan 8."""
    import os

    return data + os.urandom(size)


def rename_suspicious_sections(data: bytes) -> bytes:
    """Doi moi section co ten la thanh ten chuan (``.text``, ``.data``...)."""

    def mutate(pe) -> None:
        current = {
            section.Name.split(b"\x00")[0].decode("utf-8", "replace")
            for section in pe.sections
        }
        # Phai chon ten chuan CHUA duoc dung: ClaMP dem section lanh tinh bang
        # so ten KHAC NHAU, nen doi thanh mot ten da co thi khong giau duoc gi.
        spare = [n for n in (".rdata", ".data", ".rsrc", ".reloc", ".idata")
                 if n not in current]
        for section in pe.sections:
            name = section.Name.split(b"\x00")[0].decode("utf-8", "replace")
            if name not in BENIGN_SECTION_NAMES and spare:
                section.Name = spare.pop(0).encode().ljust(8, b"\x00")

    return _with_pe(data, mutate)


def zero_checksum(data: bytes) -> bytes:
    """Dat CheckSum = 0 - gia tri pho bien o file khong duoc ky."""
    return _with_pe(data, lambda pe: setattr(pe.OPTIONAL_HEADER, "CheckSum", 0))


def set_modern_security_flags(data: bytes) -> bytes:
    """Bat ASLR/DEP/CFG cho giong file do trinh bien dich hien dai sinh ra."""
    return _with_pe(
        data,
        lambda pe: setattr(
            pe.OPTIONAL_HEADER, "DllCharacteristics", MODERN_DLL_CHARACTERISTICS
        ),
    )


def bump_toolchain_versions(data: bytes) -> bytes:
    """Nang phien ban linker va he dieu hanh toi thieu cho ve 'moi'."""

    def mutate(pe) -> None:
        pe.OPTIONAL_HEADER.MajorLinkerVersion = 14
        pe.OPTIONAL_HEADER.MinorLinkerVersion = 36
        pe.OPTIONAL_HEADER.MajorOperatingSystemVersion = 10
        pe.OPTIONAL_HEADER.MinorOperatingSystemVersion = 0
        pe.OPTIONAL_HEADER.MajorSubsystemVersion = 10
        pe.OPTIONAL_HEADER.MinorSubsystemVersion = 0

    return _with_pe(data, mutate)


IMAGE_FILE_DLL = 0x2000


def pose_as_dll(data: bytes) -> bytes:
    """Bat co IMAGE_FILE_DLL.

    Do tren tap ClaMP: 56.3% mau lanh tinh la DLL nhung chi 1.8% mau doc hai
    la DLL, nen ``FH_char12`` tro thanh dac trung quan trong nhat cua mo hinh
    (17% do quan trong). Day la thien lech cua tap du lieu chu khong phai tin
    hieu ma doc - va lat mot bit la gia mao duoc.
    """
    return _with_pe(
        data,
        lambda pe: setattr(
            pe.FILE_HEADER, "Characteristics",
            pe.FILE_HEADER.Characteristics | IMAGE_FILE_DLL,
        ),
    )


def plausible_checksum(data: bytes) -> bytes:
    """Dat CheckSum dung thay vi de 0.

    Do tren ClaMP: 59.2% mau doc hai de CheckSum = 0, con mau lanh tinh chi
    9.8%. Tinh lai checksum dung la viec mot dong lenh.
    """

    def mutate(pe) -> None:
        pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()

    return _with_pe(data, mutate)


def combined_attack(data: bytes) -> bytes:
    """Tat ca thu doan tren cong lai - truong hop xau nhat."""
    for step in (
        rename_suspicious_sections,
        plausible_checksum,
        set_modern_security_flags,
        bump_toolchain_versions,
        pose_as_dll,
    ):
        data = step(data)
    return pad_with_zeros(data)


MUTATIONS: tuple[Mutation, ...] = (
    Mutation("pad_zeros", "Don 512 KB byte 0 vao duoi file", pad_with_zeros),
    Mutation("pad_entropy", "Don 512 KB du lieu ngau nhien", pad_with_entropy),
    Mutation("rename_sections", "Doi ten section la thanh ten chuan", rename_suspicious_sections),
    Mutation("zero_checksum", "Xoa truong CheckSum", zero_checksum),
    Mutation("modern_flags", "Bat co ASLR/DEP/CFG", set_modern_security_flags),
    Mutation("bump_versions", "Nang phien ban linker / he dieu hanh", bump_toolchain_versions),
    Mutation("pose_as_dll", "Bat co IMAGE_FILE_DLL (dac trung so 1 cua mo hinh)", pose_as_dll),
    Mutation("fix_checksum", "Tinh lai CheckSum cho dung", plausible_checksum),
    Mutation("combined", "Ket hop tat ca thu doan tren", combined_attack),
)


def score_bytes(predictor, data: bytes, workdir: Path, name: str) -> float | None:
    """Cham diem mot chuoi byte bang ``StaticPredictor`` (can ghi ra file tam)."""
    from amp.models import FileArtifact

    path = workdir / name
    path.write_bytes(data)
    artifact = FileArtifact(
        path=str(path), filename=name, size=len(data), sha256="0" * 64
    )
    card = predictor.predict(artifact)
    return card.probability if card.enabled else None


def evaluate_robustness(
    predictor, samples: dict[str, bytes], workdir: Path
) -> list[RobustnessRow]:
    """Cham diem tung mau truoc va sau moi phep bien doi."""
    workdir.mkdir(parents=True, exist_ok=True)
    rows: list[RobustnessRow] = []
    for sample_name, data in samples.items():
        baseline = score_bytes(predictor, data, workdir, f"{sample_name}.base.exe")
        if baseline is None:
            continue
        for mutation in MUTATIONS:
            mutated_bytes = mutation.apply(data)
            score = score_bytes(
                predictor, mutated_bytes, workdir, f"{sample_name}.{mutation.name}.exe"
            )
            if score is None:
                continue
            rows.append(
                RobustnessRow(
                    sample=sample_name,
                    baseline=baseline,
                    mutation=mutation.name,
                    mutated=score,
                )
            )
    return rows


def summarise(rows: list[RobustnessRow]) -> dict[str, dict[str, float]]:
    """Gom theo phep bien doi: diem tut trung binh / lon nhat, so lan lat nhan."""
    summary: dict[str, dict[str, float]] = {}
    for mutation in MUTATIONS:
        subset = [r for r in rows if r.mutation == mutation.name]
        if not subset:
            continue
        drops = [r.drop for r in subset]
        summary[mutation.name] = {
            "mean_drop": sum(drops) / len(drops),
            "max_drop": max(drops),
            "samples": len(subset),
            # So lan tut tu ">= 0.5" xuong "< 0.5" - tuc la lat han ket luan.
            "flipped": sum(1 for r in subset if r.baseline >= 0.5 > r.mutated),
        }
    return summary
