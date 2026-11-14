#!/usr/bin/env python3
"""Tai mau LANH TINH (phan mem Windows that, nguon chinh thuc) - de do FPR.

    python scripts/fetch_benign_samples.py
    python scripts/cape_batch.py --dir data/external/benign --label 0

Vi sao can: ca ba testcase du lieu ngoai (docs/08) deu CHI co ma doc, nen moi
do duoc ty le phat hien. Mot bo luat "chan tat ca" cung dat 100% o do. Chi khi
co mau lanh tinh chay qua cung duong ong moi biet he thong co chan nham hay
khong - va do la con so quan trong nhat voi mot proxy dat truoc nguoi dung.

Danh sach duoi day la phan mem nguon mo / mien phi pho bien, tai thang tu
trang phat hanh chinh thuc. Chung co du dac diem de danh lua mot bo phat hien
qua tay: trinh cai dat tu giai nen, file duoc dong goi, file khong chu ky,
cong cu he thong goi API cap thap (Sysinternals).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "external" / "benign"
MANIFEST_HEADER = ("name", "sha256", "bytes", "publisher", "url")
#: Dau file hop le cho mot mau Windows: PE (MZ) hoac goi nen (PK).
MAGIC = (b"MZ", b"PK\x03\x04")


@dataclass(frozen=True)
class Item:
    name: str
    url: str
    publisher: str


CATALOGUE: tuple[Item, ...] = (
    Item("putty.exe", "https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe",
         "Simon Tatham"),
    Item("7z-installer.exe", "https://www.7-zip.org/a/7z2408-x64.exe", "Igor Pavlov"),
    Item("python-3.10.11.exe", "https://www.python.org/ftp/python/3.10.11/python-3.10.11-amd64.exe",
         "Python Software Foundation"),
    Item("notepadpp.exe",
         "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.6.9/npp.8.6.9.Installer.x64.exe",
         "Notepad++"),
    Item("filezilla.exe",
         "https://dl3.cdn.filezilla-project.org/client/FileZilla_3.67.0_win64-setup.exe?h=qSBQEKvQi0J0bX6cXb1IcA",
         "FileZilla"),
    Item("sysinternals-suite.zip", "https://download.sysinternals.com/files/SysinternalsSuite.zip",
         "Microsoft Sysinternals"),
    Item("procexp.zip", "https://download.sysinternals.com/files/ProcessExplorer.zip",
         "Microsoft Sysinternals"),
    Item("autoruns.zip", "https://download.sysinternals.com/files/Autoruns.zip",
         "Microsoft Sysinternals"),
    Item("vscode-setup.exe", "https://update.code.visualstudio.com/latest/win32-x64-user/stable",
         "Microsoft"),
    Item("git-setup.exe",
         "https://github.com/git-for-windows/git/releases/download/v2.45.2.windows.1/Git-2.45.2-64-bit.exe",
         "Git for Windows"),
    Item("tcpview.zip", "https://download.sysinternals.com/files/TCPView.zip",
         "Microsoft Sysinternals"),
    Item("wireshark.exe",
         "https://2.na.dl.wireshark.org/win64/Wireshark-4.2.5-x64.exe", "Wireshark Foundation"),
)


def looks_like_windows_binary(path: Path) -> bool:
    """Chan truong hop may chu tra ve trang HTML loi thay vi file that."""
    with open(path, "rb") as handle:
        head = handle.read(4)
    return any(head.startswith(magic) for magic in MAGIC)


def expand_zip(archive_path: Path, out_dir: Path, limit: int) -> list[Path]:
    """Lay cac file .exe trong mot goi nen (vi du Sysinternals Suite).

    Moi cong cu Sysinternals la mot chuong trinh Windows that, co chu ky
    Microsoft, va nhieu cai goi API cap thap giong ma doc - dung de kiem xem
    he thong co chan nham khong.
    """
    import zipfile

    out_dir.mkdir(parents=True, exist_ok=True)
    taken: list[Path] = []
    with zipfile.ZipFile(archive_path) as archive:
        for info in sorted(archive.infolist(), key=lambda i: i.filename):
            if len(taken) >= limit or info.is_dir():
                continue
            if not info.filename.lower().endswith(".exe"):
                continue
            target = (out_dir / Path(info.filename).name).resolve()
            # zip-slip: khong cho file nao thoat ra ngoai thu muc dich.
            if not str(target).startswith(str(out_dir.resolve()) + "/"):
                continue
            if ".." in Path(info.filename).parts:
                continue
            with archive.open(info) as source, open(target, "wb") as handle:
                handle.write(source.read())
            taken.append(target)
    return taken


def record(out_dir: Path, item: Item, path: Path) -> None:
    """Ghi mot dong manifest; chay lai khong tao dong trung."""
    manifest = out_dir / "manifest.csv"
    existing = set()
    if manifest.is_file():
        with open(manifest, newline="", encoding="utf-8") as handle:
            existing = {row["name"] for row in csv.DictReader(handle)}
    if item.name in existing:
        return
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    new = not manifest.is_file()
    with open(manifest, "a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        if new:
            writer.writerow(MANIFEST_HEADER)
        writer.writerow([item.name, digest, path.stat().st_size, item.publisher, item.url])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--from-suite", type=int, default=10, metavar="N",
                        help="so cong cu .exe lay them tu Sysinternals Suite")
    args = parser.parse_args()

    import requests

    args.out.mkdir(parents=True, exist_ok=True)
    items = CATALOGUE[: args.limit]
    ok = 0
    for item in items:
        target = args.out / item.name
        if target.is_file() and looks_like_windows_binary(target):
            print(f"  {item.name:<26} da co")
            record(args.out, item, target)
            ok += 1
            continue
        try:
            response = requests.get(item.url, timeout=180, stream=True,
                                    headers={"User-Agent": "Mozilla/5.0"})
            response.raise_for_status()
            with open(target, "wb") as handle:
                for chunk in response.iter_content(64 * 1024):
                    handle.write(chunk)
        except Exception as exc:  # mang hong, doi link, 404...
            print(f"  {item.name:<26} LOI {type(exc).__name__}: {exc}"[:110], file=sys.stderr)
            target.unlink(missing_ok=True)
            continue
        if not looks_like_windows_binary(target):
            print(f"  {item.name:<26} BO QUA (khong phai file Windows)", file=sys.stderr)
            target.unlink()
            continue
        record(args.out, item, target)
        ok += 1
        print(f"  {item.name:<26} {target.stat().st_size // 1024:>7} KB  {item.publisher}")

    suite = args.out / "sysinternals-suite.zip"
    if args.from_suite and suite.is_file():
        taken = expand_zip(suite, args.out, args.from_suite)
        print(f"  lay them {len(taken)} cong cu .exe tu Sysinternals Suite")
        ok += len(taken)
        suite.unlink()        # goi nen 350 MB, khong can giu lai

    print(f"\n{ok} mau lanh tinh -> {args.out}")
    if ok:
        print("Cho chay that trong sandbox:\n"
              f"  python scripts/cape_batch.py --dir {args.out} --label 0")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
