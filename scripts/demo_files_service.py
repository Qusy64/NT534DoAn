#!/usr/bin/env python3
"""May chu phat file demo - de quay video qua trinh duyet khong phai go lenh.

    python scripts/demo_files_service.py                  # nghe tren dia chi Tailscale, cong 9000
    python scripts/demo_files_service.py --host 0.0.0.0 --port 9000

Mo trang chu trong trinh duyet (da tro proxy vao gateway) roi bam tung file.
Trang chu CHINH NO di qua proxy ma khong bi quet - do la mot phan cua demo:
proxy khong lam gap duyet web binh thuong.

Cac file deu la MAU TONG HOP cua do an (chuoi "MZ" + mot dau hieu danh rieng
cho ban gia lap sandbox nhan ra), KHONG phai ma doc that. Khong co gi nguy
hiem khi tai ve.
"""

from __future__ import annotations

import argparse
import html
import socket
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

from demo import PASSWORD, build_assets  # noqa: E402

# Ten file -> (mo ta hien tren trang, dieu nen thay khi tai)
MO_TA = {
    "tailieu.txt":         ("File sach - phai ve nguyen ven tung byte", "File tai ve binh thuong"),
    "clean.pdf":           ("File PDF sach", "Tai ve binh thuong"),
    "malware.exe":         ("Mau doc hai - sandbox cham diem cao", "Trang CHAN mau do"),
    "locked-clean.zip":    (f"ZIP co mat khau, ben trong SACH (mat khau: {PASSWORD})",
                            "Trang hoi mat khau, nhap dung thi tra lai file goc"),
    "locked-malware.zip":  (f"ZIP co mat khau, ben trong CO ma doc (mat khau: {PASSWORD})",
                            "Hoi mat khau, nhap dung roi moi CHAN"),
    "infected.zip":        ("ZIP khoa bang mat khau pho bien 'infected'",
                            "He thong tu mo, khong hoi nguoi dung"),
    "nested.zip":          ("ZIP long trong ZIP", "Boc nhieu lop roi moi quet"),
    "slip.zip":            ("ZIP chua duong dan ../../ (zip-slip)", "Chan ngay o tang giai nen"),
    "locked.7z":           (f"Dinh dang 7z co mat khau (mat khau: {PASSWORD})",
                            "Cung hoi mat khau nhu ZIP"),
    "huge.bin":            ("File 3 MB - vuot nguong quet", "Bao khong khang dinh duoc la an toan"),
}


def dia_chi_tailscale(cho_giay: int = 60) -> str:
    """Dia chi 100.x cua may nay, de trinh duyet may khac goi duoc.

    Co CHO: khi may vua khoi dong, dich vu nay len truoc tailscaled nen chua
    co dia chi 100.x nao. Khong cho thi no roi ve 0.0.0.0 - mo kho file ra
    MOI giao dien thay vi chi tailnet, rong hon y dinh. Da gap that sau mot
    lan may lab reboot.
    """
    import subprocess
    import time

    for lan in range(cho_giay):
        try:
            ra = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                                capture_output=True, text=True, timeout=5)
            for dong in ra.stdout.splitlines():
                phan = dong.split()
                if len(phan) > 3 and phan[3].startswith("100."):
                    if lan:
                        print(f"  (cho {lan} giay moi co dia chi Tailscale)", flush=True)
                    return phan[3].split("/")[0]
        except Exception:
            pass
        time.sleep(1)
    print("  CANH BAO: khong thay dia chi Tailscale sau "
          f"{cho_giay} giay -> nghe tren MOI giao dien (0.0.0.0)", flush=True)
    return "0.0.0.0"


def trang_chu(files: dict[str, bytes]) -> bytes:
    hang = []
    for ten, du_lieu in files.items():
        mo_ta, nen_thay = MO_TA.get(ten, ("", ""))
        hang.append(
            f"<tr><td><a href='/{html.escape(ten)}'>{html.escape(ten)}</a></td>"
            f"<td>{len(du_lieu):,} byte</td>"
            f"<td>{html.escape(mo_ta)}</td>"
            f"<td class='ky-vong'>{html.escape(nen_thay)}</td></tr>")
    return f"""<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<title>Kho file demo - AMP NT534</title><style>
 body{{font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;background:#f8fafc;
      color:#0f172a;margin:0;padding:48px 56px}}
 h1{{color:#0369a1;margin:0 0 6px;font-size:1.8rem}}
 .sub{{color:#475569;margin:0 0 28px}}
 table{{border-collapse:collapse;width:100%;max-width:1100px;background:#fff;
        box-shadow:0 1px 3px rgba(0,0,0,.1);border-radius:8px;overflow:hidden}}
 th{{background:#0369a1;color:#fff;text-align:left;padding:11px 14px;font-size:.9rem}}
 td{{border-bottom:1px solid #e2e8f0;padding:11px 14px;vertical-align:top}}
 td a{{color:#0369a1;font-weight:600;font-family:ui-monospace,Menlo,monospace}}
 .ky-vong{{color:#475569;font-size:.92rem}}
 .luu-y{{margin-top:26px;padding:14px 18px;background:#fef3c7;border-left:4px solid #f59e0b;
         border-radius:6px;max-width:1100px;font-size:.93rem}}
</style></head><body>
<h1>Kho file demo &mdash; AMP Gateway NT534</h1>
<p class="sub">Trinh duyet da tro proxy vao gateway. Bam tung file de xem he thong xu ly ra sao.</p>
<table><tr><th>File</th><th>Kich thuoc</th><th>La gi</th><th>Nen thay gi</th></tr>
{''.join(hang)}</table>
<p class="luu-y"><b>Luu y:</b> moi file o day deu la <b>mau tong hop cua do an</b>
(chuoi &quot;MZ&quot; kem mot dau hieu danh rieng cho ban gia lap sandbox nhan ra),
<b>khong phai ma doc that</b>. Chinh trang nay di qua proxy ma khong bi quet &mdash;
do la mot phan cua demo: proxy khong lam gap duyet web binh thuong.</p>
</body></html>""".encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="amp-files-"))
    files = build_assets(tmp)
    files["tailieu.txt"] = (
        b"BAO CAO NOI BO - NT534\n"
        b"======================\n\n"
        b"Day la mot file hoan toan sach.\n"
        b"He thong phai quet no, ket luan an toan, roi tra lai nguyen ven tung byte.\n")
    trang = trang_chu(files)
    host = args.host or dia_chi_tailscale()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):                           # noqa: N802
            ten = self.path.lstrip("/") or "index.html"
            if ten in ("index.html", ""):
                self._gui(trang, "text/html; charset=utf-8", tai_ve=False)
                return
            if ten not in files:
                self.send_error(404)
                return
            self._gui(files[ten], "application/octet-stream", tai_ve=True, ten=ten)

        def _gui(self, body: bytes, ctype: str, tai_ve: bool, ten: str = ""):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if tai_ve:
                self.send_header("Content-Disposition", f'attachment; filename="{ten}"')
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer((host, args.port), H)
    print(f"Kho file demo: http://{host}:{args.port}/", flush=True)
    print(f"  {len(files)} file, mat khau cho cac goi nen: {PASSWORD}", flush=True)
    print("  Deu la mau tong hop cua do an - khong phai ma doc that.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
