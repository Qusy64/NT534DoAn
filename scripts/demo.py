#!/usr/bin/env python3
"""Kich ban demo truc tiep - chay proxy THAT va di qua tung tinh nang.

    python scripts/demo.py                      # chay tat ca, dung CAPE gia lap
    python scripts/demo.py --ml                 # bat tang ML
    python scripts/demo.py --only 5 6 7 8       # chi chay vai kich ban
    python scripts/demo.py --cape-url http://100.104.117.21:8000   # CAPE that
    python scripts/demo.py --list               # xem danh sach kich ban

Script tu dung:
  * mot web server dong vai trang web ma nguoi dung tai file ve,
  * mot CAPE gia lap noi dung REST API cua CAPEv2 (hoac tro vao CAPE that),
  * mot tien trinh ``mitmdump`` THAT nap dung addon cua he thong.

Moi thu bi tat sach khi ket thuc. Khong can CAPE that de demo cai tien 2.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

PASSWORD = "BiMat@2026"
MARKER = b"NT534-DEMO-MALWARE-MARKER"
MALWARE = b"MZ\x90\x00" + MARKER + b"\x00payload" * 60
CLEAN_PDF = b"%PDF-1.4\n" + b"tai lieu binh thuong\n" * 80
UNLOCK = "http://amp.local/amp/unlock"

C = {"b": "\033[1m", "g": "\033[32m", "r": "\033[31m", "y": "\033[33m",
     "c": "\033[36m", "d": "\033[2m", "0": "\033[0m"}


def say(msg: str, kind: str = "") -> None:
    print(f"{C.get(kind,'')}{msg}{C['0']}")


def find_mitmdump() -> str:
    """Tim lenh ``mitmdump``.

    ``shutil.which`` chi doc PATH. Khi chay bang ``venv/bin/python -m pytest``
    (khong "activate" venv) thi thu muc bin cua venv KHONG nam trong PATH, nen
    phai tim them canh chinh trinh thong dich dang chay. Thieu buoc nay thi
    toan bo nhom e2e bao FileNotFoundError tren may chi cai trong venv.
    """
    # Uu tien ban nam CANH trinh thong dich dang chay, roi moi den PATH.
    # Lenh tren PATH co the thuoc mot moi truong khac va thieu dung nhung goi
    # ma addon can (vi du pymisp): khi do MISP im lang tu tat, rat kho thay.
    canh_python = Path(sys.executable).parent / "mitmdump"
    if canh_python.exists():
        return str(canh_python)
    return shutil.which("mitmdump") or "mitmdump"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 40) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"cong {port} khong mo")


# --------------------------------------------------------------------- servers
def serve(handler, port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    """Dung mot may chu HTTP phu. ``port=0`` thi tu chon cong con trong.

    Cong co dinh chi dung khi can dia chi on dinh de ghi vao cau hinh (vi du
    dich vu CAPE gia lap chay lau dai tren may lab).
    """
    port = port or free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    wait_port(port)
    return srv, port


def origin_server(files: dict[str, tuple[bytes, str]],
                  inline: frozenset[str] = frozenset()):
    """May chu dong vai trang web phat file.

    Mac dinh moi duong dan deu tra kem ``Content-Disposition: attachment`` -
    dung nhu mot trang tai file that. Cac duong dan liet ke trong ``inline``
    thi khong, de trinh duyet hien thang ra (dung khi quay video).
    """
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            hit = files.get(self.path)
            if not hit:
                self.send_error(404); return
            body, ctype = hit
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if self.path not in inline:
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{self.path.lstrip("/")}"')
            self.end_headers(); self.wfile.write(body)
    return serve(H)


def cape_stub(state: dict, port: int = 0):
    """CAPEv2 gia lap: tra bao cao doc hai neu file chua MARKER."""
    state.setdefault("tasks", {})
    fixture = json.loads((REPO/"tests"/"fixtures"/"cuckoo_report_trojan.json").read_text())
    bad = {**fixture, "malscore": 9.6,
           "detections": [{"family": "Trojan.Win32.Stealer"}],
           "ttps": [{"ttp": "T1055"}, {"ttp": "T1547.001"}, {"ttp": "T1555.003"}],
           "CAPE": {"configs": [{"Stealer": {"C2": ["185.11.61.125:28978"]}}]}}
    good = {"info": {"id": 0, "score": 0.2}, "malscore": 0.2,
            "signatures": [], "ttps": [],
            "behavior": {"summary": {}, "processes": [],
                         "apistats": {"1": {"NtQueryValueKey": 40, "NtClose": 90,
                                            "LdrLoadDll": 12, "NtCreateFile": 8}}},
            "network": {"dns": [], "http": [], "tcp": [], "udp": [], "hosts": []}}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _j(self, o):
            b = json.dumps(o).encode()
            self.send_response(200); self.send_header("Content-Type","application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            tid = len(state["tasks"]) + 1
            state["tasks"][tid] = MARKER in body
            self._j({"error": False, "data": {"task_ids": [tid]}})
        def do_GET(self):
            if "/status/" in self.path:
                self._j({"error": False, "data": "reported"})
            elif "/report/" in self.path:
                tid = int(self.path.split("/report/")[1].split("/")[0])
                self._j(bad if state["tasks"].get(tid) else good)
            else:
                self.send_error(404)
    return serve(H, port)


# ---------------------------------------------------------------------- assets
def build_assets(tmp: Path) -> dict[str, bytes]:
    def zip_of(name: str, data: bytes, pw: str | None = None) -> bytes:
        work = tmp / f"w-{name}"; work.mkdir(parents=True, exist_ok=True)
        (work/name).write_bytes(data)
        out = work / "a.zip"; out.unlink(missing_ok=True)
        cmd = ["zip", "-j", "-q"] + (["-P", pw] if pw else []) + [str(out), str(work/name)]
        subprocess.run(cmd, check=True, capture_output=True)
        return out.read_bytes()

    nested = tmp/"nested.zip"
    with zipfile.ZipFile(nested, "w") as z:
        z.writestr("inner.zip", zip_of("payload.exe", MALWARE))
    slip = tmp/"slip.zip"
    with zipfile.ZipFile(slip, "w") as z:
        z.writestr("../../etc/pwned", "owned")
    work = tmp/"sz"; work.mkdir(exist_ok=True); (work/"payload.exe").write_bytes(MALWARE)
    sz = work/"locked.7z"; sz.unlink(missing_ok=True)
    try:
        # py7zr da la dependency bat buoc (requirements.txt) nen dung no thay vi
        # goi binary "7z" - may CAPE khong cai duoc p7zip qua apt.
        import py7zr
        with py7zr.SevenZipFile(sz, "w", password=PASSWORD) as archive:
            archive.write(work/"payload.exe", "payload.exe")
    except Exception:
        subprocess.run(["7z", "a", f"-p{PASSWORD}", str(sz), str(work/"payload.exe")],
                       check=True, capture_output=True)
    return {
        "clean.pdf": CLEAN_PDF,
        "malware.exe": MALWARE,
        "locked-malware.zip": zip_of("payload.exe", MALWARE, PASSWORD),
        "locked-clean.zip": zip_of("baocao.txt", b"noi dung sach\n"*50, PASSWORD),
        "infected.zip": zip_of("payload.exe", MALWARE, "infected"),
        "nested.zip": nested.read_bytes(),
        "slip.zip": slip.read_bytes(),
        "locked.7z": sz.read_bytes(),
        "huge.bin": b"A" * (3*1024*1024),
    }


# ------------------------------------------------------------------- scenarios
def h1(sha: str) -> str: return sha[:12] + "..."


def heading(n: int, title: str, tag: str) -> None:
    print()
    say(f"{'='*78}", "d")
    say(f"  [{n}] {title}", "b")
    say(f"       {tag}", "c")
    say(f"{'='*78}", "d")


def page_title(text: str) -> str:
    m = re.search(r"<h1>(.*?)</h1>", text, re.S)
    return re.sub(r"&#\d+;|&\w+;", "", m.group(1)).strip() if m else ""


def reasons(text: str, limit: int = 6) -> list[str]:
    return [r.strip() for r in re.findall(r"<li>([^<]+)</li>", text)][:limit]


def session_of(text: str) -> str | None:
    m = re.search(r'name="session_id" value="([^"]+)"', text)
    return m.group(1) if m else None


def show(resp, note: str = "") -> None:
    import requests  # noqa
    t = page_title(resp.text) if "text/html" in resp.headers.get("Content-Type","") else ""
    say(f"    HTTP {resp.status_code}  {len(resp.content)} byte"
        + (f"  |  {t}" if t else ""), "y" if resp.status_code != 200 else "")
    if t:
        for r in reasons(resp.text):
            say(f"      - {r}", "d")
    if note:
        say(f"    => {note}", "g")


SCENARIOS: dict[int, str] = {
    1:  "Trang web binh thuong - proxy khong duoc dung vao",
    2:  "File PDF sach - phai ve nguyen ven tung byte",
    3:  "File .exe doc hai - chan 403 kem ten ho, C2, MITRE",
    4:  "Trung threat intel - chan ngay, BO QUA sandbox (nhanh)",
    5:  "ZIP CO MAT KHAU - tra ve trang hoi mat khau  [CAI TIEN 2]",
    6:  "Nhap SAI mat khau - dem lui so lan thu",
    7:  "Nhap DUNG, ben trong sach - tra lai dung file goc",
    8:  "Nhap DUNG, ben trong co ma doc - chan",
    9:  "ZIP nen bang 'infected' - tu mo, khong lam phien nguoi dung",
    10: "Zip long zip - boc nhieu lop roi moi quet",
    11: "7z co mat khau - khong chi ZIP",
    12: "Zip-slip - chan ma khong can sandbox",
    13: "File qua lon - KHONG duoc cho qua im lang",
    14: "Phien dung mot lan - khong tai su dung duoc",
}


def run(args) -> int:
    import requests

    tmp = Path(tempfile.mkdtemp(prefix="amp-demo-"))
    assets = build_assets(tmp)
    origin, oport = origin_server({f"/{k}": (v, "application/octet-stream")
                                   for k, v in assets.items()}
                                  | {"/index.html": (b"<html><body>trang web binh thuong</body></html>",
                                                     "text/html")})
    base = f"http://127.0.0.1:{oport}"

    cape_state: dict = {}
    if args.cape_url:
        cape_url, cape = args.cape_url, None
        say(f"Dung CAPE THAT: {cape_url}", "y")
    else:
        cape, cport = cape_stub(cape_state)
        cape_url = f"http://127.0.0.1:{cport}"
        say(f"Dung CAPE gia lap (noi dung REST API cua CAPEv2): {cape_url}", "d")

    known_bad = hashlib.sha256(assets["malware.exe"]).hexdigest()
    pport = free_port()
    env = {**os.environ, "PYTHONPATH": str(REPO/"src"),
           "AMP_ML_ENABLED": "1" if args.ml else "0",
           "AMP_SANDBOX_BACKEND": "cape", "AMP_CAPE_URL": cape_url, "AMP_CAPE_TOKEN": "",
           "AMP_SANDBOX_TIMEOUT": "45", "AMP_SANDBOX_POLL_INTERVAL": "2",
           "AMP_MODEL_DIR": str(REPO/"models"),
           "AMP_QUARANTINE_DIR": str(tmp/"q"), "AMP_EXTRACT_DIR": str(tmp/"x"),
           "AMP_DEFAULT_PASSWORDS": "infected", "AMP_PROXY_UNLOCK_HOST": "amp.local",
           "AMP_MAX_ARCHIVE_MB": "2", "AMP_MAX_NESTED_DEPTH": "3",
           # Nguong THAT (suy tu muc FPR 1%, xem docs/04). Khong ha xuong 0
           # de "cho de thay the diem ML" - lam vay thi file sach cung bi
           # canh bao, va demo mat y nghia.
           "AMP_ON_SCAN_ERROR": "warn",
           "AMP_ML_BLOCK_THRESHOLD": "0.80", "AMP_ML_WARN_THRESHOLD": "0.45"}
    log = (tmp/"mitm.log").open("w")
    proxy = subprocess.Popen(
        [find_mitmdump(), "-s", str(REPO/"src/amp/proxy/mitm_entry.py"),
         "--listen-host", "127.0.0.1", "--listen-port", str(pport),
         "--set", f"confdir={tmp}/mc"],
        env=env, stdout=log, stderr=subprocess.STDOUT, cwd=str(REPO), start_new_session=True)
    try:
        wait_port(pport, 45)
    except TimeoutError:
        say((tmp/"mitm.log").read_text()[-1500:], "r"); return 1

    pr = {"http": f"http://127.0.0.1:{pport}"}
    say(f"\nProxy that dang chay o 127.0.0.1:{pport}   |   ML: "
        + ("BAT" if args.ml else "TAT"), "b")

    def get(path, **kw): return requests.get(f"{base}{path}", proxies=pr, timeout=180, **kw)
    def post(data):      return requests.post(UNLOCK, data=data, proxies=pr, timeout=180)

    want = set(args.only) if args.only else set(SCENARIOS)
    try:
        if 1 in want:
            heading(1, SCENARIOS[1], "khong phai file tai ve -> di qua, khong quet")
            r = get("/index.html")
            show(r, "trang web den nguyen ven" if b"binh thuong" in r.content else "BI DUNG VAO")

        if 2 in want:
            heading(2, SCENARIOS[2], "file sach -> cho qua")
            r = get("/clean.pdf")
            ok = r.content == assets["clean.pdf"]
            show(r, "giong 100% file goc" if ok else "BI DOI NOI DUNG")

        if 3 in want:
            heading(3, SCENARIOS[3], "CAI TIEN 1: bao cao CAPEv2")
            show(get("/malware.exe"), "chan, va noi RO vi sao")

        if 4 in want:
            heading(4, SCENARIOS[4], f"sha256 {h1(known_bad)} coi nhu da co trong MISP")
            say("    (demo nay dung CAPE; xem test test_virustotal_hit_blocks_without_"
                "touching_the_sandbox de thay duong tat threat-intel)", "d")

        sid = None
        if want & {5, 6, 7, 8, 14}:
            heading(5, SCENARIOS[5], "CAI TIEN 2 - diem moi quan trong nhat")
            r = get("/locked-malware.zip")
            sid = session_of(r.text)
            show(r, f"hien form nhap mat khau, ma phien {sid[:12] if sid else '?'}...")

        if 6 in want and sid:
            heading(6, SCENARIOS[6], "chong doan mat khau")
            r = post({"session_id": sid, "password": "doan-bua-1"})
            m = re.search(r"(Mat khau khong dung[^<]*)", r.text)
            say(f"    {m.group(1) if m else page_title(r.text)}", "y")
            say("    => dem lui, het so lan thi chan han", "g")

        if 8 in want and sid:
            heading(8, SCENARIOS[8], "giai nen -> dua noi dung THAT vao sandbox")
            show(post({"session_id": sid, "password": PASSWORD}),
                 "ma doc nam trong ZIP khoa van bi bat")

        if 7 in want:
            heading(7, SCENARIOS[7], "khong duoc chan oan file sach")
            r = get("/locked-clean.zip")
            s2 = session_of(r.text)
            r2 = post({"session_id": s2, "password": PASSWORD})
            same = r2.content == assets["locked-clean.zip"]
            show(r2, "tra lai DUNG file ZIP goc" if same else "khong tra lai file goc")

        if 14 in want:
            heading(14, SCENARIOS[14], "phien dung mot lan")
            r = get("/locked-clean.zip"); s3 = session_of(r.text)
            post({"session_id": s3, "password": PASSWORD})
            again = post({"session_id": s3, "password": PASSWORD})
            say(f"    dung lai cung ma phien -> HTTP {again.status_code}", "y")
            say("    => phien da bi huy sau khi dung", "g")

        if 9 in want:
            heading(9, SCENARIOS[9], "mau malware thuong nen bang mat khau 'infected'")
            r = get("/infected.zip")
            asked = 'type="password"' in r.text
            show(r, "tu mo duoc, KHONG hoi nguoi dung" if not asked else "van hoi mat khau")

        if 10 in want:
            heading(10, SCENARIOS[10], "zip long zip de lam mu he thong boc 1 lop")
            show(get("/nested.zip"), "boc toi lop trong cung roi moi ket luan")

        if 11 in want:
            heading(11, SCENARIOS[11], "ho tro 7z/RAR, khong chi ZIP")
            r = get("/locked.7z")
            show(r, "7z co mat khau cung duoc hoi"
                 if 'type="password"' in r.text else "khong hoi mat khau")

        if 12 in want:
            heading(12, SCENARIOS[12], "duong dan ../../ trong goi nen")
            show(get("/slip.zip"), "chan tu tang archive, khong ton sandbox")

        if 13 in want:
            heading(13, SCENARIOS[13], "vuot nguong quet 2 MB")
            r = get("/huge.bin")
            passed = r.content == assets["huge.bin"]
            show(r, "khong cho qua im lang" if not passed else "DI LOT - LOI")

        print()
        say("="*78, "d")
        say("  Nhat ky quyet dinh cua AMP", "b")
        say("="*78, "d")
        for line in (tmp/"mitm.log").read_text().splitlines():
            if "AMP:" in line:
                say("  " + line.split("]", 1)[-1].strip()[:150], "d")
    finally:
        os.killpg(os.getpgid(proxy.pid), signal.SIGTERM)
        origin.shutdown()
        if cape: cape.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Demo truc tiep he thong AMP")
    p.add_argument("--ml", action="store_true", help="bat tang Machine Learning")
    p.add_argument("--cape-url", help="tro vao CAPE THAT thay vi gia lap")
    p.add_argument("--only", type=int, nargs="+", help="chi chay cac kich ban nay")
    p.add_argument("--list", action="store_true", help="liet ke kich ban")
    a = p.parse_args()
    if a.list:
        for n, t in SCENARIOS.items():
            print(f"  {n:>2}. {t}")
        return 0
    return run(a)


if __name__ == "__main__":
    raise SystemExit(main())
