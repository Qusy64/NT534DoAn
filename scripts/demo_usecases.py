#!/usr/bin/env python3
"""Chay tung use case cua buoi bao ve va THU BANG CHUNG vao demo_evidence/.

    python scripts/demo_usecases.py                 # chay tat ca
    python scripts/demo_usecases.py --only UC1 UC4a
    python scripts/demo_usecases.py --cape-url http://127.0.0.1:18000   # CAPE that

Khac voi ``scripts/demo.py`` (chay 14 kich ban va in ra man hinh), script nay
bam theo DANH SACH USE CASE cua buoi bao ve va luu lai bang chung de dua vao
bao cao: log, anh chup HTML tra ve cho nguoi dung, va bao cao JSON tom tat.

  UC1   - Chan bat va giai nen ZIP co mat khau qua MITMProxy
  UC2a  - Hash da biet tren threat intel: file le -> chan ngay, bo qua sandbox
  UC2b  - Hash da biet nhung nam TRONG ZIP co mat khau
  UC4a  - Hash chua biet: file le -> day sang CAPEv2
  UC4b  - Hash chua biet nhung nam TRONG ZIP co mat khau

MOI BUOC DEU GHI RO CHAY THAT HAY GIA LAP. Proxy va pipeline LUON la that -
chi threat intel va sandbox moi co the la gia lap, va chung "noi" dung REST
API that nen duong di cua du lieu khong doi.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

# Dung lai ha tang gia lap cua demo.py thay vi viet lai.
from demo import (  # noqa: E402
    MALWARE, PASSWORD, build_assets, cape_stub, find_mitmdump, free_port,
    origin_server, serve, wait_port,
)

USE_CASES = {
    "UC1": "Chan bat va giai nen ZIP co mat khau qua MITMProxy",
    "UC2a": "Hash da biet tren threat intel - file le, chan ngay khong can sandbox",
    "UC2b": "Hash da biet nhung nam trong ZIP co mat khau",
    "UC4a": "Hash chua biet - file le, day sang CAPEv2",
    "UC4b": "Hash chua biet nhung nam trong ZIP co mat khau",
    "UC2c": "Trung MISP (khong co tren VirusTotal) - chung minh ca hai nguon intel",
    "UC5": "Nessus truoc/sau khi nhiem - doi chieu hai ban quet",
    "UC6": "Tong hop 4 bao cao -> sinh khuyen nghi khac phuc",
    "UC11": "Doi mot byte -> hash khac -> threat intel truot, hanh vi co truot khong",
}
EVIDENCE = REPO / "demo_evidence"


# --------------------------------------------------------------- threat intel
def virustotal_stub(known_bad: set[str], seen: list[dict] | None = None):
    """VirusTotal gia lap - tra ve dung hinh dang JSON cua API v3 that.

    Chi thay DIA CHI (``AMP_VT_URL``), con ma goi API van la
    ``src/amp/intel/virustotal.py`` that, nen duong di du lieu khong doi.

    ``seen`` (neu co) nhan lai tung lan tra cuu. UC11 can no de chung minh
    threat intel DA duoc hoi va DA truot, khac han voi viec khong hoi lan nao.
    """
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):                           # noqa: N802
            sha = self.path.rstrip("/").split("/")[-1]
            if seen is not None:
                seen.append({"sha256": sha, "trung": sha in known_bad})
            if sha not in known_bad:
                self.send_error(404)
                return
            body = json.dumps({"data": {"attributes": {"last_analysis_stats":
                               {"malicious": 52, "suspicious": 3, "harmless": 19},
                               "meaningful_name": "trojan.stealer.fragtor"}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return serve(Handler)


def misp_stub(known_bad: set[str], seen: list[dict] | None = None):
    """MISP gia lap - noi dung REST API that cua MISP.

    Ma goi van la ``src/amp/intel/misp.py`` that, va client van la ``pymisp``
    that: no tu goi ``/servers/getVersion``, ``/users/view/me`` roi
    ``POST /attributes/restSearch``. Chi dia chi may chu la gia lap.
    """
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, obj):
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):                           # noqa: N802
            if "getPyMISPVersion" in self.path:
                self._json({"version": "2.4.190"})
            elif "getVersion" in self.path:
                self._json({"version": "2.4.190", "perm_sync": False,
                            "perm_sighting": True, "perm_galaxy_editor": False,
                            "request_encoding": ["gzip"]})
            elif "users/view/me" in self.path:
                self._json({"User": {"id": "1", "org_id": "1", "email": "demo@lab.local"},
                            "Role": {"id": "1", "name": "admin", "perm_site_admin": True,
                                     "perm_add": True, "perm_auth": True, "perm_sync": False},
                            "UserSetting": []})
            else:
                self._json({})

        def do_POST(self):                          # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                query = json.loads(raw or b"{}")
            except ValueError:
                query = {}
            value = str(query.get("value", ""))
            trung = value in known_bad
            if seen is not None:
                seen.append({"sha256": value, "trung": trung})
            if "restSearch" in self.path and trung:
                self._json({"response": {"Attribute": [{
                    "id": "4821", "event_id": "317", "type": "sha256",
                    "category": "Payload delivery", "value": value, "to_ids": True,
                    "Event": {"id": "317", "info": "Emotet campaign 2026-11"}}]}})
            else:
                self._json({"response": {"Attribute": []}})

    return serve(Handler)


# -------------------------------------------------------------------- ghi chep
class Evidence:
    """Gom log, HTML va JSON cua mot lan chay vao mot thu muc."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.lines: list[str] = []
        self.cases: list[dict] = []
        root.mkdir(parents=True, exist_ok=True)

    def log(self, message: str, show: bool = True) -> None:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self.lines.append(f"[{stamp}] {message}")
        if show:
            print(message, flush=True)

    def save_html(self, name: str, content: bytes) -> str:
        path = self.root / f"{name}.html"
        path.write_bytes(content)
        return goi_duong_dan(path)

    def add(self, case: dict) -> None:
        self.cases.append(case)

    def finish(self, environment: dict) -> Path:
        (self.root / "demo.log").write_text("\n".join(self.lines), encoding="utf-8")
        summary = {"chay_luc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "moi_truong": environment, "use_case": self.cases}
        out = self.root / "summary.json"
        out.write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
        return out


def _bo_the(doan: str) -> str:
    """Bo the HTML va doi ky tu thuc the (&gt;, &#9940;) ve chu doc duoc."""
    import html as html_mod
    import re

    return html_mod.unescape(re.sub(r"<[^>]+>", "", doan)).strip()


def goi_duong_dan(path: Path) -> str:
    """Duong dan de doc: rut gon theo repo khi co the, khong thi de nguyen.

    ``--out`` cho phep tro ra NGOAI repo (vi du /tmp khi tu kiem), luc do
    ``relative_to(REPO)`` nem ValueError va lam sap ca lan chay.
    """
    try:
        return str(Path(path).relative_to(REPO))
    except ValueError:
        return str(path)


def page_title(html: str) -> str:
    import re

    found = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.S)
    if not found:
        found = re.search(r"<title[^>]*>(.*?)</title>", html, re.S)
    return _bo_the(found.group(1)) if found else "(khong co tieu de)"


def reason_lines(html: str) -> list[str]:
    """Lay tung ly do chan ra rieng.

    Phai tim theo cap <li></li>, KHONG cat theo dong: trang chan ghi ca danh
    sach tren mot dong duy nhat.
    """
    import re

    return [t for t in (_bo_the(m) for m in
                        re.findall(r"<li[^>]*>(.*?)</li>", html, re.S)) if t]


def session_of(html: str) -> str | None:
    import re

    found = re.search(r'name="session_id"\s+value="([^"]+)"', html)
    return found.group(1) if found else None


# ------------------------------------------------------------------ use cases
def run_uc1(ctx) -> dict:
    """ZIP co mat khau -> trang hoi mat khau -> nhap dung -> tra lai file."""
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC1] " + USE_CASES["UC1"])

    first = requests.get(f"{base}/locked-clean.zip", proxies=proxies, timeout=120)
    html = first.text
    ev.log(f"  buoc 1-3: proxy doc header, thay ZIP ma hoa -> HTTP {first.status_code}")
    ev.log(f"            trang tra ve: \"{page_title(html)}\"")
    prompt_file = ev.save_html("UC1_1_trang_hoi_mat_khau", first.content)

    session = session_of(html)
    wrong = requests.post("http://amp.local/amp/unlock",
                          data={"session_id": session, "password": "sai-mat-khau"},
                          proxies=proxies, timeout=120)
    ev.log(f"  buoc 4: nhap SAI mat khau -> HTTP {wrong.status_code}, "
           f"\"{page_title(wrong.text)}\"")
    wrong_file = ev.save_html("UC1_2_nhap_sai_mat_khau", wrong.content)

    right = requests.post("http://amp.local/amp/unlock",
                          data={"session_id": session, "password": PASSWORD},
                          proxies=proxies, timeout=180)
    ok = right.status_code == 200 and right.content.startswith(b"PK")
    ev.log(f"  buoc 5: nhap DUNG mat khau -> HTTP {right.status_code}, "
           f"{len(right.content)} byte, tra lai dung file ZIP goc: {ok}")

    # Trang hoi mat khau tra ve HTTP 200 vi no la mot trang web binh thuong.
    # Dau hieu dung de nhan biet la than phan hoi chua FORM nhap mat khau,
    # chu khong phai noi dung file ma nguoi dung yeu cau.
    hoi_mat_khau = session is not None and not first.content.startswith(b"PK")
    con_hoi_lai = session_of(wrong.text) is not None
    return {"ma": "UC1", "ten": USE_CASES["UC1"],
            "dat": ok and hoi_mat_khau and con_hoi_lai,
            "chi_tiet": {"phat_hien_ma_hoa_va_hoi_mat_khau": hoi_mat_khau,
                         "nhap_sai_thi_hoi_lai": con_hoi_lai,
                         "nhap_dung_thi_tra_lai_file_goc": ok},
            "bang_chung": [prompt_file, wrong_file]}


def run_uc2a(ctx) -> dict:
    """File le co hash da biet -> chan ngay, khong dong toi sandbox."""
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC2a] " + USE_CASES["UC2a"])

    before = ctx.cape_state.get("tasks", {}).copy()
    started = time.time()
    resp = requests.get(f"{base}/known-bad.exe", proxies=proxies, timeout=120)
    elapsed = time.time() - started
    untouched = ctx.cape_state.get("tasks", {}) == before

    ev.log(f"  tra hash tren threat intel -> HTTP {resp.status_code} sau {elapsed:.1f}s")
    ev.log(f"  trang tra ve: \"{page_title(resp.text)}\"")
    ev.log(f"  sandbox KHONG duoc dung toi: {untouched}  <- day la diem cua UC2")
    path = ev.save_html("UC2a_chan_vi_trung_threat_intel", resp.content)

    return {"ma": "UC2a", "ten": USE_CASES["UC2a"],
            "dat": resp.status_code == 403 and untouched,
            "chi_tiet": {"http": resp.status_code, "giay": round(elapsed, 2),
                         "bo_qua_sandbox": untouched},
            "bang_chung": [path]}


def run_uc2b(ctx) -> dict:
    """Hash da biet nhung nam trong ZIP co mat khau: UC1 + UC2 noi lai."""
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC2b] " + USE_CASES["UC2b"])

    first = requests.get(f"{base}/locked-known-bad.zip", proxies=proxies, timeout=120)
    session = session_of(first.text)
    ev.log(f"  buoc 1: ZIP ma hoa -> \"{page_title(first.text)}\"")

    before = ctx.cape_state.get("tasks", {}).copy()
    opened = requests.post("http://amp.local/amp/unlock",
                           data={"session_id": session, "password": PASSWORD},
                           proxies=proxies, timeout=180)
    untouched = ctx.cape_state.get("tasks", {}) == before
    ev.log(f"  buoc 2: giai nen -> bam SHA-256 -> trung threat intel -> "
           f"HTTP {opened.status_code}")
    ev.log(f"  trang tra ve: \"{page_title(opened.text)}\"")
    ev.log(f"  sandbox KHONG duoc dung toi: {untouched}")
    path = ev.save_html("UC2b_zip_chua_hash_da_biet", opened.content)

    return {"ma": "UC2b", "ten": USE_CASES["UC2b"],
            "dat": opened.status_code == 403 and untouched,
            "chi_tiet": {"http": opened.status_code, "bo_qua_sandbox": untouched},
            "bang_chung": [path]}


def run_uc4a(ctx) -> dict:
    """File le chua biet -> day sang CAPEv2, cham diem theo bao cao."""
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC4a] " + USE_CASES["UC4a"])

    started = time.time()
    resp = requests.get(f"{base}/malware.exe", proxies=proxies, timeout=300)
    elapsed = time.time() - started
    html = resp.text
    ev.log(f"  khong trung threat intel -> day sang CAPEv2 ({ctx.cape_kind})")
    ev.log(f"  ket qua sau {elapsed:.1f}s -> HTTP {resp.status_code}, "
           f"\"{page_title(html)}\"")
    for line in reason_lines(html)[:6]:
        ev.log("    - " + line)
    path = ev.save_html("UC4a_chan_sau_khi_phan_tich_dong", resp.content)

    return {"ma": "UC4a", "ten": USE_CASES["UC4a"], "dat": resp.status_code == 403,
            "chi_tiet": {"http": resp.status_code, "giay": round(elapsed, 2),
                         "sandbox": ctx.cape_kind},
            "bang_chung": [path]}


def run_uc4b(ctx) -> dict:
    """Ma doc moi nam trong ZIP co mat khau - duong di dai nhat cua he thong."""
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC4b] " + USE_CASES["UC4b"])

    first = requests.get(f"{base}/locked-malware.zip", proxies=proxies, timeout=120)
    session = session_of(first.text)
    ev.log(f"  buoc 1: ZIP ma hoa -> \"{page_title(first.text)}\"")

    started = time.time()
    opened = requests.post("http://amp.local/amp/unlock",
                           data={"session_id": session, "password": PASSWORD},
                           proxies=proxies, timeout=300)
    elapsed = time.time() - started
    ev.log(f"  buoc 2: giai nen -> khong trung intel -> CAPEv2 -> "
           f"HTTP {opened.status_code} sau {elapsed:.1f}s")
    ev.log(f"  trang tra ve: \"{page_title(opened.text)}\"")
    path = ev.save_html("UC4b_zip_chua_ma_doc_moi", opened.content)

    return {"ma": "UC4b", "ten": USE_CASES["UC4b"], "dat": opened.status_code == 403,
            "chi_tiet": {"http": opened.status_code, "giay": round(elapsed, 2),
                         "sandbox": ctx.cape_kind},
            "bang_chung": [path]}


def run_uc11(ctx) -> dict:
    """Doi mot byte -> SHA-256 khac -> threat intel truot. Hanh vi co truot khong?

    Day la phep thu PHONG THU NHIEU LOP. Blocklist theo hash vo chi voi mot bit
    thay doi - dieu nay ai cung biet, khong phai phat hien gi moi. Cau hoi that
    su dang hoi la: khi lop hash da truot, tang hanh vi (CAPEv2 + ML dong) co
    con bat duoc khong.

    Hai mau chi khac nhau o phan duoi duoi, nen HANH VI khi chay la nhu nhau.
    Chi co ma bam la khac.
    """
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC11] " + USE_CASES["UC11"])
    dem_duoc_task = ctx.cape_kind != "THAT"      # chi dem duoc khi dung CAPE gia lap

    # --- Buoc 1: ban goc, hash CO trong threat intel -------------------------
    truoc = ctx.cape_state.get("tasks", {}).copy()
    bat_dau = time.time()
    goc = requests.get(f"{base}/uc11-mau-goc.exe", proxies=proxies, timeout=300)
    giay_goc = time.time() - bat_dau
    sandbox_cho_goc = ctx.cape_state.get("tasks", {}) != truoc

    ev.log(f"  buoc 1 - BAN GOC      sha256 {ctx.uc11_sha_goc[:16]}...")
    ev.log(f"    threat intel TRUNG -> HTTP {goc.status_code} sau {giay_goc:.2f}s"
           + (f", sandbox duoc dung: {sandbox_cho_goc}" if dem_duoc_task else ""))

    # --- Buoc 2: doi byte -> hash khac -> threat intel truot -----------------
    truoc = ctx.cape_state.get("tasks", {}).copy()
    bat_dau = time.time()
    bien = requests.get(f"{base}/uc11-doi-hash.exe", proxies=proxies, timeout=300)
    giay_bien = time.time() - bat_dau
    sandbox_cho_bien = ctx.cape_state.get("tasks", {}) != truoc
    ly_do = reason_lines(bien.text)

    tra_cuu = [q for q in ctx.vt_seen if q["sha256"] == ctx.uc11_sha_bien]
    intel_truot = bool(tra_cuu) and not any(q["trung"] for q in tra_cuu)

    ev.log(f"  buoc 2 - DOI MOT BYTE sha256 {ctx.uc11_sha_bien[:16]}...")
    ev.log(f"    threat intel da duoc hoi: {bool(tra_cuu)}, va TRUOT: {intel_truot}")
    if dem_duoc_task:
        ev.log(f"    -> phai cho no trong sandbox, task moi duoc tao: {sandbox_cho_bien}")
    ev.log(f"    ket qua sau {giay_bien:.1f}s -> HTTP {bien.status_code}, "
           f"\"{page_title(bien.text)}\"")
    for dong in ly_do[:7]:
        ev.log("      - " + dong)

    ml_tinh = [d for d in ly_do if d.startswith("ML tinh")]
    ml_dong = [d for d in ly_do if d.startswith("ML dong")]
    tang = bien.headers.get("X-AMP-Stage", "(khong ro)")

    ev.log(f"    the ML_STATIC : {ml_tinh[0] if ml_tinh else 'khong co diem'}")
    ev.log(f"    the ML_DYNAMIC: {ml_dong[0] if ml_dong else 'khong co diem'}")
    ev.log(f"    TANG RA QUYET DINH: {tang}")
    if tang not in ("ml_static", "ml_dynamic", "fusion"):
        ev.log(f"      -> ghi dung su that: khong phai ML chan, ma la tang '{tang}'")

    if ctx.cape_kind == "THAT":
        ev.log(f"    CHENH LECH: ban goc chan sau {giay_goc:.2f}s nho hash, ban doi "
               f"byte mat {giay_bien:.1f}s vi phai cho no that trong may ao")
    else:
        ev.log(f"    ({giay_goc:.2f}s vs {giay_bien:.2f}s - sandbox gia lap tra ngay, "
               f"nen o day KHONG do duoc gia phai tra cho viec cho no that)")

    duong_dan = ev.save_html("UC11_doi_hash_van_bi_chan", bien.content)
    tang_goc = goc.headers.get("X-AMP-Stage")
    ev.log(f"  tang quyet dinh: ban goc='{tang_goc}'  ban doi byte='{tang}'")

    # Phai kiem CA HAI dau cua su tuong phan. Neu chi kiem "ca hai deu bi
    # chan" thi bit mat threat intel di use case nay VAN dat - luc do no
    # khong con chung minh dieu gi ve lop ma bam nua.
    dat = (goc.status_code == 403 and tang_goc == "threat_intel"
           and (not dem_duoc_task or not sandbox_cho_goc)
           and bien.status_code == 403 and intel_truot
           and tang != "threat_intel"
           and (sandbox_cho_bien or not dem_duoc_task))

    return {"ma": "UC11", "ten": USE_CASES["UC11"], "dat": dat,
            "chi_tiet": {
                "ban_goc": {"sha256": ctx.uc11_sha_goc, "http": goc.status_code,
                            "giay": round(giay_goc, 2),
                            "tang_ra_quyet_dinh": tang_goc,
                            "sandbox_duoc_dung": sandbox_cho_goc if dem_duoc_task else None},
                "ban_doi_byte": {"sha256": ctx.uc11_sha_bien, "http": bien.status_code,
                                 "giay": round(giay_bien, 2),
                                 "threat_intel_da_hoi": bool(tra_cuu),
                                 "threat_intel_truot": intel_truot,
                                 "sandbox_duoc_dung": sandbox_cho_bien if dem_duoc_task else None},
                "ly_do_chan": ly_do,
                "tang_ra_quyet_dinh": tang,
                "the_ml_tinh": ml_tinh or None,
                "the_ml_dong": ml_dong or None,
                "sandbox": ctx.cape_kind},
            "bang_chung": [duong_dan]}


def run_uc2c(ctx) -> dict:
    """Mau CHI co tren MISP, KHONG co tren VirusTotal.

    UC2 trong tai lieu noi "MISP & VirusTotal". Neu chi thu mau nam tren ca
    hai thi khong tach bach duoc nguon nao da chan. Mau nay co tinh chi dang
    ky ben MISP, nen chan duoc tuc la duong MISP that su chay.
    """
    requests, ev, base, proxies = ctx.requests, ctx.ev, ctx.base, ctx.proxies
    ev.log("\n[UC2c] " + USE_CASES["UC2c"])

    truoc = ctx.cape_state.get("tasks", {}).copy()
    bat_dau = time.time()
    resp = requests.get(f"{base}/misp-only.exe", proxies=proxies, timeout=180)
    giay = time.time() - bat_dau
    chua_dung_sandbox = ctx.cape_state.get("tasks", {}) == truoc

    hoi_misp = [q for q in ctx.misp_seen if q["sha256"] == ctx.misp_sha]
    hoi_vt = [q for q in ctx.vt_seen if q["sha256"] == ctx.misp_sha]
    misp_trung = any(q["trung"] for q in hoi_misp)
    vt_trung = any(q["trung"] for q in hoi_vt)
    ly_do = reason_lines(resp.text)

    ev.log(f"  sha256 {ctx.misp_sha[:16]}...")
    ev.log(f"  MISP       : da hoi={bool(hoi_misp)}  TRUNG={misp_trung}")
    ev.log(f"  VirusTotal : da hoi={bool(hoi_vt)}  trung={vt_trung}  <- khong co ben nay")
    ev.log(f"  ket qua sau {giay:.2f}s -> HTTP {resp.status_code}, \"{page_title(resp.text)}\"")
    for dong in ly_do[:4]:
        ev.log("    - " + dong)
    ev.log(f"  tang quyet dinh: {resp.headers.get('X-AMP-Stage', '(khong ro)')}")

    duong_dan = ev.save_html("UC2c_chan_vi_trung_MISP", resp.content)
    dat = resp.status_code == 403 and misp_trung and not vt_trung
    return {"ma": "UC2c", "ten": USE_CASES["UC2c"], "dat": dat,
            "chi_tiet": {"http": resp.status_code, "giay": round(giay, 2),
                         "sha256": ctx.misp_sha,
                         "misp_trung": misp_trung, "virustotal_trung": vt_trung,
                         "bo_qua_sandbox": chua_dung_sandbox,
                         "tang_ra_quyet_dinh": resp.headers.get("X-AMP-Stage"),
                         "ly_do_chan": ly_do},
            "bang_chung": [duong_dan]}


def run_uc5(ctx) -> dict:
    """Doi chieu hai ban quet Nessus: may sach vs may sau khi nhiem."""
    ev = ctx.ev
    ev.log("\n[UC5] " + USE_CASES["UC5"])
    from legacy_bridge import nessus_diff

    ket = nessus_diff()
    truoc, sau = ket["baseline"], ket["sau_nhiem"]
    ev.log(f"  truoc khi nhiem: {truoc['so_phat_hien']} phat hien  {truoc['theo_muc']}")
    ev.log(f"  sau khi nhiem  : {sau['so_phat_hien']} phat hien  {sau['theo_muc']}")
    ev.log(f"  moi xuat hien: {len(ket['moi_xuat_hien'])}   bien mat: {len(ket['bien_mat'])}")
    for m in ket["cong_moi_mo"]:
        ev.log(f"    + {m['giao_thuc']}/{m['cong']:<7} {m['ten'][:56]}")
        if m["ket_qua"]:
            ev.log(f"        {m['ket_qua'][:100]}")

    so_rui_ro = len(ket["lo_hong_moi_co_rui_ro"])
    ev.log(f"  LO HONG MOI CO MUC RUI RO: {so_rui_ro}")
    if so_rui_ro == 0:
        ev.log("    -> Nessus KHONG phat hien them lo hong nao sau khi nhiem.")
        ev.log("       Quet lo hong khong thay the duoc sandbox: no do cau hinh va")
        ev.log("       ban va, khong do hanh vi cua tien trinh dang chay.")

    duong_dan = goi_duong_dan(ctx.ev.root / "UC5_nessus_truoc_sau.json")
    (ctx.ev.root / "UC5_nessus_truoc_sau.json").write_text(
        json.dumps(ket, ensure_ascii=False, indent=1), encoding="utf-8")

    # Dat = doc duoc ca hai ban quet va chi ra duoc thay doi. KHONG lay
    # "Nessus phat hien ma doc" lam tieu chi: no khong lam viec do.
    dat = truoc["so_phat_hien"] > 0 and sau["so_phat_hien"] > 0 and bool(ket["moi_xuat_hien"])
    return {"ma": "UC5", "ten": USE_CASES["UC5"], "dat": dat,
            "chi_tiet": {"phat_hien_truoc": truoc["so_phat_hien"],
                         "phat_hien_sau": sau["so_phat_hien"],
                         "moi_xuat_hien": len(ket["moi_xuat_hien"]),
                         "bien_mat": len(ket["bien_mat"]),
                         "cong_moi_mo": ket["cong_moi_mo"],
                         "lo_hong_moi_co_rui_ro": so_rui_ro},
            "bang_chung": [duong_dan]}


def run_uc6(ctx) -> dict:
    """Tong hop 4 bao cao roi sinh khuyen nghi khac phuc."""
    ev = ctx.ev
    ev.log("\n[UC6] " + USE_CASES["UC6"])
    from legacy_bridge import nessus_diff, remediation

    nessus = nessus_diff()
    tong_hop = {
        "sandbox_cape": {"nguon": ctx.cape_kind,
                         "so_task": len(ctx.cape_state.get("tasks", {}))},
        "threat_intel": {"misp_da_hoi": len(ctx.misp_seen),
                         "virustotal_da_hoi": len(ctx.vt_seen),
                         "so_lan_trung": sum(1 for q in ctx.misp_seen + ctx.vt_seen
                                             if q["trung"])},
        "nessus_truoc": nessus["baseline"],
        "nessus_sau": nessus["sau_nhiem"],
        "nessus_thay_doi": {"moi": len(nessus["moi_xuat_hien"]),
                            "mat": len(nessus["bien_mat"]),
                            "cong_moi_mo": nessus["cong_moi_mo"]},
    }
    ev.log(f"  gom duoc {len(tong_hop)} nguon: sandbox, threat intel, Nessus truoc, Nessus sau")

    # Goi mo hinh la goi mot dich vu BEN NGOAI va gui du lieu ra khoi may,
    # nen phai co dong y ro rang - khong chi vi moi truong tinh co co san
    # GITHUB_TOKEN (vi du token dung de day code) ma tu dong goi.
    cho_phep = os.environ.get("AMP_UC6_CALL_MODEL", "0").strip() in ("1", "true", "yes")
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    if not cho_phep:
        if token:
            ev.log("  co GITHUB_TOKEN nhung KHONG goi mo hinh: chua bat "
                   "AMP_UC6_CALL_MODEL=1 (goi la gui du lieu ra ngoai may)")
        token = None
    ket = remediation(tong_hop, token=token)
    ev.log(f"  nguon bao cao: {ket['nguon']}")
    ev.log(f"  co goi mo hinh that khong: {ket['da_goi_mo_hinh']}")
    if not ket["da_goi_mo_hinh"]:
        ev.log(f"    ly do: {ket.get('ly_do')}")
        ev.log("    -> ghi ro day la ban MAU, khong trinh bay nhu vua sinh ra")
    for khoa, so in (ket.get("so_muc") or {}).items():
        ev.log(f"    {khoa:<28} {so} muc")

    duong_dan = ctx.ev.root / "UC6_khac_phuc.json"
    duong_dan.write_text(json.dumps(
        {"dau_vao_tong_hop": tong_hop,
         "nguon": ket["nguon"], "da_goi_mo_hinh": ket["da_goi_mo_hinh"],
         "ly_do": ket.get("ly_do"), "so_muc": ket.get("so_muc"),
         "bao_cao": ket["bao_cao"]}, ensure_ascii=False, indent=1), encoding="utf-8")

    # "Dat" phai do BUOC TONG HOP - phan viec that cua lan chay nay - chu
    # khong phai chi vi nap duoc mot file mau co san. Neu khong thi xoa het
    # du lieu Nessus di UC6 van bao dat, va no khong chung minh dieu gi.
    du_nguon = (tong_hop["nessus_truoc"]["so_phat_hien"] > 0
                and tong_hop["nessus_sau"]["so_phat_hien"] > 0
                and tong_hop["threat_intel"]["misp_da_hoi"] > 0
                and tong_hop["threat_intel"]["virustotal_da_hoi"] > 0)
    dat = du_nguon and bool(ket.get("so_muc"))
    if not du_nguon:
        ev.log("  THIEU NGUON: chua gom du 4 bao cao, khong the goi la dat")
    return {"ma": "UC6", "ten": USE_CASES["UC6"], "dat": dat,
            "chi_tiet": {"nguon_bao_cao": ket["nguon"],
                         "da_goi_mo_hinh": ket["da_goi_mo_hinh"],
                         "du_4_nguon": du_nguon,
                         "ly_do": ket.get("ly_do"), "so_muc": ket.get("so_muc")},
            "bang_chung": [goi_duong_dan(duong_dan)]}


RUNNERS = {"UC1": run_uc1, "UC2a": run_uc2a, "UC2b": run_uc2b, "UC2c": run_uc2c,
           "UC4a": run_uc4a, "UC4b": run_uc4b, "UC5": run_uc5, "UC6": run_uc6,
           "UC11": run_uc11}


class Context:
    pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", nargs="+", choices=list(USE_CASES),
                        help="chi chay cac use case nay")
    parser.add_argument("--cape-url", help="dia chi CAPEv2 THAT (khong co thi gia lap)")
    parser.add_argument("--out", type=Path, default=EVIDENCE)
    parser.add_argument("--ml", action="store_true", help="bat tang Machine Learning")
    parser.add_argument("--pause", type=float, default=0.0, metavar="GIAY",
                        help="tam dung giua cac use case - de quay video cho nguoi "
                             "xem kip doc (vi du --pause 4)")
    args = parser.parse_args()

    import requests

    mitmdump = find_mitmdump()
    if not Path(mitmdump).is_file() and not shutil.which("mitmdump"):
        print("Thieu mitmdump. Chay: make install", file=sys.stderr)
        return 1

    if args.out.exists():
        shutil.rmtree(args.out)
    ev = Evidence(args.out)
    tmp = Path(tempfile.mkdtemp(prefix="amp-uc-"))
    assets = build_assets(tmp)

    # Mot file "da biet" rieng cho UC2 - khong chua MARKER nen sandbox se cham
    # la SACH; neu no van bi chan thi dung la nho threat intel, khong phai nho
    # sandbox. Day la cach chung minh duong tat that su hoat dong.
    known_bad_bytes = b"MZ" + b"\x00" * 64 + b"phan mem da bi to cao tren VirusTotal"
    known_bad_sha = hashlib.sha256(known_bad_bytes).hexdigest()
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("hoa-don.exe", known_bad_bytes)
    plain_zip = buffer.getvalue()
    try:
        import pyzipper
        buffer = io.BytesIO()
        with pyzipper.AESZipFile(buffer, "w", compression=pyzipper.ZIP_DEFLATED,
                                 encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(PASSWORD.encode())
            archive.writestr("hoa-don.exe", known_bad_bytes)
        locked_known = buffer.getvalue()
    except ImportError:
        locked_known = plain_zip

    # --- UC11: hai mau CHI khac nhau o phan duoi duoi -----------------------
    # Hanh vi khi chay giong het nhau (cung mang dau hieu ma sandbox doc duoc),
    # chi SHA-256 la khac. Nho vay UC11 tach bach duoc: lop hash truot vi hash
    # doi, chu khong phai vi mau hien gio hien lanh hon.
    uc11_goc = MALWARE + b"\x00UC11-BAN-GOC"
    uc11_bien = uc11_goc + b"\x00"               # them DUNG mot byte
    uc11_sha_goc = hashlib.sha256(uc11_goc).hexdigest()
    uc11_sha_bien = hashlib.sha256(uc11_bien).hexdigest()

    files = {f"/{name}": (data, "application/octet-stream") for name, data in assets.items()}
    files["/known-bad.exe"] = (known_bad_bytes, "application/octet-stream")
    files["/locked-known-bad.zip"] = (locked_known, "application/octet-stream")
    files["/uc11-mau-goc.exe"] = (uc11_goc, "application/octet-stream")
    files["/uc11-doi-hash.exe"] = (uc11_bien, "application/octet-stream")

    # UC2c: mau CHI dang ky ben MISP, co tinh KHONG co tren VirusTotal, va
    # co tinh khong mang dau hieu nao cho sandbox doc duoc. Chan duoc no thi
    # chac chan la nho MISP, khong the nho nguon khac.
    misp_bytes = b"MZ" + b"\x00" * 48 + b"mau chi nam trong MISP cua phong lab"
    misp_sha = hashlib.sha256(misp_bytes).hexdigest()
    files["/misp-only.exe"] = (misp_bytes, "application/octet-stream")
    origin, origin_port = origin_server(files)
    base = f"http://127.0.0.1:{origin_port}"

    # Chi ban GOC duoc dang ky la "da bi to cao". Ban doi byte thi khong -
    # dung nhu mot mau chua ai gui len threat intel bao gio.
    vt_seen: list[dict] = []
    vt_server, vt_port = virustotal_stub({known_bad_sha, uc11_sha_goc}, vt_seen)
    misp_seen: list[dict] = []
    misp_server, misp_port = misp_stub({misp_sha}, misp_seen)
    cape_state: dict = {}
    if args.cape_url:
        cape_url, cape_server, cape_kind = args.cape_url, None, "THAT"
    else:
        cape_server, cape_port = cape_stub(cape_state)
        cape_url, cape_kind = f"http://127.0.0.1:{cape_port}", "gia lap"

    proxy_port = free_port()
    env = {**os.environ, "PYTHONPATH": str(REPO / "src"),
           "AMP_ML_ENABLED": "1" if args.ml else "0",
           "AMP_SANDBOX_BACKEND": "cape", "AMP_CAPE_URL": cape_url, "AMP_CAPE_TOKEN": "",
           "AMP_SANDBOX_TIMEOUT": "600", "AMP_SANDBOX_POLL_INTERVAL": "5",
           "AMP_MODEL_DIR": str(REPO / "models"),
           "AMP_VT_API_KEY": "khoa-gia-lap-cho-demo",
           "AMP_VT_URL": f"http://127.0.0.1:{vt_port}/files/{{sha256}}",
           "AMP_MISP_URL": f"http://127.0.0.1:{misp_port}",
           "AMP_MISP_KEY": "khoa-gia-lap-cho-demo",
           "AMP_MISP_VERIFY_CERT": "0",
           "AMP_QUARANTINE_DIR": str(tmp / "q"), "AMP_EXTRACT_DIR": str(tmp / "x"),
           "AMP_DEFAULT_PASSWORDS": "infected", "AMP_PROXY_UNLOCK_HOST": "amp.local",
           "AMP_MAX_NESTED_DEPTH": "3", "AMP_ON_SCAN_ERROR": "warn"}
    log_file = (tmp / "mitm.log").open("w")
    proxy = subprocess.Popen(
        [mitmdump, "-s", str(REPO / "src/amp/proxy/mitm_entry.py"),
         "--listen-port", str(proxy_port), "--set", "flow_detail=1"],
        env=env, stdout=log_file, stderr=subprocess.STDOUT)

    ctx = Context()
    ctx.requests, ctx.ev, ctx.base = requests, ev, base
    ctx.proxies = {"http": f"http://127.0.0.1:{proxy_port}",
                   "https": f"http://127.0.0.1:{proxy_port}"}
    ctx.cape_state, ctx.cape_kind = cape_state, cape_kind
    ctx.vt_seen = vt_seen
    ctx.misp_seen, ctx.misp_sha = misp_seen, misp_sha
    ctx.uc11_sha_goc, ctx.uc11_sha_bien = uc11_sha_goc, uc11_sha_bien

    environment = {
        "proxy_mitm": "THAT (tien trinh mitmdump)",
        "pipeline": "THAT (src/amp/pipeline.py)",
        "giai_nen_archive": "THAT (pyzipper / py7zr)",
        "threat_intel_misp": "gia lap (noi dung REST API cua MISP, client van la "
                             "pymisp that, ma goi van la src/amp/intel/misp.py that)",
        "threat_intel": "gia lap (noi dung REST API v3 cua VirusTotal, "
                        "ma goi van la src/amp/intel/virustotal.py that)",
        "sandbox_cape": f"{cape_kind}" + ("" if cape_server is None else
                                          " (noi dung REST API v2 cua CAPEv2)"),
        "may_chu_phat_file": "THAT (HTTP server cuc bo)",
        "machine_learning": "BAT" if args.ml else "TAT",
    }

    try:
        wait_port(proxy_port)
        ev.log("=" * 70)
        ev.log("DEMO USE CASE - he thong AMP (NT534)")
        ev.log("=" * 70)
        for key, value in environment.items():
            ev.log(f"  {key:<18} {value}")

        chosen = args.only or list(USE_CASES)
        for index, name in enumerate(chosen):
            if args.pause and index:
                time.sleep(args.pause)
            try:
                ev.add(RUNNERS[name](ctx))
                if args.pause:
                    time.sleep(args.pause / 2)
            except Exception as exc:                       # mot UC hong khong chan ca lo
                ev.log(f"  LOI khi chay {name}: {type(exc).__name__}: {exc}")
                ev.add({"ma": name, "ten": USE_CASES[name], "dat": False,
                        "chi_tiet": {"loi": f"{type(exc).__name__}: {exc}"},
                        "bang_chung": []})

        ev.log("\n" + "=" * 70)
        passed = sum(1 for c in ev.cases if c["dat"])
        for case in ev.cases:
            ev.log(f"  {'DAT  ' if case['dat'] else 'HONG '} {case['ma']:<6} {case['ten']}")
        ev.log(f"\n  {passed}/{len(ev.cases)} use case dat")
        summary = ev.finish(environment)
        shutil.copy(tmp / "mitm.log", args.out / "mitmproxy.log")
        ev.log(f"  Bang chung: {goi_duong_dan(args.out)}/")
        print(f"\n  Bang chung day du: {summary.parent}")
        return 0 if passed == len(ev.cases) else 1
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)
        log_file.close()
        origin.shutdown()
        vt_server.shutdown()
        misp_server.shutdown()
        if cape_server is not None:
            cape_server.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
