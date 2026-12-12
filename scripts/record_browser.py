#!/usr/bin/env python3
"""Quay phan TRINH DUYET cua demo - Chromium that di qua proxy that.

    python scripts/record_browser.py
    python scripts/record_browser.py --dwell 2        # nhanh hon
    python scripts/record_browser.py --real-cape http://127.0.0.1:18000 \
        --real-cape-label "100.104.117.21:8000 (Tailscale)"

Khac voi ``demo_usecases.py`` (goi bang thu vien ``requests``), script nay
dieu khien mot Chromium THAT: no tu mo trang, tu go mat khau vao form, tu
bam nut. Nho vay video cho thay dung nhung gi nguoi dung nhin thay.

Script TU KIEM trong luc quay va tu cham sau khi quay:
  * tung buoc deu doi chieu noi dung trang, khong tin vao log,
  * anh TRANG (do cuon hut) bi phat hien bang do lech chuan diem anh,
  * hai anh TRUNG NHAU bi phat hien bang ma bam - vi anh trung nghia la
    mot buoc khong chung minh duoc dieu gi.

San pham trong ``demo_video/``:
  * ``browser.webm`` / ``browser.mp4``  - video toan bo phien
  * ``screens/NN_*.png``                - anh tung man hinh
  * ``downloads/``                      - file trinh duyet tai ve that
  * ``browser_summary.json``            - thanh phan nao that, nao gia lap
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

from demo import (  # noqa: E402
    PASSWORD,
    build_assets,
    cape_stub,
    find_mitmdump,
    free_port,
    origin_server,
    wait_port,
)
from demo_usecases import virustotal_stub  # noqa: E402

OUT = REPO / "demo_video"
VIEW = {"width": 1280, "height": 800}
UNLOCK_HOST = "amp.local"
SANDBOX_WAIT = 300          # giay - toi da cho sandbox tra ket qua
BLANK_STDDEV = 4.0          # duoi muc nay coi nhu anh trang

PAGE_CSS = """
 body{margin:0;background:#0b1220;color:#e2e8f0;font:16px/1.6 system-ui,sans-serif;
      padding:34px 52px}
 h1{color:#38bdf8;margin:0 0 6px;font-size:1.55rem}
 .sub{color:#94a3b8;margin:0 0 20px;font-size:.95rem}
 table{border-collapse:collapse;width:100%;max-width:1080px;margin-bottom:18px}
 td{border-bottom:1px solid #1e293b;padding:7px 12px;vertical-align:top;font-size:.95rem}
 td:first-child{color:#94a3b8;width:215px}
 code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.86rem}
 .bad{background:#7f1d1d;color:#fecaca;display:inline-block;padding:6px 13px;
      border-radius:7px;font-weight:700}
 .ok{background:#14532d;color:#bbf7d0;display:inline-block;padding:6px 13px;
     border-radius:7px;font-weight:700}
 ul{color:#cbd5e1;max-width:1080px;line-height:1.65;font-size:.93rem;margin:10px 0}
 .note{margin-top:16px;color:#fca5a5;max-width:1080px;font-size:.95rem}
 pre{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px 16px;
     color:#cbd5e1;font-size:.85rem;overflow:hidden;max-width:1080px}
"""

CARD_CSS = """
 body{margin:0;height:100vh;display:flex;flex-direction:column;justify-content:center;
      align-items:center;background:#0b1220;color:#e2e8f0;
      font-family:system-ui,-apple-system,"Segoe UI",sans-serif;text-align:center;padding:48px}
 .tag{font-size:1rem;letter-spacing:.22em;color:#38bdf8;margin-bottom:18px;font-weight:700}
 h1{font-size:2.4rem;margin:0 0 20px;line-height:1.25;max-width:22ch}
 p{font-size:1.18rem;color:#94a3b8;margin:0;max-width:46ch;line-height:1.7}
 .foot{position:fixed;bottom:26px;font-size:.85rem;color:#475569}
"""

BANNER_JS = """
(text) => {
  const old = document.getElementById('amp-narration');
  if (old) old.remove();
  if (!document.body) return;
  const bar = document.createElement('div');
  bar.id = 'amp-narration';
  bar.textContent = text;
  bar.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;'
    + 'background:#38bdf8;color:#07131f;font:600 17px/1.5 system-ui,sans-serif;'
    + 'padding:14px 22px;text-align:center;box-shadow:0 -6px 24px rgba(0,0,0,.5)';
  document.body.appendChild(bar);
}
"""


def html_page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'>"
            f"<title>{escape(title)}</title><style>{PAGE_CSS}</style></head>"
            f"<body>{body}</body></html>")


class Film:
    """Giu trang Playwright, danh so man hinh, luu anh va theo doi file tai ve."""

    def __init__(self, page, screens: Path, downloads: Path, dwell: float) -> None:
        self.page, self.screens, self.downloads_dir = page, screens, downloads
        self.dwell = dwell
        self.n = 0
        self.shots: list[dict] = []
        self.downloads: list[dict] = []
        screens.mkdir(parents=True, exist_ok=True)
        downloads.mkdir(parents=True, exist_ok=True)
        page.on("download", self._on_download)

    # -- ghi nhan file tai ve -------------------------------------------------
    def _on_download(self, download) -> None:
        target = self.downloads_dir / download.suggested_filename
        try:
            download.save_as(str(target))
            self.downloads.append({"ten": download.suggested_filename,
                                   "byte": target.stat().st_size,
                                   "sha256": hashlib.sha256(target.read_bytes()).hexdigest()})
        except Exception as exc:
            self.downloads.append({"ten": download.suggested_filename,
                                   "loi": f"{type(exc).__name__}: {exc}"})

    # -- dieu huong -----------------------------------------------------------
    def open(self, url: str) -> str:
        """Mo URL. Tra 've' neu trang hien ra, 'tai-ve' neu thanh download."""
        before = len(self.downloads)
        try:
            self.page.goto(url, wait_until="load", timeout=SANDBOX_WAIT * 1000)
            return "ve"
        except Exception as exc:
            if "Download is starting" not in str(exc):
                raise
        for _ in range(SANDBOX_WAIT * 2):
            if len(self.downloads) > before:
                return "tai-ve"
            self.page.wait_for_timeout(500)
        return "tai-ve"

    def submit_password(self, password: str, label: str) -> str:
        """Go mat khau vao form THAT roi bam nut gui."""
        self.page.evaluate(BANNER_JS, label)
        self.page.wait_for_timeout(600)
        field = self.page.locator("#pw")
        field.click()
        try:                                         # go tung ky tu cho giong nguoi that
            field.press_sequentially(password, delay=110)
        except AttributeError:                       # Playwright cu
            self.page.fill("#pw", password)
        self.page.wait_for_timeout(700)
        # Dat dau moc len window: trang moi ve thi dau moc nay mat.
        self.page.evaluate("() => { window.__ampMark = 1; }")
        before = len(self.downloads)
        try:
            self.page.click("button[type=submit]", timeout=15000)
        except Exception:
            self.page.keyboard.press("Enter")
        deadline = time.time() + SANDBOX_WAIT
        while time.time() < deadline:
            self.page.wait_for_timeout(500)
            if len(self.downloads) > before:
                self.page.wait_for_timeout(1200)
                return "tai-ve"
            try:
                if self.page.evaluate("() => window.__ampMark === undefined"):
                    self.page.wait_for_load_state("load")
                    return "ve"
            except Exception:
                pass                                 # dang dieu huong, thu lai
        return "qua-han"

    # -- man hinh -------------------------------------------------------------
    def card(self, tag: str, title: str, note: str, hold: float | None = None) -> None:
        self.page.set_content(
            f"<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'>"
            f"<style>{CARD_CSS}</style></head><body>"
            f"<div class='tag'>{escape(tag)}</div><h1>{escape(title)}</h1>"
            f"<p>{escape(note)}</p>"
            f"<div class='foot'>AMP Gateway &middot; NT534 &middot; Nhom 10</div></body></html>")
        self.page.wait_for_timeout(int((hold if hold is not None else self.dwell) * 1000))

    def shot(self, slug: str, narration: str) -> dict:
        """Chup anh SACH truoc, roi moi chen bang chu de quay.

        Phai GO bang chu cu truoc khi chup: khi hai man hinh cung nam tren mot
        trang (vi du cuon xuong phan duoi cua bang so lieu), bang chu cua man
        truoc van con do va se dinh vao anh sau - sai loi thoai.
        """
        self.n += 1
        path = self.screens / f"{self.n:02d}_{slug}.png"
        try:
            self.page.evaluate(
                "() => document.getElementById('amp-narration')?.remove()")
        except Exception:
            pass
        self.page.screenshot(path=str(path))
        try:
            self.page.evaluate(BANNER_JS, narration)
        except Exception:
            pass
        self.page.wait_for_timeout(int(self.dwell * 1000))
        record = {"anh": path.name, "loi_thoai": narration,
                  "url": self.page.url, "tieu_de": self.page.title()}
        self.shots.append(record)
        return record


# ------------------------------------------------------------------- du lieu
def extra_assets(tmp: Path) -> dict:
    """File rieng cho ban quay.

    Moi file deu co ten BEN TRONG khac nhau - neu trung ten thi hai trang ket
    qua se giong het nhau va mot buoc trong video khong chung minh duoc gi.
    """
    homepage = (
        "<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'>"
        "<title>Trang web noi bo</title><style>body{font:16px/1.75 system-ui;"
        "background:#f8fafc;color:#0f172a;padding:72px}h1{color:#0369a1;margin:0 0 14px}"
        "code{background:#e2e8f0;padding:2px 6px;border-radius:4px}</style></head><body>"
        "<h1>Trang web noi bo cua cong ty</h1>"
        "<p>Day khong phai file tai ve, nen proxy cho di qua ma khong quet.</p>"
        "<p>Neu ban doc duoc dong nay, nghia la proxy <code>khong</code> lam gap "
        "duyet web binh thuong.</p></body></html>").encode()
    doc = ("BAO CAO NOI BO - NT534\n"
           "======================\n\n"
           "Day la mot file hoan toan sach.\n"
           "He thong phai quet no, ket luan la an toan, roi tra lai\n"
           "nguyen ven tung byte - khong duoc sua mot ky tu nao.\n").encode()
    known_bad = b"MZ" + b"\x00" * 64 + b"phan mem da bi to cao tren VirusTotal"

    # ZIP khoa bang mat khau pho bien, ten ben trong KHAC payload.exe de phan
    # biet voi buoc truoc do tren video.
    from demo import MALWARE
    work = tmp / "auto"; work.mkdir(parents=True, exist_ok=True)
    inner = "hoa-don-thang-12.exe"
    (work / inner).write_bytes(MALWARE)
    archive = work / "hoa-don.zip"
    archive.unlink(missing_ok=True)
    subprocess.run(["zip", "-j", "-q", "-P", "infected", str(archive), str(work / inner)],
                   check=True, capture_output=True)

    files = {
        "/index.html": (homepage, "text/html; charset=utf-8"),
        "/baocao-sach.txt": (doc, "text/plain; charset=utf-8"),
        "/known-bad.exe": (known_bad, "application/octet-stream"),
        "/hoa-don-infected.zip": (archive.read_bytes(), "application/octet-stream"),
    }
    return {"files": files, "clean_doc": doc, "auto_inner": inner,
            "known_bad_sha": hashlib.sha256(known_bad).hexdigest()}


def byte_match_page(name: str, original: bytes, got: bytes, out: Path) -> Path:
    """Trang doi chieu file goc voi file trinh duyet nhan duoc."""
    same = original == got
    rows = "".join(f"<tr><td>{escape(k)}</td><td class='mono'>{escape(str(v))}</td></tr>"
                   for k, v in [
                       ("Ten file", name),
                       ("May chu phat ra", f"{len(original)} byte"),
                       ("Trinh duyet nhan ve", f"{len(got)} byte"),
                       ("sha256 ban goc", hashlib.sha256(original).hexdigest()),
                       ("sha256 ban nhan ve", hashlib.sha256(got).hexdigest()),
                   ])
    verdict = ('<span class="ok">KHOP 100%</span>' if same
               else '<span class="bad">KHAC NHAU</span>')
    body = (f"<h1>File sach di qua he thong</h1>"
            f"<p class='sub'>He thong da quet file nay, ket luan an toan, roi tra lai. "
            f"Doi chieu tung byte giua ban may chu phat ra va ban trinh duyet nhan ve.</p>"
            f"<table>{rows}</table><p>{verdict} &nbsp; "
            f"{'Proxy khong sua mot byte nao.' if same else 'Proxy da lam hong file.'}</p>"
            f"<pre>{escape(got.decode('utf-8', 'replace'))}</pre>")
    path = out / "file_sach_doi_chieu.html"
    path.write_text(html_page("Doi chieu file sach", body), encoding="utf-8")
    return path


def real_cape_page(cape_url: str, task_id: int, label: str | None, out: Path) -> dict | None:
    """Tai bao cao THAT tu may CAPEv2 that, cham diem, dung thanh trang HTML.

    Tra ``None`` neu khong lien lac duoc - khi do video bo canh nay chu khong
    bao dat duoc dieu minh khong do duoc.
    """
    try:
        import requests
        from amp.sandbox.cape import normalise_cape_report
        from amp.verdict.rules import RuleBasedEngine

        state = requests.get(f"{cape_url}/apiv2/tasks/status/{task_id}/",
                             timeout=20).json().get("data")
        view = requests.get(f"{cape_url}/apiv2/tasks/view/{task_id}/", timeout=20).json()
        target = (view.get("data") or {}).get("target") or f"task-{task_id}"
        started = time.time()
        raw = requests.get(f"{cape_url}/apiv2/tasks/get/report/{task_id}/json/",
                           timeout=180).json()
        took = time.time() - started
    except Exception:
        return None

    sample = Path(str(target)).name
    report = normalise_cape_report(sample, raw)
    engine = RuleBasedEngine()
    card = engine.score_report(report)
    verdict = engine.decide([], card)
    reasons: list[str] = []
    for score in (card if isinstance(card, tuple) else (card,)):
        reasons.extend(getattr(score, "reasons", ()) or ())

    where = label or cape_url
    rows = "".join(f"<tr><td>{escape(k)}</td><td>{escape(str(v))}</td></tr>" for k, v in [
        ("May CAPEv2", where),
        ("Duong di", f"HTTP GET tu may nay sang {cape_url}"),
        ("Task", f"#{task_id} - {sample}"),
        ("Trang thai", str(state)),
        ("Tai bao cao mat", f"{took:.1f} giay ({len(json.dumps(raw)) // 1024} KB JSON)"),
        ("malscore", report.score),
        ("So signature", len(report.signatures)),
        ("MITRE ATT&CK", ", ".join(report.ttps) or "khong co"),
        ("Loi goi API ghi duoc", _api_total(report)),
    ])
    items = "".join(f"<li>{escape(r)}</li>" for r in reasons)
    body = (f"<h1>Bao cao lay truc tiep tu may CAPEv2 that</h1>"
            f"<p class='sub'>Khong phai ban gia lap. Day la HTTP GET sang CAPEv2 that cua "
            f"phong lab, roi cham bang dung bo luat trong "
            f"<code>src/amp/verdict/rules.py</code>.</p>"
            f"<table>{rows}</table>"
            f"<p><span class='bad'>{escape(verdict.decision.name)}</span> &nbsp; "
            f"{escape(verdict.summary)}</p><ul>{items}</ul>"
            f"<p class='note'><b>Va day moi la cho dang noi:</b> {escape(sample)} la cong cu "
            f"that cua Microsoft Sysinternals, hoan toan hop phap - nhung bo luat van chan. "
            f"Do chinh la 37,5% chan nham ma nhom bao trong bao cao.</p>")
    path = out / "cape_thuc_te.html"
    path.write_text(html_page("Bao cao CAPEv2 that", body), encoding="utf-8")
    return {"file": str(path), "task": task_id, "trang_thai": state, "ten_mau": sample,
            "may_cape": where, "malscore": report.score,
            "so_signature": len(report.signatures), "ttps": list(report.ttps),
            "quyet_dinh": verdict.decision.name, "ly_do": reasons,
            "giay_tai_bao_cao": round(took, 1)}


def _api_total(report) -> int:
    try:
        from amp.ml.features_dynamic import extract_api_counts
        return sum(extract_api_counts(report).values())
    except Exception:
        return -1


def audit_screens(screens: Path) -> list[dict]:
    """Tu soi lai anh da chup: co anh trang khong, co anh trung nhau khong.

    Thieu Pillow thi BAO ra chu khong lam hong ca ban quay: luc nay video va
    anh deu da ghi xong roi, chet o buoc soi lai la vut di mot ban quay tot.
    """
    try:
        from PIL import Image, ImageStat
    except ImportError:
        return [{"kiem_tra": "soi lai anh da chup", "dat": False,
                 "chi_tiet": "thieu Pillow - chay: pip install -r requirements-dev.txt"}]

    found: list[dict] = []
    blanks: list[str] = []
    digests: dict[str, list[str]] = {}
    for path in sorted(screens.glob("*.png")):
        with Image.open(path) as image:
            spread = ImageStat.Stat(image.convert("L")).stddev[0]
        if spread < BLANK_STDDEV:
            blanks.append(f"{path.name} (do lech {spread:.2f})")
        digests.setdefault(hashlib.md5(path.read_bytes()).hexdigest(), []).append(path.name)
    dupes = [" = ".join(names) for names in digests.values() if len(names) > 1]
    found.append({"kiem_tra": "khong co anh trang", "dat": not blanks,
                  "chi_tiet": ", ".join(blanks) or f"{len(digests)} anh deu co noi dung"})
    found.append({"kiem_tra": "khong co hai anh trung nhau", "dat": not dupes,
                  "chi_tiet": "; ".join(dupes) or "moi anh mot noi dung khac nhau"})
    return found


# ------------------------------------------------------------------- quay
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cape-url", help="CAPEv2 THAT cho duong chay truc tiep")
    parser.add_argument("--real-cape", metavar="URL",
                        help="dia chi CAPEv2 that chi de LAY bao cao co san (canh cuoi)")
    parser.add_argument("--real-cape-task", type=int, default=51)
    parser.add_argument("--real-cape-label",
                        help="ten may CAPE hien trong video (vi du dia chi Tailscale that)")
    parser.add_argument("--dwell", type=float, default=3.5,
                        help="so giay dung lai moi man hinh (mac dinh 3.5)")
    parser.add_argument("--ml", action="store_true", help="bat tang Machine Learning")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()

    from playwright.sync_api import sync_playwright

    MITMDUMP = find_mitmdump()
    if not Path(MITMDUMP).is_file() and not shutil.which("mitmdump"):
        print("Thieu mitmdump. Chay: make install", file=sys.stderr)
        return 1

    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    for stale in ("screens", "downloads"):
        shutil.rmtree(out / stale, ignore_errors=True)

    tmp = Path(tempfile.mkdtemp(prefix="amp-film-"))
    assets = build_assets(tmp)
    files = {f"/{name}": (data, "application/octet-stream") for name, data in assets.items()}
    extra = extra_assets(tmp)
    files.update(extra["files"])
    # Chi trang web thuong duoc hien thang; con lai la file tai ve that.
    origin, origin_port = origin_server(files, inline=frozenset({"/index.html"}))
    base = f"http://127.0.0.1:{origin_port}"

    vt_server, vt_port = virustotal_stub({extra["known_bad_sha"]})
    cape_state: dict = {}
    if args.cape_url:
        cape_url, cape_server, cape_kind = args.cape_url, None, "THAT"
    else:
        cape_server, cape_port = cape_stub(cape_state)
        cape_url, cape_kind = f"http://127.0.0.1:{cape_port}", "gia lap"

    real = (real_cape_page(args.real_cape, args.real_cape_task, args.real_cape_label, out)
            if args.real_cape else None)

    proxy_port = free_port()
    env = {**os.environ, "PYTHONPATH": str(REPO / "src"),
           "AMP_ML_ENABLED": "1" if args.ml else "0",
           "AMP_SANDBOX_BACKEND": "cape", "AMP_CAPE_URL": cape_url, "AMP_CAPE_TOKEN": "",
           "AMP_SANDBOX_TIMEOUT": str(SANDBOX_WAIT), "AMP_SANDBOX_POLL_INTERVAL": "5",
           "AMP_MODEL_DIR": str(REPO / "models"),
           "AMP_VT_API_KEY": "khoa-gia-lap-cho-demo",
           "AMP_VT_URL": f"http://127.0.0.1:{vt_port}/files/{{sha256}}",
           "AMP_QUARANTINE_DIR": str(tmp / "q"), "AMP_EXTRACT_DIR": str(tmp / "x"),
           "AMP_DEFAULT_PASSWORDS": "infected", "AMP_PROXY_UNLOCK_HOST": UNLOCK_HOST,
           "AMP_MAX_ARCHIVE_MB": "2", "AMP_MAX_NESTED_DEPTH": "3",
           "AMP_ON_SCAN_ERROR": "warn"}
    log_file = (tmp / "mitm.log").open("w")
    proxy = subprocess.Popen(
        [MITMDUMP, "-s", str(REPO / "src/amp/proxy/mitm_entry.py"),
         "--listen-host", "127.0.0.1", "--listen-port", str(proxy_port),
         "--set", f"confdir={tmp}/mc"],
        env=env, stdout=log_file, stderr=subprocess.STDOUT, cwd=str(REPO),
        start_new_session=True)
    try:
        wait_port(proxy_port, 45)
    except TimeoutError:
        print((tmp / "mitm.log").read_text()[-2000:], file=sys.stderr)
        return 1

    video_dir = tmp / "video"
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"kiem_tra": name, "dat": bool(ok), "chi_tiet": str(detail)[:140]})

    with sync_playwright() as play:
        # channel="chromium" dung ban Chromium day du. Mac dinh Playwright goi
        # "chromium_headless_shell" - ban rut gon KHONG quay duoc video.
        browser = play.chromium.launch(
            channel="chromium", chromium_sandbox=False,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--hide-scrollbars"],
            proxy={"server": f"http://127.0.0.1:{proxy_port}"})
        context = browser.new_context(
            viewport=VIEW, record_video_dir=str(video_dir), record_video_size=VIEW,
            accept_downloads=True, locale="vi-VN")
        page = context.new_page()
        film = Film(page, out / "screens", out / "downloads", args.dwell)

        def shown() -> str:
            """Ten file ma trang ket qua dang noi toi."""
            box = page.locator(".file")
            return box.first.inner_text().strip() if box.count() else ""

        film.card("AMP GATEWAY", "Chan ma doc tren duong tai ve",
                  "Do an NT534 - Nhom 10. Toan bo phien duoi day di qua mot proxy "
                  "mitmproxy THAT, do mot Chromium THAT tai ve.",
                  hold=max(args.dwell, 4.5))

        # 1 - trang web thuong -------------------------------------------------
        film.card("BUOC 1", "Trang web binh thuong",
                  "Khong phai file tai ve thi proxy cho di qua, khong quet.")
        film.open(f"{base}/index.html")
        body = page.inner_text("body")
        check("trang web thuong di qua nguyen ven", "khong lam gap" in body, body[:80])
        film.shot("trang_web_thuong",
                  "Trang web den nguyen ven - proxy khong dung vao duyet web binh thuong.")

        # 2 - file sach ve nguyen tung byte -----------------------------------
        film.card("BUOC 2", "File sach phai ve nguyen ven",
                  "He thong quet file nay, ket luan an toan, roi tra lai dung tung byte. "
                  "Chan nham qua nhieu thi khong ai dung.")
        kind = film.open(f"{base}/baocao-sach.txt")
        got = out / "downloads" / "baocao-sach.txt"
        data = got.read_bytes() if got.is_file() else b""
        same = data == extra["clean_doc"]
        check("file sach ve dung tung byte", same, f"{kind}, {len(data)} byte, khop={same}")
        page.goto(byte_match_page("baocao-sach.txt", extra["clean_doc"], data, out).as_uri(),
                  wait_until="load")
        film.shot("file_sach_doi_chieu",
                  "So tung byte: ma bam cua ban goc va ban tai ve trung khop hoan toan.")

        # 3 - threat intel: chan ngay, bo qua sandbox --------------------------
        before_tasks = len(cape_state.get("tasks", {})) if cape_server else None
        film.card("USE CASE 2", "Ma bam da bi to cao",
                  "File nay co sha256 nam trong threat intel. He thong chan ngay va "
                  "BO QUA sandbox - tiet kiem tron 5 phut chay may ao.")
        started = time.time()
        film.open(f"{base}/known-bad.exe")
        elapsed = time.time() - started
        after_tasks = len(cape_state.get("tasks", {})) if cape_server else None
        skipped = (before_tasks == after_tasks) if cape_server else None
        check("threat intel chan dung file known-bad.exe",
              "bi chan" in page.inner_text("body").lower() and shown() == "known-bad.exe",
              f"{page.title()} / {shown()}")
        if skipped is not None:
            check("sandbox KHONG bi goi den", skipped,
                  f"task truoc={before_tasks}, sau={after_tasks}")
        film.shot("chan_threat_intel",
                  f"Chan sau {elapsed:.2f} giay"
                  + (" - sandbox khong he duoc goi den." if skipped else "."))

        # 4 - sandbox CAPEv2 ---------------------------------------------------
        film.card("USE CASE 4", "Mau chua ai biet",
                  f"Khong trung threat intel, nen phai cho no no trong sandbox CAPEv2 "
                  f"({cape_kind}). He thong doc bao cao roi moi ket luan.")
        film.open(f"{base}/malware.exe")
        check("sandbox chan dung file malware.exe",
              "bi chan" in page.inner_text("body").lower() and shown() == "malware.exe",
              f"{page.title()} / {shown()}")
        film.shot("chan_sandbox",
                  "Chan kem ly do cu the: ten ho ma doc, dia chi C2, ma MITRE ATT&CK.")

        # 5 - CAI TIEN 2: zip co mat khau, ben trong SACH ----------------------
        film.card("USE CASE 1", "File nen co mat khau",
                  "Cai tien thu hai cua nhom. He thong cu gui thang file nay vao sandbox, "
                  "sandbox khong mo duoc, va ket luan la sach.")
        film.open(f"{base}/locked-clean.zip")
        check("hien trang hoi mat khau cho locked-clean.zip",
              page.locator("#pw").count() > 0 and shown() == "locked-clean.zip",
              f"{page.title()} / {shown()}")
        film.shot("hoi_mat_khau",
                  "Proxy doc header, thay co co ma hoa, va tra ve trang hoi nguoi dung.")

        # Sai roi moi dung, lien tuc tren CUNG mot phien - de thay bo dem lan thu.
        # Khong chen the tieu de vao giua, vi the tieu de se xoa mat form.
        film.submit_password("mat-khau-sai",
                             "Thu mot mat khau SAI truoc - phai co bo dem so lan thu")
        err = page.locator(".err").count() > 0
        check("mat khau sai bi tu choi va dem lan thu", err,
              page.inner_text(".err") if err else page.title())
        film.shot("mat_khau_sai",
                  "Sai mat khau: he thong bao con may lan thu, khong cho do vo han.")

        kind = film.submit_password(
            PASSWORD, f"Gio go mat khau DUNG: {PASSWORD} - giai nen trong khu cach ly")
        unlocked = next((d for d in film.downloads
                         if d["ten"].startswith("locked-clean")), None)
        exact = bool(unlocked) and unlocked.get("byte") == len(assets["locked-clean.zip"])
        check("nhap dung mat khau thi tra lai file goc", exact, f"{kind}, nhan={unlocked}")
        film.card("USE CASE 1 - DAT" if exact else "USE CASE 1 - HONG",
                  "File goc da duoc tra lai" if exact else "Chua tra lai dung file goc",
                  (f"Trinh duyet nhan ve {unlocked['ten']} ({unlocked['byte']} byte), "
                   f"dung bang kich thuoc file may chu phat ra."
                   if exact else f"Ket qua: {kind}, {unlocked}"))

        # 6 - zip co mat khau nhung ben trong CO ma doc ------------------------
        film.card("USE CASE 4b", "Duong di dai nhat",
                  "Ma doc moi nam trong file nen co mat khau: hoi mat khau, giai nen, "
                  "tra threat intel, khong trung, day sang sandbox, roi moi chan.")
        film.open(f"{base}/locked-malware.zip")
        check("hoi mat khau cho locked-malware.zip",
              page.locator("#pw").count() > 0 and shown() == "locked-malware.zip",
              f"{page.title()} / {shown()}")
        film.shot("hoi_mat_khau_malware",
                  "Cung mot trang hoi mat khau - he thong chua biet ben trong co gi.")
        film.submit_password(PASSWORD, f"Go mat khau dung: {PASSWORD}")
        check("giai nen ra ma doc thi chan",
              "bi chan" in page.inner_text("body").lower(), f"{page.title()} / {shown()}")
        film.shot("chan_sau_giai_nen",
                  "Giai nen ra moi thay ma doc - va bi chan o buoc cuoi.")

        # 7 - zip tu mo bang mat khau pho bien ---------------------------------
        film.card("BUOC 7", "Mat khau pho bien thi tu mo",
                  "Ma doc hay dung mat khau 'infected'. He thong thu truoc, "
                  "khong lam phien nguoi dung.")
        film.open(f"{base}/hoa-don-infected.zip")
        # Ten BEN TRONG phai hien ra - day la bang chung he thong da that su mo
        # duoc file nen, khong phai chi hien lai trang cu.
        check("tu mo zip khoa bang 'infected' va thay duoc file ben trong",
              page.locator("#pw").count() == 0 and shown() == extra["auto_inner"],
              f"{page.title()} / {shown()}")
        film.shot("tu_mo_infected",
                  f"Khong hoi nguoi dung - he thong tu mo va doc duoc "
                  f"{extra['auto_inner']} ben trong.")

        # 8 - 7z co mat khau ---------------------------------------------------
        film.card("BUOC 8", "Khong chi ho tro ZIP",
                  "File .7z co mat khau cung di dung duong do.")
        film.open(f"{base}/locked.7z")
        check("7z co mat khau cung duoc hoi",
              page.locator("#pw").count() > 0 and shown() == "locked.7z",
              f"{page.title()} / {shown()}")
        film.shot("hoi_mat_khau_7z", "Dinh dang 7z co mat khau: cung hoi, cung giai, cung quet.")

        # 9 - file qua lon -----------------------------------------------------
        film.card("BUOC 9", "File lon hon nguong quet",
                  "Khong quet duoc thi khong duoc phep noi la an toan.")
        film.open(f"{base}/huge.bin")
        check("file qua lon khong bi cho qua im lang",
              "qua lon" in page.inner_text("body").lower() and shown() == "huge.bin",
              f"{page.title()} / {shown()}")
        film.shot("file_qua_lon",
                  "Vuot nguong quet - he thong noi thang la khong khang dinh duoc.")

        # 10 - zip-slip --------------------------------------------------------
        film.card("BUOC 10", "Zip-slip",
                  "File nen chua duong dan ../../ de ghi de file he thong. "
                  "Chan ngay o tang giai nen, khong can sandbox.")
        film.open(f"{base}/slip.zip")
        check("chan zip-slip",
              "bi chan" in page.inner_text("body").lower() and shown() == "slip.zip",
              f"{page.title()} / {shown()}")
        film.shot("zip_slip", "Duong dan vuot ra ngoai thu muc - chan tu tang giai nen.")

        # 11 - bao cao CAPE THAT -----------------------------------------------
        if real is not None:
            film.card("CAPE THAT", "Bao cao lay tu may CAPEv2 that",
                      f"Task #{real['task']} tren may CAPE cua phong lab "
                      f"({real['may_cape']}), tai qua mang roi cham bang dung bo luat.")
            page.goto(Path(real["file"]).as_uri(), wait_until="load")
            film.shot("cape_that",
                      f"{real['ten_mau']} - cong cu that cua Microsoft - bi bo luat "
                      f"ket luan {real['quyet_dinh']}. Day la chan nham that.")

        # 12 - bang so lieu ----------------------------------------------------
        board = REPO / "bang-trinh-bay.html"
        if board.is_file():
            film.card("SO LIEU", "Con so thu that",
                      "Bat 100% ma doc, nhung chan nham 37,5% phan mem hop phap. "
                      "100% phat hien khong he mien phi.")
            page.goto(board.as_uri(), wait_until="load")
            film.shot("bang_so_lieu", "Ba con so dau trang tom tat ca do an.")
            # Cuon den DUNG muc tieu, khong cuon mu - cuon mu de ra anh trang.
            for heading, slug, line in [
                ("Nam testcase", "bang_testcase", "Nam testcase, moi cai do mot thu khac nhau."),
                ("Tin hieu nao that su bat duoc ma doc", "bang_tin_hieu",
                 "Tach tung tin hieu ra moi biet cai nao that su bat duoc ma doc."),
            ]:
                target = page.locator("h2", has_text=heading)
                if target.count():
                    target.first.scroll_into_view_if_needed()
                    page.wait_for_timeout(400)
                    film.shot(slug, line)

        passed = sum(1 for c in checks if c["dat"])
        film.card("TU KIEM", f"{passed}/{len(checks)} phep kiem trong luc quay dat",
                  "Script tu doi chieu noi dung tung trang ngay khi quay, khong doc tu log. "
                  "Quay xong con ba phep kiem nua: anh trang, anh trung nhau, va video.",
                  hold=max(args.dwell, 4.5))
        film.card("KET", "Cam on thay va cac ban",
                  "Toan bo so lieu trong video deu sinh lai duoc bang "
                  "make usecases, make tc4 va make tc5.", hold=max(args.dwell, 4))

        context.close()                              # phai dong de video duoc ghi ra
        browser.close()

    try:
        os.killpg(os.getpgid(proxy.pid), 15)
    except Exception:
        pass
    log_file.close()
    for server in (origin, vt_server, cape_server):
        if server is not None:
            server.shutdown()

    checks.extend(audit_screens(out / "screens"))

    webm = next(iter(sorted(video_dir.glob("*.webm"))), None)
    final_webm = out / "browser.webm"
    mp4 = out / "browser.mp4"
    if webm is not None:
        shutil.copy2(webm, final_webm)
        if shutil.which("ffmpeg"):
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(final_webm),
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23",
                            "-movflags", "+faststart", str(mp4)], check=False)
    check("video duoc ghi ra", webm is not None and final_webm.is_file(),
          f"{final_webm.stat().st_size if final_webm.is_file() else 0} byte")

    summary = {
        "quay_luc": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "trinh_duyet": "Chromium that do Playwright dieu khien",
        "thanh_phan": {
            "proxy_mitm": "THAT (tien trinh mitmdump)",
            "pipeline": "THAT (src/amp/pipeline.py)",
            "giai_nen_archive": "THAT (pyzipper / py7zr)",
            "threat_intel": "gia lap (noi dung REST API v3 cua VirusTotal, "
                            "ma goi van la src/amp/intel/virustotal.py that)",
            "sandbox_cape": cape_kind,
            "machine_learning": "BAT" if args.ml else "TAT",
        },
        "bao_cao_cape_that": real,
        "tu_kiem": {"dat": sum(1 for c in checks if c["dat"]), "tong": len(checks),
                    "chi_tiet": checks},
        "so_man_hinh": film.n,
        "man_hinh": film.shots,
        "file_tai_ve": film.downloads,
        "video": {"webm": final_webm.name if webm else None,
                  "mp4": mp4.name if mp4.is_file() else None},
    }
    (out / "browser_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"\n  {film.n} man hinh -> {out / 'screens'}")
    for item in film.downloads:
        print(f"  tai ve : {item}")
    print(f"\n  TU KIEM: {summary['tu_kiem']['dat']}/{summary['tu_kiem']['tong']} dat")
    for item in checks:
        print(f"    {'DAT ' if item['dat'] else 'HONG'}  {item['kiem_tra']:<52} "
              f"{item['chi_tiet'][:52]}")
    print(f"\n  video  : {final_webm if webm else 'KHONG CO'}")
    if mp4.is_file():
        print(f"  video  : {mp4}")
    print(f"  tom tat: {out / 'browser_summary.json'}")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if all(c["dat"] for c in checks) else 2


if __name__ == "__main__":
    raise SystemExit(main())
