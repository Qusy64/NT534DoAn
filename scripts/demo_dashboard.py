#!/usr/bin/env python3
"""Man hinh tong hop de trinh bay seminar / quay video.

    python scripts/demo_dashboard.py              # mo http://127.0.0.1:8899
    python scripts/demo_dashboard.py --once       # xuat ra file HTML tinh

Gom ve mot cho moi thu rai rac: kien truc, cau hinh dang chay, ket qua cua
nam testcase, thong so hai mo hinh, va cac buoc demo truc tiep.

Dashboard chi DOC ket qua co san. Testcase nao chua chay thi hien "chua chay"
chu KHONG bia so - mot man hinh trinh bay ma bia so thi khong con gia tri gi.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

PORT = 8899


def _load(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _pct(value) -> str:
    return "—" if value is None else f"{value:.1%}"


def _model_meta(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        import joblib

        bundle = joblib.load(path)
    except Exception:
        return None
    meta = bundle.get("metadata") if isinstance(bundle, dict) else None
    return meta if isinstance(meta, dict) else None


def _testcase_4(data: dict | None) -> dict:
    card = {"id": 4, "title": "150 bao cao CAPEv2 that (HuggingFace)",
            "what": "Doc bao cao CAPE that - cai tien 1", "metrics": {},
            "status": "chua chay", "note": "Chi co ma doc -> chi do duoc recall."}
    if not data:
        return card
    rows = data.get("rows") or []
    if not rows:
        return card
    card["status"] = "da chay"
    n = len(rows)
    for key, label in (("legacy", "Luat CU"), ("rules", "Luat MOI"), ("ml", "ML")):
        hit = sum(1 for r in rows if r.get(key) == "block" or r.get(key) == "Malicious")
        if hit:
            card["metrics"][f"{label} - phat hien"] = f"{hit}/{n} ({hit / n:.1%})"
    return card


def _testcase_3(data: dict | None) -> dict:
    card = {"id": 3, "title": "EMBER2024 - ma doc NE TRANH",
            "what": "Phat hien tinh chiu duoc den dau", "metrics": {},
            "status": "chua chay", "note": "Tap challenge: mau qua mat duoc phan lon antivirus."}
    if not data:
        return card
    card["status"] = "da chay"
    at = (data.get("at_fpr") or {}).get("0.01") or {}
    card["metrics"]["ROC-AUC tap test"] = f"{(data.get('test') or {}).get('roc_auc', 0):.4f}"
    card["metrics"]["Recall tap test"] = _pct(at.get("recall_test"))
    card["metrics"]["Recall tap challenge"] = _pct(at.get("recall_challenge"))
    card["metrics"]["tai FPR thuc"] = _pct(at.get("fpr_real"))
    return card


def _testcase_5(data: dict | None) -> dict:
    card = {"id": 5, "title": "Phan mem THAT chay trong CAPE cua nhom",
            "what": "Ty le chan nham - thu bon testcase kia khong do duoc",
            "metrics": {}, "status": "chua chay", "false_positives": [],
            "note": "Gop bao cao lanh tinh cua lab voi 150 bao cao ma doc."}
    if not data:
        return card
    card["status"] = "da chay"
    rules = data.get("rules") or {}
    card["metrics"]["Chan nham (FPR)"] = _pct(rules.get("fpr"))
    card["metrics"]["Phat hien (recall)"] = _pct(rules.get("recall"))
    card["metrics"]["So mau"] = (f"{data.get('n_benign', 0)} lanh tinh"
                                 f" + {data.get('n_malicious', 0)} ma doc")
    if data.get("empty_reports"):
        card["metrics"]["Bao cao rong"] = str(data["empty_reports"])
    card["false_positives"] = [r for r in (data.get("rows") or [])
                               if not r.get("label") and r.get("rules") == "block"]
    return card


def _testcase_2(data: dict | None) -> dict:
    card = {"id": 2, "title": "MalwareBazaar - ZIP mat khau \"infected\"",
            "what": "Cai tien 2: doc header, thu mat khau, cham ML tinh",
            "metrics": {}, "status": "chua chay",
            "note": "Can API key MalwareBazaar (mien phi tai auth.abuse.ch)."}
    if not data:
        return card
    rows = data if isinstance(data, list) else []
    if not rows:
        return card
    card["status"] = "da chay"
    pe = [r for r in rows if r.get("is_pe")]
    card["metrics"]["Nhan ra ZIP co mat khau"] = f"{sum(bool(r.get('detected_encrypted')) for r in rows)}/{len(rows)}"
    card["metrics"]["Mo duoc bang mat khau pho bien"] = f"{sum(bool(r.get('password')) for r in rows)}/{len(rows)}"
    if pe:
        blocked = sum(1 for r in pe if r.get("static") == "block")
        card["metrics"]["ML tinh chan"] = f"{blocked}/{len(pe)} ({blocked / len(pe):.1%})"
    return card


def _testcase_1(data: dict | None) -> dict:
    card = {"id": 1, "title": "Du lieu cua chinh do an cu",
            "what": "Doi chieu truc dien he thong CU vs MOI", "metrics": {},
            "status": "chua chay", "note": "Chay lai bang: make benchmark"}
    if not data:
        return card
    card["status"] = "da chay"
    for name, c in (data.get("counts") or {}).items():
        total = c["TP"] + c["FN"]
        card["metrics"][name] = f"bat {c['TP']}/{total} ma doc, bo lot {c['FN']}"
    crashed = sum(1 for d in (data.get("cases") or []) if d.get("legacy_crashed"))
    if crashed:
        card["metrics"]["Luat cu nem ngoai le"] = f"{crashed}/{len(data['cases'])} mau"
    return card


def collect(root: Path | None = None) -> dict:
    """Doc moi ket qua da co. root cho phep kiem thu voi thu muc gia."""
    root = root or REPO
    tc = [
        _testcase_1(_load(root / "benchmark_results.json")
                    or _load(root / "data" / "benchmark_results.json")),
        _testcase_2(_load(root / "external" / "malwarebazaar" / "eval_results.json")
                    or _load(root / "data" / "external" / "malwarebazaar" / "eval_results.json")),
        _testcase_3(_load(root / "external" / "ember2024" / "eval_results.json")
                    or _load(root / "data" / "external" / "ember2024" / "eval_results.json")),
        _testcase_4(_load(root / "external" / "hf_cape" / "eval_results.json")
                    or _load(root / "data" / "external" / "hf_cape" / "eval_results.json")),
        _testcase_5(_load(root / "reports" / "fpr_results.json")
                    or _load(root / "data" / "reports" / "fpr_results.json")),
    ]
    models_dir = root / "models"
    return {
        "testcases": sorted(tc, key=lambda c: c["id"]),
        "models": {"static": _model_meta(models_dir / "static_pe.joblib"),
                   "dynamic": _model_meta(models_dir / "dynamic_behaviour.joblib")},
        "config": {
            "ML": "BAT" if os.environ.get("AMP_ML_ENABLED") == "1" else "TAT",
            "Sandbox": os.environ.get("AMP_SANDBOX_BACKEND", "cape"),
            "CAPE": os.environ.get("AMP_CAPE_URL", "(chua dat AMP_CAPE_URL)"),
            "Nguong chan ML": os.environ.get("AMP_ML_BLOCK_THRESHOLD", "0.80"),
        },
    }


CSS = """
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--fg:#e6e9ef;--dim:#9aa4b2;
--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.6}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:28px;margin:0 0 4px} h2{font-size:19px;margin:36px 0 14px}
.sub{color:var(--dim);margin:0 0 28px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(290px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px}
.card h3{margin:0 0 2px;font-size:16px}
.card .what{color:var(--dim);font-size:13px;margin:0 0 12px}
.tag{display:inline-block;font-size:11px;padding:2px 9px;border-radius:999px;
border:1px solid var(--line);margin-bottom:10px}
.tag.run{color:var(--ok);border-color:#1d4228;background:#0d2a15}
.tag.idle{color:var(--dim)}
table{width:100%;border-collapse:collapse;font-size:14px}
td{padding:5px 0;border-bottom:1px solid var(--line)}
td:last-child{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
tr:last-child td{border-bottom:0}
.note{color:var(--dim);font-size:12px;margin-top:12px;padding-top:10px;
border-top:1px solid var(--line)}
.fp{margin-top:12px;background:#2a1215;border:1px solid #5c2126;border-radius:8px;padding:10px}
.fp b{color:var(--bad);font-size:12px;display:block;margin-bottom:6px}
.fp div{font-size:13px;font-variant-numeric:tabular-nums}
.steps{counter-reset:s;list-style:none;padding:0}
.steps li{counter-increment:s;background:var(--card);border:1px solid var(--line);
border-radius:10px;padding:14px 16px 14px 52px;margin-bottom:10px;position:relative}
.steps li::before{content:counter(s);position:absolute;left:16px;top:14px;width:24px;
height:24px;border-radius:50%;background:var(--acc);color:#04121f;font-weight:700;
font-size:13px;display:grid;place-items:center}
code{background:#0b0d11;border:1px solid var(--line);border-radius:5px;
padding:2px 6px;font-size:13px;color:var(--acc)}
pre{background:#0b0d11;border:1px solid var(--line);border-radius:8px;padding:12px;
overflow-x:auto;font-size:13px;margin:8px 0 0}
.flow{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 8px}
.flow span{background:var(--card);border:1px solid var(--line);border-radius:7px;
padding:7px 12px;font-size:13px}
.flow i{color:var(--dim);font-style:normal}
@media(max-width:560px){.wrap{padding:20px 14px}}
"""


def render(data: dict) -> str:
    e = html.escape

    cards = []
    for c in data["testcases"]:
        rows = "".join(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>"
                       for k, v in c["metrics"].items())
        fp = ""
        for r in c.get("false_positives", [])[:6]:
            fp += (f"<div>{e(str(r.get('sample', '?')))} — malscore "
                   f"{e(str(r.get('malscore', '?')))}, {e(str(r.get('api_calls', 0)))} API</div>")
        if fp:
            fp = f'<div class="fp"><b>Phan mem lanh tinh bi chan oan</b>{fp}</div>'
        tag = "run" if c["status"] == "da chay" else "idle"
        cards.append(
            f'<div class="card"><span class="tag {tag}">{e(c["status"])}</span>'
            f'<h3>Testcase {c["id"]} — {e(c["title"])}</h3>'
            f'<p class="what">{e(c["what"])}</p>'
            f'<table>{rows or "<tr><td>chua co so lieu</td><td></td></tr>"}</table>'
            f'{fp}<div class="note">{e(c.get("note", ""))}</div></div>')

    model_cards = []
    for key, title in (("static", "Tang TINH — PE header"),
                       ("dynamic", "Tang DONG — hanh vi")):
        meta = data["models"].get(key)
        if not meta:
            model_cards.append(f'<div class="card"><h3>{e(title)}</h3>'
                               '<p class="what">chua huan luyen</p></div>')
            continue
        keep = (("model_type", "Thuat toan"), ("dataset_rows", "So mau"),
                ("accuracy", "Do chinh xac"), ("roc_auc", "ROC-AUC"),
                ("n_features", "So dac trung"), ("calibration", "Hieu chuan"))
        rows = "".join(
            f"<tr><td>{e(label)}</td><td>{e(f'{meta[k]:.4f}' if isinstance(meta[k], float) else str(meta[k]))}</td></tr>"
            for k, label in keep if k in meta)
        model_cards.append(f'<div class="card"><h3>{e(title)}</h3><table>{rows}</table></div>')

    cfg = "".join(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>"
                  for k, v in data["config"].items())

    return f"""<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AMP — bang dieu khien trinh bay</title><style>{CSS}</style></head><body>
<div class="wrap">
<h1>Advanced Malware Protection — bang trinh bay</h1>
<p class="sub">Proxy MITM quet file tai ve: doc header file nen, hoi mat khau,
detonate trong CAPEv2, cham diem bang luat hoac Machine Learning.</p>

<h2>Luong xu ly</h2>
<div class="flow">
<span>Nguoi dung tai file</span><i>→</i><span>Proxy MITM</span><i>→</i>
<span>Doc header / giai nen</span><i>→</i><span>Threat intel</span><i>→</i>
<span>ML tinh (PE)</span><i>→</i><span>CAPEv2 detonate</span><i>→</i>
<span>ML dong + luat</span><i>→</i><span>CHAN / CANH BAO / CHO QUA</span>
</div>

<h2>Cau hinh dang chay</h2>
<div class="card"><table>{cfg}</table>
<div class="note">Doi bang bien moi truong, vi du <code>AMP_ML_ENABLED=1</code>
de bat tang Machine Learning.</div></div>

<h2>Ket qua kiem thu</h2>
<div class="grid">{''.join(cards)}</div>

<h2>Hai mo hinh Machine Learning</h2>
<div class="grid">{''.join(model_cards)}</div>

<h2>Demo truc tiep (cac buoc de quay video)</h2>
<ol class="steps">
<li><b>Chay 14 kich ban tu dong</b> — proxy that, khong can CAPE:
<pre>make demo          # che do luat
make demo-ml       # che do Machine Learning</pre></li>

<li><b>Demo qua trinh duyet</b> — nhin dung giao dien nguoi dung thay:
<pre>make run           # bat proxy o cong 8080</pre>
Dat trinh duyet dung proxy <code>127.0.0.1:8080</code>, cai chung chi cua
mitmproxy tai <code>http://mitm.it</code>, roi tai thu mot file nen co mat khau.
Trang hoi mat khau, trang chan va trang canh bao deu la giao dien that cua he thong.</li>

<li><b>Xem sandbox lam viec</b> — mo giao dien web cua CAPEv2, nop mot mau va
xem bao cao: tien trinh, loi goi API, anh man hinh, ket noi mang.</li>

<li><b>Chung minh bang so</b> — chay lai cac testcase:
<pre>make tc3           # EMBER2024: ma doc ne tranh
make tc4           # 150 bao cao CAPE that
make tc5           # ty le chan nham tren phan mem that</pre></li>

<li><b>Diem nhan khi trinh bay</b> — he thong bat 100% ma doc nhung van chan
nham phan mem hop phap (xem the Testcase 5). Do la danh doi that cua mot
proxy dat truoc nguoi dung, va la ly do tang ML duoc tach ra bat/tat duoc.</li>
</ol>
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--once", type=Path, metavar="FILE",
                        help="xuat HTML tinh roi thoat (de gui kem bao cao)")
    args = parser.parse_args()

    if args.once:
        args.once.write_text(render(collect()), encoding="utf-8")
        print(f"Da ghi {args.once}")
        return 0

    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):                      # noqa: N802
            body = render(collect()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):             # giu terminal sach khi quay video
            pass

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Bang trinh bay: http://127.0.0.1:{args.port}   (Ctrl+C de dung)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nda dung")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
