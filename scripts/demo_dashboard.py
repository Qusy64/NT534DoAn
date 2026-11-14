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


def _signals(data: dict | None) -> dict | None:
    """Moi tin hieu MOT MINH bat duoc bao nhieu mau - phan dat gia nhat de trinh bay."""
    rows = (data or {}).get("rows") or []
    rows = [r for r in rows if isinstance(r.get("signals"), dict)]
    if not rows:
        return None
    names = list(rows[0]["signals"])
    out = []
    for name in names:
        hit = sum(1 for r in rows if r["signals"].get(name))
        alone = sum(1 for r in rows if r["signals"].get(name)
                    and not any(v for k, v in r["signals"].items() if k != name))
        out.append({"name": name, "hit": hit, "alone": alone})
    return {"total": len(rows), "rows": sorted(out, key=lambda x: -x["hit"])}


def collect(root: Path | None = None) -> dict:
    """Doc moi ket qua da co. root cho phep kiem thu voi thu muc gia."""
    root = root or REPO
    hf = (_load(root / "external" / "hf_cape" / "eval_results.json")
          or _load(root / "data" / "external" / "hf_cape" / "eval_results.json"))
    tc = [
        _testcase_1(_load(root / "benchmark_results.json")
                    or _load(root / "data" / "benchmark_results.json")),
        _testcase_2(_load(root / "external" / "malwarebazaar" / "eval_results.json")
                    or _load(root / "data" / "external" / "malwarebazaar" / "eval_results.json")),
        _testcase_3(_load(root / "external" / "ember2024" / "eval_results.json")
                    or _load(root / "data" / "external" / "ember2024" / "eval_results.json")),
        _testcase_4(hf),
        _testcase_5(_load(root / "reports" / "fpr_results.json")
                    or _load(root / "data" / "reports" / "fpr_results.json")),
    ]
    models_dir = root / "models"
    return {
        "testcases": sorted(tc, key=lambda c: c["id"]),
        "signals": _signals(hf),
        "models": {"static": _model_meta(models_dir / "static_pe.joblib"),
                   "dynamic": _model_meta(models_dir / "dynamic_behaviour.joblib")},
        "config": {
            "ML": "BAT" if os.environ.get("AMP_ML_ENABLED") == "1" else "TAT",
            "Sandbox": os.environ.get("AMP_SANDBOX_BACKEND", "cape"),
            "CAPE": os.environ.get("AMP_CAPE_URL", "(chua dat AMP_CAPE_URL)"),
            "Nguong chan ML": os.environ.get("AMP_ML_BLOCK_THRESHOLD", "0.80"),
        },
    }


SIGNAL_LABELS = {
    "severity": "Co signature muc 3 (luat cu)",
    "malscore": "Diem CAPE >= 6,0",
    "family_c2": "CAPE goi ten ho ma doc / trich C2",
    "ml_dynamic": "ML dong, xac suat >= 0,80",
    "behaviour": "Tu 2 dau hieu hanh vi tro len",
}

CSS = """
:root{
  color-scheme: light;
  --ground:#f5f7f8; --panel:#ffffff; --sunk:#eef1f3;
  --line:#d8dee2; --line-soft:#e7ebee;
  --ink:#0e1519; --ink-dim:#55646e; --ink-faint:#7d8c96;
  --accent:#0d6e6b; --accent-soft:#d9eceb;
  --danger:#a3271d; --danger-soft:#f6e1de;
  --warn:#8a5a09; --ok:#1f6b3a; --ok-soft:#dcefe2;
  --sans:"Be Vietnam Pro", system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono:"IBM Plex Mono", ui-monospace, Menlo, monospace;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    color-scheme: dark;
    --ground:#0c1114; --panel:#141b20; --sunk:#101619;
    --line:#2a343a; --line-soft:#212a30;
    --ink:#e6ecef; --ink-dim:#9aa9b2; --ink-faint:#71818b;
    --accent:#4ec6bd; --accent-soft:#11302f;
    --danger:#e8766a; --danger-soft:#331916;
    --warn:#dba44a; --ok:#62c285; --ok-soft:#142c1d;
  }
}
:root[data-theme="dark"]{
  color-scheme: dark;
  --ground:#0c1114; --panel:#141b20; --sunk:#101619;
  --line:#2a343a; --line-soft:#212a30;
  --ink:#e6ecef; --ink-dim:#9aa9b2; --ink-faint:#71818b;
  --accent:#4ec6bd; --accent-soft:#11302f;
  --danger:#e8766a; --danger-soft:#331916;
  --warn:#dba44a; --ok:#62c285; --ok-soft:#142c1d;
}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--ground); color:var(--ink); font-family:var(--sans);
  font-size:15px; line-height:1.65; -webkit-font-smoothing:antialiased}
.wrap{max-width:1080px; margin:0 auto; padding-block:40px 72px;
  padding-left:20px; padding-right:20px}
.eyebrow{font-size:11.5px; letter-spacing:.14em; text-transform:uppercase;
  color:var(--ink-faint); font-weight:600; margin:0 0 10px}
h1{font-size:clamp(28px,5vw,40px); font-weight:800; letter-spacing:-.02em;
  margin:0 0 12px; text-wrap:balance; line-height:1.15}
.lede{font-size:17px; color:var(--ink-dim); max-width:62ch; margin:0 0 36px}
h2{font-size:13px; letter-spacing:.1em; text-transform:uppercase; font-weight:700;
  color:var(--ink-faint); margin:52px 0 16px; padding-bottom:10px;
  border-bottom:1px solid var(--line-soft)}
.kpis{display:grid; gap:1px; grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
  background:var(--line-soft); border:1px solid var(--line-soft);
  border-radius:12px; overflow:hidden}
.kpi{background:var(--panel); padding:22px 20px}
.kpi .n{font-family:var(--mono); font-size:34px; font-weight:600; letter-spacing:-.02em;
  font-variant-numeric:tabular-nums; line-height:1.1; display:block}
.kpi .k{font-size:13px; font-weight:600; margin:8px 0 3px}
.kpi .d{font-size:12.5px; color:var(--ink-dim); line-height:1.5}
.kpi.good .n{color:var(--ok)} .kpi.bad .n{color:var(--danger)} .kpi.mid .n{color:var(--warn)}
.flow{display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:0; padding:0}
.flow li{list-style:none; background:var(--panel); border:1px solid var(--line);
  border-radius:7px; padding:7px 12px; font-size:13.5px; display:flex; gap:7px; align-items:center}
.flow li .num{font-family:var(--mono); font-size:11px; color:var(--ink-faint)}
.flow .arrow{color:var(--ink-faint)}
.flow li.hit{border-color:var(--accent); background:var(--accent-soft)}
.tcs,.models{display:grid; gap:14px; grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.tc{background:var(--panel); border:1px solid var(--line); border-radius:11px;
  padding:18px 18px 16px; display:flex; flex-direction:column}
.tc.focus{border-color:var(--accent); box-shadow:0 0 0 1px var(--accent) inset}
.tc .top{display:flex; justify-content:space-between; align-items:baseline; gap:10px}
.tc .id{font-family:var(--mono); font-size:11.5px; color:var(--ink-faint); white-space:nowrap}
.tc h3{font-size:15.5px; font-weight:700; margin:2px 0 0; letter-spacing:-.01em; text-wrap:balance}
.tc .job{font-size:13px; color:var(--ink-dim); margin:4px 0 14px}
.pill{display:inline-block; font-size:11px; font-weight:600; padding:2px 9px;
  border-radius:999px; white-space:nowrap}
.pill.run{background:var(--ok-soft); color:var(--ok)}
.pill.idle{background:var(--sunk); color:var(--ink-faint)}
dl{margin:0; display:grid; grid-template-columns:1fr auto; gap:0 14px; font-size:13.5px}
dt{color:var(--ink-dim); padding:5px 0; border-top:1px solid var(--line-soft)}
dd{margin:0; padding:5px 0; border-top:1px solid var(--line-soft); text-align:right;
  font-family:var(--mono); font-variant-numeric:tabular-nums; font-size:13px}
dt:first-of-type, dd:first-of-type{border-top:0}
.tc .foot{font-size:12.5px; color:var(--ink-faint); margin-top:14px; padding-top:11px;
  border-top:1px solid var(--line-soft)}
.alarm{margin-top:14px; background:var(--danger-soft); border-left:3px solid var(--danger);
  border-radius:0 7px 7px 0; padding:11px 13px}
.alarm b{display:block; font-size:12px; color:var(--danger); margin-bottom:6px;
  letter-spacing:.03em; text-transform:uppercase}
.alarm .row{display:flex; justify-content:space-between; gap:10px; font-size:13px; padding:2px 0}
.alarm .row span:last-child{font-family:var(--mono); font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto; border:1px solid var(--line); border-radius:11px; background:var(--panel)}
table{border-collapse:collapse; width:100%; font-size:13.5px; min-width:440px}
th,td{padding:10px 16px; text-align:left; border-bottom:1px solid var(--line-soft)}
th{font-size:11.5px; letter-spacing:.07em; text-transform:uppercase; color:var(--ink-faint);
  font-weight:600; background:var(--sunk)}
td:not(:first-child){font-family:var(--mono); font-variant-numeric:tabular-nums; text-align:right}
tbody tr:last-child td{border-bottom:0}
.bar{display:inline-block; height:6px; border-radius:3px; background:var(--accent);
  vertical-align:middle; margin-right:8px; min-width:2px}
.bar.weak{background:var(--warn)}
.note{font-size:13px; color:var(--ink-dim); background:var(--panel); border:1px solid var(--line);
  border-left:3px solid var(--warn); border-radius:0 9px 9px 0; padding:13px 15px; margin:16px 0 0}
.steps{counter-reset:s; list-style:none; padding:0; margin:0; display:grid; gap:11px}
.steps li{counter-increment:s; background:var(--panel); border:1px solid var(--line);
  border-radius:10px; padding:15px 17px 15px 52px; position:relative}
.steps li::before{content:counter(s); position:absolute; left:16px; top:15px;
  width:23px; height:23px; border-radius:50%; background:var(--accent); color:var(--ground);
  font-family:var(--mono); font-size:12px; font-weight:600; display:grid; place-items:center}
.steps b{display:block; font-size:14.5px; margin-bottom:3px}
.steps p{margin:0; font-size:13.5px; color:var(--ink-dim)}
code{font-family:var(--mono); font-size:12.5px; background:var(--sunk);
  border:1px solid var(--line-soft); border-radius:5px; padding:1.5px 6px; color:var(--accent)}
pre{font-family:var(--mono); font-size:12.5px; background:var(--sunk); color:var(--ink);
  border:1px solid var(--line-soft); border-radius:8px; padding:11px 13px; margin:9px 0 0;
  overflow-x:auto; line-height:1.7}
footer{margin-top:56px; padding-top:18px; border-top:1px solid var(--line-soft);
  font-size:12.5px; color:var(--ink-faint)}
@media (max-width:520px){.kpi .n{font-size:29px}}
"""


def _kpis(data: dict) -> str:
    """Ba con so dan dau - lay tu ket qua that, thieu thi khong hien the do."""
    out = []
    tc = {c["id"]: c for c in data["testcases"]}
    five = tc[5]
    if five["status"] == "da chay":
        out.append(("good", five["metrics"].get("Phat hien (recall)", "—"),
                    "Phat hien ma doc", "tren bao cao CAPEv2 that"))
        out.append(("bad", five["metrics"].get("Chan nham (FPR)", "—"),
                    "Chan nham phan mem that",
                    f"{len(five.get('false_positives', []))} phan mem hop phap bi chan"))
    three = tc[3]
    if three["status"] == "da chay":
        out.append(("mid", three["metrics"].get("Recall tap challenge", "—"),
                    "Truoc ma doc ne tranh",
                    f"cung mo hinh dat {three['metrics'].get('Recall tap test', '—')} tren mau thuong"))
    if not out:
        return ""
    cells = "".join(
        f'<div class="kpi {cls}"><span class="n">{html.escape(n)}</span>'
        f'<div class="k">{html.escape(k)}</div><div class="d">{html.escape(d)}</div></div>'
        for cls, n, k, d in out)
    return f'<div class="kpis">{cells}</div>'


def _signal_table(sig: dict | None) -> str:
    if not sig:
        return ""
    total = sig["total"]
    top = max((r["hit"] for r in sig["rows"]), default=1) or 1
    rows = ""
    for r in sig["rows"]:
        width = max(2, round(r["hit"] / top * 72))
        weak = " weak" if r["alone"] else ""
        label = SIGNAL_LABELS.get(r["name"], r["name"])
        rows += (f'<tr><td>{html.escape(label)}</td>'
                 f'<td><span class="bar{weak}" style="width:{width}px"></span>'
                 f'{r["hit"]}/{total}</td><td>{r["alone"]}</td></tr>')
    return f"""<h2>Tin hieu nao that su bat duoc ma doc</h2>
<div class="scroll"><table>
<thead><tr><th>Tin hieu dung mot minh</th><th>Bat duoc</th><th>Chi rieng no bat</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<div class="note">Cot cuoi moi la cot dang doc: mot tin hieu bat duoc nhieu mau nhung khong mau nao
<em>chi</em> nho no thi khong dong gop gi them. Nguoc lai, tin hieu nao co so o cot nay thi chinh no
quyet dinh - va cung chinh no gay ra ty le chan nham.</div>"""


def render(data: dict) -> str:
    e = html.escape

    cards = []
    for c in data["testcases"]:
        rows = "".join(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>" for k, v in c["metrics"].items())
        alarm = ""
        fps = c.get("false_positives") or []
        if fps:
            lines = "".join(
                f'<div class="row"><span>{e(str(r.get("sample", "?")))}</span>'
                f'<span>malscore {e(str(r.get("malscore", "?")))}</span></div>'
                for r in sorted(fps, key=lambda r: -r.get("malscore", 0))[:6])
            alarm = f'<div class="alarm"><b>Phan mem lanh tinh bi chan oan</b>{lines}</div>'
        tag = "run" if c["status"] == "da chay" else "idle"
        focus = " focus" if c["id"] == 5 and c["status"] == "da chay" else ""
        cards.append(
            f'<article class="tc{focus}"><div class="top">'
            f'<span class="id">TESTCASE {c["id"]}</span>'
            f'<span class="pill {tag}">{e(c["status"])}</span></div>'
            f'<h3>{e(c["title"])}</h3><p class="job">{e(c["what"])}</p>'
            f'<dl>{rows or "<dt>chua co so lieu</dt><dd>—</dd>"}</dl>{alarm}'
            f'<p class="foot">{e(c.get("note", ""))}</p></article>')

    model_cards = []
    for key, title, sub in (("static", "Tang TINH", "PE header, cham truoc khi cho no"),
                            ("dynamic", "Tang DONG", "hanh vi, cham sau khi cho no")):
        meta = data["models"].get(key)
        if not meta:
            model_cards.append(f'<article class="tc"><div class="top">'
                               f'<span class="id">{e(title)}</span></div>'
                               f'<h3>{e(sub)}</h3><p class="job">chua huan luyen</p></article>')
            continue
        keep = (("model_type", "Thuat toan"), ("dataset_rows", "So mau"),
                ("n_features", "So dac trung"), ("accuracy", "Do chinh xac"),
                ("roc_auc", "ROC-AUC"), ("calibration", "Hieu chuan"))
        rows = "".join(
            f"<dt>{e(label)}</dt><dd>"
            f"{e(f'{meta[k]:.4f}' if isinstance(meta[k], float) else str(meta[k]))}</dd>"
            for k, label in keep if k in meta)
        model_cards.append(f'<article class="tc"><div class="top">'
                           f'<span class="id">{e(title)}</span></div>'
                           f'<h3>{e(sub)}</h3><dl>{rows}</dl></article>')

    cfg = "".join(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>" for k, v in data["config"].items())

    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bang trinh bay AMP</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;600;800&amp;family=IBM+Plex+Mono:wght@400;600&amp;display=swap">
<style>{CSS}</style></head><body>
<div class="wrap">

<p class="eyebrow">NT534 &middot; Nhom 10 &middot; Do an mon hoc</p>
<h1>Advanced Malware Protection</h1>
<p class="lede">Proxy MITM quet moi file nguoi dung tai ve: doc header file nen, hoi mat khau khi can,
cho no trong sandbox CAPEv2, roi cham diem bang luat hoac Machine Learning.
Moi con so duoi day doc tu ket qua that da chay, khong co so minh hoa.</p>

{_kpis(data)}

<h2>Luong xu ly mot file tai ve</h2>
<ul class="flow">
<li><span class="num">1</span>Proxy MITM</li><span class="arrow">&rarr;</span>
<li class="hit"><span class="num">2</span>Doc header, giai nen</li><span class="arrow">&rarr;</span>
<li><span class="num">3</span>Threat intel</li><span class="arrow">&rarr;</span>
<li><span class="num">4</span>ML tinh (PE)</li><span class="arrow">&rarr;</span>
<li class="hit"><span class="num">5</span>CAPEv2 cho no</li><span class="arrow">&rarr;</span>
<li><span class="num">6</span>ML dong + luat</li><span class="arrow">&rarr;</span>
<li><span class="num">7</span>Chan / Canh bao / Cho qua</li>
</ul>
<div class="note">Hai buoc to dam la phan cai tien so voi do an cu: xu ly file nen co mat khau,
va thay Cuckoo bang CAPEv2. Tang Machine Learning bat tat duoc bang <code>AMP_ML_ENABLED</code> &mdash;
tat thi toan he thong chay khong can scikit-learn.</div>

<h2>Cau hinh dang chay</h2>
<article class="tc"><dl>{cfg}</dl></article>

<h2>Nam testcase</h2>
<div class="tcs">{''.join(cards)}</div>

{_signal_table(data.get('signals'))}

<h2>Hai mo hinh Machine Learning</h2>
<div class="models">{''.join(model_cards)}</div>

<h2>Trinh tu demo</h2>
<ol class="steps">
<li><b>14 kich ban tu dong</b>
<p>Proxy chay that, khong can may CAPE. Moi kich ban in ra quyet dinh va ly do.</p>
<pre>make demo          # che do luat
make demo-ml       # che do Machine Learning</pre></li>

<li><b>Demo qua trinh duyet &mdash; nhin dung giao dien nguoi dung thay</b>
<p>Tro trinh duyet qua proxy <code>127.0.0.1:8080</code>, cai chung chi tai <code>mitm.it</code>,
roi tai mot file nen co mat khau. Trang hoi mat khau, trang chan va trang canh bao
deu la giao dien that cua he thong.</p>
<pre>make run</pre></li>

<li><b>Xem sandbox lam viec</b>
<p>Mo giao dien web CAPEv2, nop mot mau va xem bao cao: tien trinh, loi goi API,
anh man hinh, ket noi mang.</p></li>

<li><b>Chung minh bang so</b>
<p>Chay lai tung testcase de so lieu hien ra truoc mat nguoi xem.</p>
<pre>make tc3    # EMBER2024 - ma doc ne tranh
make tc4    # 150 bao cao CAPE that
make tc5    # ty le chan nham</pre></li>

<li><b>Diem nhan khi ket luan</b>
<p>He thong bat duoc toan bo ma doc nhung van chan nham phan mem hop phap.
Do la danh doi that cua mot proxy dat truoc nguoi dung, va la ly do tang
Machine Learning duoc tach ra de bat tat duoc.</p></li>
</ol>

<footer>Chay lai bang <code>make dashboard</code>. Bang nay chi doc ket qua co san:
testcase nao chua chay thi hien "chua chay" chu khong bia so.</footer>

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
