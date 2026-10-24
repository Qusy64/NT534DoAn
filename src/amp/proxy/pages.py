"""Cac trang HTML proxy tra ve cho trinh duyet.

Moi gia tri dong deu di qua ``html.escape``: ten file va URL la du lieu do
may chu ben ngoai dat, neu chen thang vao HTML thi chinh trang canh bao cua
ta tro thanh lo hong XSS.
"""

from __future__ import annotations

import html
from typing import Iterable

from amp.models import AnalysisResult, Decision

_STYLE = """
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center;
         justify-content:center; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
         background:#0f172a; color:#e2e8f0; padding:24px; }
  .card { width:100%; max-width:560px; background:#1e293b; border-radius:14px;
          padding:28px 30px; box-shadow:0 18px 44px rgba(0,0,0,.45);
          border-top:5px solid var(--accent); }
  h1 { font-size:1.25rem; margin:0 0 6px; }
  .sub { color:#94a3b8; font-size:.9rem; margin:0 0 18px; }
  .file { background:#0f172a; border-radius:8px; padding:10px 12px; font-family:ui-monospace,
          SFMono-Regular, Menlo, monospace; font-size:.85rem; word-break:break-all; margin-bottom:18px; }
  label { display:block; font-size:.85rem; margin-bottom:6px; color:#cbd5e1; }
  input[type=password] { width:100%; padding:11px 12px; border-radius:8px; border:1px solid #334155;
          background:#0f172a; color:#e2e8f0; font-size:1rem; }
  button { margin-top:16px; width:100%; padding:11px; border:0; border-radius:8px;
           background:var(--accent); color:#0f172a; font-weight:650; font-size:.95rem; cursor:pointer; }
  ul { margin:14px 0 0; padding-left:20px; color:#cbd5e1; font-size:.88rem; line-height:1.6; }
  .foot { margin-top:20px; font-size:.75rem; color:#64748b; text-align:center; }
  .err { background:#7f1d1d; color:#fecaca; padding:9px 12px; border-radius:8px;
         font-size:.85rem; margin-bottom:14px; }
"""


def _page(accent: str, title: str, body: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title><style>:root{{--accent:{accent};}}{_STYLE}</style></head>
<body><div class="card">{body}
<p class="foot">AMP Gateway &middot; NT534 &middot; Advanced Malware Protection</p>
</div></body></html>""".encode("utf-8")


def _reason_list(reasons: Iterable[str]) -> str:
    items = "".join(f"<li>{html.escape(reason)}</li>" for reason in reasons if reason)
    return f"<ul>{items}</ul>" if items else ""


def password_prompt_page(
    filename: str,
    session_id: str,
    action_url: str,
    error: str | None = None,
) -> bytes:
    """Trang yeu cau nguoi dung nhap mat khau giai nen."""
    error_block = f'<div class="err">{html.escape(error)}</div>' if error else ""
    body = f"""
  <h1>&#128274; File nen nay co mat khau</h1>
  <p class="sub">He thong khong the quet ben trong neu chua giai nen. Neu ban biet mat khau,
     nhap vao day de he thong kiem tra truoc khi cho tai ve.</p>
  <div class="file">{html.escape(filename)}</div>
  {error_block}
  <form method="POST" action="{html.escape(action_url)}">
    <input type="hidden" name="session_id" value="{html.escape(session_id)}">
    <label for="pw">Mat khau giai nen</label>
    <input id="pw" type="password" name="password" autofocus autocomplete="off" required>
    <button type="submit">Giai nen va quet</button>
  </form>"""
    return _page("#38bdf8", "Can mat khau de quet file", body)


def blocked_page(result: AnalysisResult) -> bytes:
    name = result.artifact.filename if result.artifact else "file"
    body = f"""
  <h1>&#9940; File bi chan</h1>
  <p class="sub">{html.escape(result.summary)}</p>
  <div class="file">{html.escape(name)}</div>
  {_reason_list(result.reason_lines())}"""
    return _page("#ef4444", "File bi chan", body)


def warning_page(result: AnalysisResult, continue_url: str) -> bytes:
    name = result.artifact.filename if result.artifact else "file"
    body = f"""
  <h1>&#9888;&#65039; File dang ngo</h1>
  <p class="sub">{html.escape(result.summary)}</p>
  <div class="file">{html.escape(name)}</div>
  {_reason_list(result.reason_lines())}
  <form method="GET" action="{html.escape(continue_url)}">
    <button type="submit">Toi hieu rui ro, van tai ve</button>
  </form>"""
    return _page("#f59e0b", "Canh bao", body)


def clean_page(result: AnalysisResult, download_url: str) -> bytes:
    name = result.artifact.filename if result.artifact else "file"
    body = f"""
  <h1>&#9989; File an toan</h1>
  <p class="sub">{html.escape(result.summary)}</p>
  <div class="file">{html.escape(name)}</div>
  {_reason_list(result.reason_lines())}
  <form method="GET" action="{html.escape(download_url)}">
    <button type="submit">Tai file ve may</button>
  </form>"""
    return _page("#22c55e", "File an toan", body)


def oversize_page(filename: str, limit_bytes: int) -> bytes:
    """File lon hon nguong quet -> khong khang dinh duoc la an toan."""
    body = f"""
  <h1>&#9888;&#65039; File qua lon de quet</h1>
  <p class="sub">File nay vuot nguong {limit_bytes // (1024 * 1024)} MB ma he thong
     co the phan tich, nen khong the khang dinh la an toan. Lien he quan tri vien
     neu ban can tai file nay.</p>
  <div class="file">{html.escape(filename)}</div>"""
    return _page("#f59e0b", "File qua lon de quet", body)


def error_page(message: str) -> bytes:
    body = f"""
  <h1>&#128683; Khong xu ly duoc</h1>
  <p class="sub">{html.escape(message)}</p>"""
    return _page("#64748b", "Loi", body)


def page_for(result: AnalysisResult, *, action_url: str, continue_url: str) -> tuple[int, bytes]:
    """Chon trang va ma HTTP tuong ung voi ket luan."""
    if result.decision is Decision.NEED_PASSWORD:
        filename = result.artifact.filename if result.artifact else "file nen"
        error = result.summary if "khong dung" in result.summary.lower() else None
        return 200, password_prompt_page(filename, result.session_id or "", action_url, error)
    if result.decision is Decision.BLOCK:
        return 403, blocked_page(result)
    if result.decision is Decision.WARN:
        return 200, warning_page(result, continue_url)
    if result.decision is Decision.ERROR:
        return 400, error_page(result.summary)
    return 200, clean_page(result, continue_url)
