"""Addon mitmproxy - diem chan file tai ve cua he thong.

Thay the ``legacy/misp_mitmproxy.py``. Khac biet chinh:

* Khong giai nen bang mat khau phan cung ``infected`` nua: doc header, neu
  file nen co mat khau thi **tra ve trang hoi mat khau** (cai tien 2).
* Khong mo socket TCP thuan toi may Cuckoo nua: pipeline goi REST API CAPEv2.
* Moi loi deu duoc bat: addon hong thi nguoi dung mat mang, nen o day uu tien
  "fail closed" co kiem soat - bao loi ro rang thay vi de ngoai le bay len.

Chay:
    mitmdump -s src/amp/proxy/mitm_entry.py
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import parse_qs, urlparse

from amp.config import Settings
from amp.models import AnalysisResult, Decision
from amp.pipeline import AnalysisPipeline, build_pipeline
from amp.proxy import pages

logger = logging.getLogger("amp.proxy")

HANDLED_HEADER = "X-AMP-Handled"
UNLOCK_PATH = "/amp/unlock"
DOWNLOAD_PATH = "/amp/download"

DOWNLOAD_CONTENT_TYPES = (
    "application/octet-stream",
    "application/zip",
    "application/x-zip-compressed",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/x-rar-compressed",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
)

RISKY_EXTENSIONS = (
    ".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".zip", ".rar", ".7z", ".iso", ".img", ".lnk", ".hta", ".doc",
    ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".pdf",
)

#: Gioi han mac dinh; bi ghi de boi AMP_MAX_ARCHIVE_MB trong cau hinh.
DEFAULT_MAX_SCAN_BYTES = 100 * 1024 * 1024


def _filename_from(flow: Any) -> str:
    disposition = flow.response.headers.get("Content-Disposition", "")
    for part in disposition.split(";"):
        part = part.strip()
        if part.lower().startswith("filename="):
            return part.split("=", 1)[1].strip('"\' ')
    path = urlparse(flow.request.pretty_url).path
    return path.rsplit("/", 1)[-1] or "download.bin"


def looks_like_download(content_type: str, disposition: str, filename: str) -> bool:
    """Phan hoi nay co phai mot file tai ve can quet khong?"""
    if "attachment" in disposition.lower():
        return True
    base_type = content_type.split(";")[0].strip().lower()
    if base_type in DOWNLOAD_CONTENT_TYPES:
        return True
    return filename.lower().endswith(RISKY_EXTENSIONS)


class AmpAddon:
    """Gan pipeline phan tich vao vong doi request/response cua mitmproxy."""

    def __init__(
        self, settings: Settings | None = None, pipeline: AnalysisPipeline | None = None
    ) -> None:
        self._settings = settings or Settings.from_env()
        self._pipeline = pipeline or build_pipeline(self._settings)
        self._max_scan_bytes = (
            self._settings.archive.max_archive_mb * 1024 * 1024
        ) or DEFAULT_MAX_SCAN_BYTES
        self._warn_about_insecure_transport()
        logger.info(
            "AMP addon san sang (sandbox=%s, ML=%s)",
            self._settings.sandbox.backend,
            "BAT" if self._pipeline.ml_enabled else "TAT",
        )

    def _warn_about_insecure_transport(self) -> None:
        """Canh bao khi mat khau nguoi dung se di qua mang khong ma hoa."""
        sandbox = self._settings.sandbox
        url = sandbox.cape_url if sandbox.backend == "cape" else sandbox.cuckoo_url
        host = urlparse(url).hostname or ""
        if url.startswith("http://") and host not in {"127.0.0.1", "localhost", "::1"}:
            logger.warning(
                "CANH BAO: %s dung HTTP khong ma hoa toi %s. Mat khau giai nen "
                "cua nguoi dung se di qua mang o dang ro. Hay dung HTTPS.",
                sandbox.backend.upper(), host,
            )
        if self._settings.intel.misp_url.startswith("https://") and not self._settings.intel.misp_verify_cert:
            logger.warning(
                "CANH BAO: dang tat kiem tra chung chi TLS cua MISP "
                "(AMP_MISP_VERIFY_CERT=0) - de bi tan cong xen giua."
            )

    # ------------------------------------------------------------------ URLs
    @property
    def _base(self) -> str:
        return f"http://{self._settings.unlock_host}"

    def _unlock_url(self) -> str:
        return f"{self._base}{UNLOCK_PATH}"

    def _download_url(self, session_id: str) -> str:
        return f"{self._base}{DOWNLOAD_PATH}?session_id={session_id}"

    # -------------------------------------------------------------- mitmproxy
    def request(self, flow: Any) -> None:
        """Bat hai endpoint noi bo cua AMP truoc khi chung di ra Internet."""
        path = urlparse(flow.request.pretty_url).path
        if path == UNLOCK_PATH:
            self._handle_unlock(flow)
        elif path == DOWNLOAD_PATH:
            self._handle_download(flow)

    def response(self, flow: Any) -> None:
        """Quet moi file tai ve truoc khi tra cho trinh duyet."""
        if flow.response is None:
            return
        # Phan hoi do chinh addon sinh ra (trang canh bao, file tra lai sau khi
        # mo khoa) khong duoc quet lai - neu khong se lap vo tan.
        if flow.response.headers.get(HANDLED_HEADER):
            return
        filename = _filename_from(flow)
        if not looks_like_download(
            flow.response.headers.get("Content-Type", ""),
            flow.response.headers.get("Content-Disposition", ""),
            filename,
        ):
            return

        content = flow.response.content or b""
        if not content:
            return
        if len(content) > self._max_scan_bytes:
            # KHONG duoc cho di tiep: de nguyen phan hoi o day nghia la file
            # khong he duoc quet, va ke tan cong chi can don file cho vuot
            # nguong la di lot. Xep vao nhom "unscannable" nhu cac Secure Web
            # Gateway thuong mai.
            logger.warning(
                "AMP: %s (%d byte) vuot gioi han quet %d byte - xep vao unscannable",
                filename, len(content), self._max_scan_bytes,
            )
            self._respond(flow, 200, pages.oversize_page(filename, self._max_scan_bytes))
            return

        try:
            result = self._pipeline.analyse_download(
                content, filename=filename, url=flow.request.pretty_url
            )
        except Exception:  # khong de addon lam sap mitmproxy
            # Chi tiet loi ghi vao log phia may chu; nguoi dung chi thay thong
            # bao chung de khong lo duong dan / noi that thu vien.
            logger.exception("Loi khi phan tich %s", filename)
            self._respond(
                flow, 502,
                pages.error_page(
                    "He thong khong kiem tra duoc file nay nen da tu choi tai ve. "
                    "Vui long bao quan tri vien."
                ),
            )
            return

        logger.info("AMP: %s -> %s (%s)", filename, result.decision.value, result.summary)
        self._apply(flow, result, content, filename)

    # ---------------------------------------------------------------- internal
    def _apply(
        self, flow: Any, result: AnalysisResult, content: bytes, filename: str
    ) -> None:
        if result.decision is Decision.ALLOW:
            return  # de phan hoi goc di tiep

        if result.decision is Decision.WARN:
            held = self._pipeline.quarantine.hold(
                content, filename=filename, url=flow.request.pretty_url
            )
            status, body = 200, pages.warning_page(result, self._download_url(held.session_id))
            self._respond(flow, status, body, self._verdict_headers(result))
            return

        status, body = pages.page_for(
            result,
            action_url=self._unlock_url(),
            continue_url=self._base,
        )
        self._respond(flow, status, body, self._verdict_headers(result))

    def _handle_unlock(self, flow: Any) -> None:
        form = dict(getattr(flow.request, "urlencoded_form", {}) or {})
        session_id = str(form.get("session_id", ""))
        password = str(form.get("password", ""))
        if not session_id:
            self._respond(flow, 400, pages.error_page("Thieu ma phien."))
            return

        result = self._pipeline.resume_with_password(session_id, password, release=False)

        if result.decision is Decision.ALLOW:
            self._serve_held_file(flow, session_id, result)
            return
        if result.decision is Decision.WARN:
            self._respond(
                flow, 200, pages.warning_page(result, self._download_url(session_id)),
                self._verdict_headers(result),
            )
            return
        if result.decision is Decision.NEED_PASSWORD:
            held = self._pipeline.quarantine.get(session_id)
            name = held.filename if held else "file nen"
            self._respond(
                flow, 200,
                pages.password_prompt_page(name, session_id, self._unlock_url(), result.summary),
            )
            return

        self._pipeline.quarantine.release(session_id)
        status, body = pages.page_for(
            result, action_url=self._unlock_url(), continue_url=self._base
        )
        self._respond(flow, status, body)

    def _handle_download(self, flow: Any) -> None:
        query = parse_qs(urlparse(flow.request.pretty_url).query)
        session_id = (query.get("session_id") or [""])[0]
        self._serve_held_file(flow, session_id, None)

    def _serve_held_file(
        self, flow: Any, session_id: str, result: AnalysisResult | None
    ) -> None:
        held = self._pipeline.quarantine.get(session_id)
        if held is None:
            self._respond(
                flow, 410, pages.error_page("Phien da het han. Hay tai lai file tu dau.")
            )
            return
        try:
            # Dung "with" chu khong phai open(...).read(): CPython dong file
            # nho dem tham chieu, nhung do la chi tiet cai dat, khong phai
            # bao dam cua ngon ngu.
            with open(held.path, "rb") as handle:
                payload = handle.read()
        except OSError:
            self._respond(flow, 410, pages.error_page("Khong doc duoc file da luu."))
            return
        self._pipeline.quarantine.release(session_id)
        self._respond(
            flow, 200, payload,
            {
                "Content-Type": "application/octet-stream",
                "Content-Disposition": f'attachment; filename="{held.filename}"',
                "X-AMP-Verdict": (result.decision.value if result else "warn"),
            },
        )

    @staticmethod
    def _verdict_headers(result: AnalysisResult) -> dict:
        """Noi ro TANG NAO da ra quyet dinh, de ben ngoai doi chieu duoc.

        Nhin vao HTML thi khong the biet threat intel hay sandbox hay ML da
        chan - ma do dung la thu can phan biet khi do do ben truoc mau da
        doi ma bam.
        """
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "X-AMP-Verdict": result.decision.value,
        }
        if result.deciding_stage is not None:
            headers["X-AMP-Stage"] = result.deciding_stage.value
        return headers

    @staticmethod
    def _respond(flow: Any, status: int, body: bytes, headers: dict | None = None) -> None:
        from mitmproxy import http

        final = dict(headers or {"Content-Type": "text/html; charset=utf-8"})
        final[HANDLED_HEADER] = "1"
        flow.response = http.Response.make(status, body, final)

