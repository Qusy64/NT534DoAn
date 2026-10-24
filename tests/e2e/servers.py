"""Hai may chu HTTP that dung cho kiem thu dau-cuoi.

* ``OriginServer``  - dong vai web server ma nan nhan tai file ve.
* ``FakeCapeServer`` - noi dung **dung REST API cua CAPEv2** (``/apiv2/...``),
  tra ve bao cao that cua do an (mau trojan) hoac bao cao sach tuy theo noi
  dung file duoc nop len. Nho vay ta kiem tra duoc ca duong goi API that chu
  khong chi mock trong bo nho.
"""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MALWARE_MARKER = b"NT534-MALWARE-MARKER"

CLEAN_REPORT = {
    "info": {"id": 0, "score": 0.3},
    "malscore": 0.3,
    "signatures": [{"name": "pe_features", "description": "Doc thong tin PE", "severity": 1}],
    "ttps": [],
    "network": {"dns": [], "http": [], "tcp": [], "udp": [], "hosts": []},
    # Co loi goi API that (lay tu profile mot ung dung binh thuong) de tang
    # ML dong co du lieu ma cham diem - bao cao rong se bi tu choi cham.
    "behavior": {
        "summary": {},
        "processes": [],
        "apistats": {
            "1234": {
                "NtQueryValueKey": 48, "NtOpenKey": 31, "NtClose": 120,
                "LdrGetProcedureAddress": 64, "NtCreateFile": 12,
                "NtReadFile": 18, "RegCloseKey": 22, "GetSystemMetrics": 6,
                "LdrLoadDll": 14, "NtQueryAttributesFile": 9,
            }
        },
    },
}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, timeout: float = 25.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Cong {port} khong mo sau {timeout}s")


class _ThreadedServer:
    def __init__(self, handler_cls) -> None:
        self.port = free_port()
        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), handler_cls)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> "_ThreadedServer":
        self._thread.start()
        wait_for_port(self.port)
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    _scheme = "http"

    @property
    def url(self) -> str:
        return f"{self._scheme}://127.0.0.1:{self.port}"


def make_origin_server(files: dict[str, tuple[bytes, str]]) -> _ThreadedServer:
    """``files``: duong dan -> (noi dung, content-type)."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # im lang trong test
            pass

        def do_GET(self):  # noqa: N802
            entry = files.get(self.path)
            if entry is None:
                self.send_error(404)
                return
            body, content_type = entry
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Disposition", f'attachment; filename="{self.path.lstrip("/")}"'
            )
            self.end_headers()
            self.wfile.write(body)

    return _ThreadedServer(Handler)


def make_tls_origin_server(
    files: dict[str, tuple[bytes, str]], workdir: Path
) -> tuple["_ThreadedServer", Path]:
    """Nhu ``make_origin_server`` nhung chay HTTPS voi chung chi tu ky.

    Dung de kiem thu che do thuc te: mitmproxy phai boc lop TLS ra moi quet
    duoc file. Tra ve (server, duong dan chung chi CA cua server).
    """
    import ssl

    cert = workdir / "origin-cert.pem"
    key = workdir / "origin-key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "2",
            "-subj", "/CN=origin.test",
            "-addext", "subjectAltName=DNS:origin.test,IP:127.0.0.1",
        ],
        check=True, capture_output=True,
    )
    server = make_origin_server(files)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server._server.socket = context.wrap_socket(server._server.socket, server_side=True)
    server._scheme = "https"
    return server, cert


def make_virustotal_server(known_bad: set[str]) -> _ThreadedServer:
    """VirusTotal gia lap: tra ve so engine bao doc hai theo SHA256."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            digest = self.path.rstrip("/").rsplit("/", 1)[-1]
            if digest not in known_bad:
                self.send_error(404)
                return
            body = json.dumps({
                "data": {"attributes": {"last_analysis_stats": {
                    "malicious": 48, "suspicious": 2, "undetected": 12, "harmless": 0,
                }}}
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return _ThreadedServer(Handler)


def make_slow_cape_server(state: dict, pending_rounds: int = 2) -> _ThreadedServer:
    """CAPEv2 gia lap tra ve pending/running vai lan truoc khi bao reported.

    Dung de kiem thu vong lap cho cua client - nhanh ma CAPE "tra loi ngay"
    khong bao gio cham toi.
    """
    state.setdefault("status_calls", 0)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, payload, status=200):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)
            self._json({"error": False, "data": {"task_ids": [1]}})

        def do_GET(self):  # noqa: N802
            if self.path.startswith("/apiv2/tasks/status/"):
                state["status_calls"] += 1
                phase = ("pending", "running")[min(state["status_calls"], 2) - 1] \
                    if state["status_calls"] <= pending_rounds else "reported"
                self._json({"error": False, "data": phase})
                return
            if self.path.startswith("/apiv2/tasks/get/report/"):
                self._json(CLEAN_REPORT)
                return
            self.send_error(404)

    return _ThreadedServer(Handler)


def make_cape_server(state: dict) -> _ThreadedServer:
    """CAPEv2 gia lap. ``state`` duoc dien nhat ky de test kiem tra lai."""
    state.setdefault("submissions", [])
    state.setdefault("tasks", {})

    trojan_report = json.loads((FIXTURES / "cuckoo_report_trojan.json").read_text())
    trojan_report = {
        **trojan_report,
        "malscore": 9.6,
        "detections": [{"family": "Trojan.Win32.Stealer"}],
        "ttps": [{"ttp": "T1055"}, {"ttp": "T1547.001"}],
        "CAPE": {"configs": [{"Stealer": {"C2": ["185.11.61.125:28978"]}}]},
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, payload, status=200):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            if not self.path.startswith("/apiv2/tasks/create/file/"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            task_id = len(state["tasks"]) + 1
            state["tasks"][task_id] = MALWARE_MARKER in body
            state["submissions"].append(
                {
                    "task_id": task_id,
                    "authorization": self.headers.get("Authorization", ""),
                    "has_password_option": b"password=" in body,
                    "body_size": len(body),
                }
            )
            self._json({"error": False, "data": {"task_ids": [task_id]}})

        def do_GET(self):  # noqa: N802
            if self.path.startswith("/apiv2/tasks/status/"):
                self._json({"error": False, "data": "reported"})
                return
            if self.path.startswith("/apiv2/tasks/get/report/"):
                task_id = int(self.path.split("/report/")[1].split("/")[0])
                malicious = state["tasks"].get(task_id, False)
                self._json(trojan_report if malicious else CLEAN_REPORT)
                return
            self.send_error(404)

    return _ThreadedServer(Handler)
