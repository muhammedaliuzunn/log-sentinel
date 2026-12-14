"""log-sentinel console server (Python standard library only).

Serves the web console from ./web and a live JSON report at /api/report. The report is rebuilt
whenever one of the watched files changes, so pointing --alerts at the alerts.json that
threat-hunter is writing gives a live view.

    python server.py                                   # sample data, http://127.0.0.1:8080
    python server.py --auth /var/log/auth.log --access /var/log/nginx/access.log \
                     --alerts /opt/threat-hunter/alerts.json --host 0.0.0.0 --token <secret>

Security: the server is read-only. Without --token anyone who can reach the port can read the
report, so keep the default 127.0.0.1 binding or set --token and put it behind a VPN / HTTPS proxy.
"""

from __future__ import annotations

import argparse
import hmac
import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from sentinel.report import build_report, load_sources

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "data" / "sample"


class ReportCache:
    def __init__(self, paths: list[Path | None], year: int | None):
        self.paths = paths
        self.year = year
        self._key = None
        self._body = b"{}"
        self._lock = threading.Lock()

    def _stamp(self):
        return tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) if p and p.exists() else None
                     for p in self.paths)

    def get(self) -> bytes:
        with self._lock:
            key = self._stamp()
            if key != self._key:
                report = build_report(*load_sources(*self.paths, year=self.year))
                self._body = json.dumps(report, default=str).encode("utf-8")
                self._key = key
            return self._body


def make_handler(cache: ReportCache, token: str | None):
    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(ROOT / "web"), **kw)

        def end_headers(self):
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
            super().end_headers()

        def do_GET(self):
            url = urlparse(self.path)
            if url.path == "/api/report":
                supplied = parse_qs(url.query).get("token", [""])[0] or self.headers.get("X-Token", "")
                if token and not hmac.compare_digest(supplied, token):
                    self.send_error(401, "token required")
                    return
                try:
                    body = cache.get()
                except Exception as exc:  # keep the console up and show the reason
                    body = json.dumps({"error": f"report failed: {exc}"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if url.path not in ("/", "/index.html", "/app.js", "/style.css"):
                self.send_error(404)
                return
            super().do_GET()

        def log_message(self, fmt, *args):  # quieter console
            if "/api/report" not in str(args[0] if args else ""):
                super().log_message(fmt, *args)

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description="log-sentinel web console")
    ap.add_argument("--auth", type=Path, default=SAMPLE / "auth.log")
    ap.add_argument("--access", type=Path, default=SAMPLE / "access.log")
    ap.add_argument("--alerts", type=Path, default=SAMPLE / "alerts.json", help="threat-hunter alerts.json")
    ap.add_argument("--year", type=int, default=None, help="year for auth.log lines (default: current)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--token", default=None, help="require ?token=... (open the console as /#token=...)")
    args = ap.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.token:
        print("WARNING: listening on a network interface without --token; anyone who can reach it can read the report.")

    cache = ReportCache([args.auth, args.access, args.alerts], args.year)
    cache.get()  # fail fast on bad input
    server = ThreadingHTTPServer((args.host, args.port), make_handler(cache, args.token))
    print(f"log-sentinel console on http://{args.host}:{args.port}/" + ("#token=<your token>" if args.token else ""))
    server.serve_forever()


if __name__ == "__main__":
    main()
