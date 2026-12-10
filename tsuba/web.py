"""Local web dashboard: `tsuba web` serves a browser UI over the scanner.

Binds to 127.0.0.1 by default. This tool is meant for local use on apps you
own or have permission to test; do not expose it to a network.
"""

import json
import tempfile
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, reporting, scanner
from . import fetch

MAX_UPLOAD = 200 * 1024 * 1024  # 200 MB


def _template(name: str) -> bytes:
    import importlib.resources
    ref = importlib.resources.files("tsuba").joinpath(f"templates/{name}")
    return ref.read_bytes()


class _Handler(BaseHTTPRequestHandler):
    server_version = f"tsuba/{__version__}"

    def log_message(self, fmt, *args):  # quieter default logging
        print(f"[tsuba web] {fmt % args}")

    def _send(self, code: int, body: bytes, ctype: str, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, _template("index.html"), "text/html; charset=utf-8")
            return
        if parsed.path in ("/assets/logo.svg", "/logo.svg"):
            self._send(200, _template("logo.svg"), "image/svg+xml")
            return
        if parsed.path == "/demo/":
            self._send(200, _template("demo.html"), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/scan":
            params = urllib.parse.parse_qs(parsed.query)
            target = (params.get("target") or [""])[0].strip()
            fmt = (params.get("format") or ["json"])[0]
            if not target:
                self._send(400, b'{"error":"missing target"}', "application/json")
                return
            if not target.lower().startswith(("http://", "https://")):
                target = fetch.normalize_target(target)
            try:
                result = scanner.scan(target)
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}).encode(), "application/json")
                return
            if fmt == "md":
                md = reporting.to_markdown(result)
                name = urllib.parse.quote(f"tsuba-report.md")
                self._send(200, md.encode(), "text/markdown; charset=utf-8",
                           {"Content-Disposition": f'attachment; filename="{name}"'})
                return
            self._send(200, reporting.to_json(result).encode(), "application/json")
            return
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/scan":
            self._send(404, b"not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_UPLOAD:
            self._send(413, b'{"error":"file too large"}', "application/json")
            return
        ctype = self.headers.get("Content-Type", "")
        try:
            if "application/json" in ctype:
                payload = json.loads(self.rfile.read(length) or b"{}")
                target = (payload.get("target") or "").strip()
                if not target:
                    self._send(400, b'{"error":"missing target"}', "application/json")
                    return
                result = scanner.scan(target)
            else:
                # Raw APK upload; the browser sends the filename in X-Filename.
                name = self.headers.get("X-Filename", "upload.apk")
                if not name.lower().endswith((".apk", ".aab")):
                    self._send(400, b'{"error":"upload an .apk or .aab file"}',
                               "application/json")
                    return
                with tempfile.NamedTemporaryFile(suffix=name[-4:], delete=False) as tmp:
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        tmp.write(chunk)
                        remaining -= len(chunk)
                    path = tmp.name
                try:
                    result = scanner.scan(path)
                finally:
                    import os
                    os.unlink(path)
            self._send(200, reporting.to_json(result).encode(), "application/json")
        except Exception as e:
            self._send(500, json.dumps({"error": str(e)}).encode(), "application/json")


def serve(host: str = "127.0.0.1", port: int = 8731):
    server = ThreadingHTTPServer((host, port), _Handler)
    url = f"http://{host}:{port}"
    print(f"\n  🛡️  Tsuba dashboard running at {url}\n"
          f"     Local only by default. Only scan apps you own or may test.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")
    finally:
        server.server_close()