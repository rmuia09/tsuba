"""End-to-end scan against a local HTTP server, plus CLI and reporting."""

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tsuba import reporting, scanner

LEAKY_PAGE = """
<html><body>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-DEMO"></script>
  <img src="http://shop.example/pixel.gif">
  <a href="https://api.shop.example/profile?email=jane@example.com">profile</a>
  <iframe src="https://widgets.other.example/embed"></iframe>
</body></html>
"""

CLEAN_PAGE = """
<html><body>
  <img src="/logo.png"><a href="/about">about</a>
</body></html>
"""


class _Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        body = LEAKY_PAGE if self.path == "/" else CLEAN_PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


def test_scan_of_leaky_page_finds_everything(server_url):
    result = scanner.scan(server_url)
    ids = {f.check_id for f in result.findings}
    assert result.target_type == "web"
    assert "TP-TRACKERS" in ids
    assert "LE-EMAIL-IN-URL" in ids
    assert "TR-MIXED" in ids
    assert "TR-HTTPS-REDIRECT" in ids
    assert "PM-THIRD-PARTY-FRAMES" in ids
    assert result.summary()["high"] >= 2


def test_scan_of_clean_page_reports_no_trackers(server_url):
    result = scanner.scan(server_url + "clean")
    assert not any(f.check_id == "TP-TRACKERS" for f in result.findings)
    assert not any(f.check_id == "LE-EMAIL-IN-URL" for f in result.findings)
    assert result.summary()["high"] >= 1  # plain HTTP demo site is still flagged


def test_unreachable_target_is_reported_not_crashed():
    result = scanner.scan("http://127.0.0.1:9/")  # nothing listens on port 9
    statuses = {c.status for c in result.checks_run}
    assert "error" in statuses


def test_reporting_formats(server_url):
    result = scanner.scan(server_url)
    md = reporting.to_markdown(result)
    payload = json.loads(reporting.to_json(result))
    assert "# Tsuba privacy report" in md
    assert payload["tool"] == "tsuba"
    assert payload["summary"]["high"] == result.summary()["high"]
    assert all(f["id"] and f["severity"] for f in payload["findings"])
    assert reporting.render(result, "text").startswith("Tsuba report")


def test_cli_scan_exit_code(server_url, tmp_path):
    out = tmp_path / "report.md"
    proc = subprocess.run(
        [sys.executable, "-m", "tsuba", "scan", server_url, "--format", "md",
         "--out", str(out)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 1  # high findings exist -> --fail-on high triggers
    text = out.read_text()
    assert "Tsuba privacy report" in text