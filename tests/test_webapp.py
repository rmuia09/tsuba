"""The local web dashboard: page, scan API, and APK upload API."""

import json
import threading
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer

import pytest

from tsuba.web import _Handler
from tests.axml import simple_manifest


@pytest.fixture(scope="module")
def base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _get(url):
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.status, resp.read()


def test_index_page_served(base):
    status, body = _get(base + "/")
    assert status == 200
    html = body.decode()
    assert "Tsuba" in html and "api/scan" in html


def test_logo_served(base):
    status, body = _get(base + "/assets/logo.svg")
    assert status == 200
    assert b"<svg" in body


def test_demo_page_served(base):
    status, body = _get(base + "/demo/")
    assert status == 200
    assert "googletagmanager.com" in body.decode()


def test_scan_api_returns_json(base):
    status, body = _get(base + "/api/scan?target=" + base + "/demo/")
    payload = json.loads(body)
    assert status == 200
    assert payload["target_type"] == "web"
    ids = {f["id"] for f in payload["findings"]}
    assert "TP-TRACKERS" in ids
    assert payload["summary"]["medium"] >= 1


def test_scan_api_requires_target(base):
    with pytest.raises(urllib.error.HTTPError) as err:
        _get(base + "/api/scan")
    assert err.value.code == 400


def test_apk_upload_scan(base, tmp_path):
    apk_path = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", simple_manifest())
    data = apk_path.read_bytes()
    req = urllib.request.Request(
        base + "/api/scan?name=demo.apk", data=data, method="POST",
        headers={"X-Filename": "demo.apk", "Content-Type": "application/octet-stream"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read())
    assert payload["target_type"] == "android"
    ids = {f["id"] for f in payload["findings"]}
    assert "PK-DANGEROUS" in ids
    assert "PK-INVENTORY" in ids


def test_apk_upload_rejects_non_apk(base):
    req = urllib.request.Request(
        base + "/api/scan?name=notes.txt", data=b"hello", method="POST",
        headers={"X-Filename": "notes.txt"},
    )
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(req, timeout=30)
    assert err.value.code == 400