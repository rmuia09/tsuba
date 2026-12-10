from tsuba.context import ScanContext
from tsuba.fetch import FetchResult, normalize_target
from tsuba.checks import leaks, permissions, trackers, transport


def page(url="https://shop.example/", body="", headers=None):
    return FetchResult(url, 200, headers or {}, body.encode(), url, [])


def ctx_for(body, url="https://shop.example/", headers=None):
    return ScanContext(base_url=url, page=page(url, body, headers))


def test_tracker_detection():
    body = """
    <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
    <img src="https://sync.hotjar.com/pixel">
    <script>fetch("//cdn.oursite.example/local.js")</script>
    """
    ctx = ctx_for(body)
    _, findings = trackers.run(ctx)
    ids = {f.check_id for f in findings}
    assert "TP-TRACKERS" in ids
    hit = next(f for f in findings if f.check_id == "TP-TRACKERS")
    assert any("googletagmanager.com" in e for e in hit.evidence)
    assert any("hotjar.com" in e for e in hit.evidence)
    assert not any("cdn.oursite.example" in e for e in hit.evidence)


def test_clean_page_has_no_tracker_finding():
    body = '<img src="/logo.png"><a href="/about">about</a>'
    _, findings = trackers.run(ctx_for(body))
    assert not any(f.check_id == "TP-TRACKERS" for f in findings)


def test_sensitive_params_flagged():
    body = """
    <a href="https://api.example/reset?token=abc123&user=42">reset</a>
    <a href="https://api.example/profile?email=jane@example.com">profile</a>
    """
    _, findings = leaks.run(ctx_for(body))
    ids = {f.check_id for f in findings}
    assert "LE-SECRET-PARAM" in ids
    assert "LE-PII-PARAM" in ids
    assert "LE-EMAIL-IN-URL" in ids
    email = next(f for f in findings if f.check_id == "LE-EMAIL-IN-URL")
    assert any("jane@example.com" in e for e in email.evidence)


def test_benign_params_not_flagged():
    body = '<a href="https://api.example/items?page=2&sort=price">items</a>'
    _, findings = leaks.run(ctx_for(body))
    assert not any(f.check_id.startswith("LE-") and f.check_id != "LE-CLEAN"
                   for f in findings)


def test_mixed_content_flagged(monkeypatch):
    body = '<img src="http://shop.example/logo.png"><script src="http://cdn.example/x.js"></script>'
    monkeypatch.setattr(transport.fetch, "fetch",
                        lambda url, timeout=15, follow_redirects=True: page(url))
    _, findings = transport.run(ctx_for(body, headers={}))
    ids = {f.check_id for f in findings}
    assert "TR-MIXED" in ids
    assert "TR-HTTPS-REDIRECT" in ids  # fake fetch stays on http
    assert "TR-HSTS" in ids            # no HSTS header supplied


def test_https_redirect_and_hsts_pass(monkeypatch):
    body = '<img src="https://shop.example/logo.png">'

    def fake_fetch(url, timeout=15, follow_redirects=True):
        # http:// request redirects to https://
        result = page(url)
        result.final_url = url.replace("http://", "https://")
        return result

    monkeypatch.setattr(transport.fetch, "fetch", fake_fetch)
    _, findings = transport.run(ctx_for(body, headers={"Strict-Transport-Security": "max-age=31536000"}))
    assert not any(f.check_id.startswith("TR-") and f.check_id != "TR-CLEAN"
                   for f in findings)


def test_permissions_policy_checks():
    body = '<iframe src="https://widgets.other.example/embed"></iframe>'
    _, findings = permissions.run(ctx_for(body, headers={}))
    ids = {f.check_id for f in findings}
    assert "PM-POLICY-MISSING" in ids
    assert "PM-THIRD-PARTY-FRAMES" in ids

    _, findings2 = permissions.run(ctx_for(body, headers={
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), bluetooth=(), serial=()"
    }))
    assert not any(f.check_id == "PM-POLICY-MISSING" for f in findings2)
    assert not any(f.check_id == "PM-POLICY-PARTIAL" for f in findings2)


def test_normalize_target():
    assert normalize_target("example.com") == "https://example.com"
    assert normalize_target("http://example.com") == "http://example.com"
