"""Transport security: HTTPS enforcement, HSTS, and mixed content."""

import re
import urllib.parse

from .. import fetch
from ..model import CheckOutcome, Finding

CHECK_ID = "TR"
NAME = "Transport security"

_MIXED_ATTR = re.compile(
    r"""(?:src|href|action)\s*=\s*["'](http://[^"'\s>]+)["']""", re.IGNORECASE
)


def run(ctx):
    """Returns (outcomes, findings) for the fetched HTTPS page."""
    findings = []
    base = ctx.base_url

    # 1. Does the http:// variant redirect to https?
    http_url = urllib.parse.urlunparse(urllib.parse.urlparse(base)._replace(scheme="http"))
    try:
        http_page = fetch.fetch(http_url, timeout=ctx.timeout)
    except ConnectionError as e:
        findings.append(Finding(
            "TR-HTTP-UP", "Could not test the plain-HTTP fallback", "info",
            f"Failed to fetch the http:// variant: {e}",
            [], "Verify manually that http:// requests are redirected to HTTPS.",
        ))
        http_page = None

    if http_page is not None:
        final = http_page.final_url or http_url
        if urllib.parse.urlparse(final).scheme == "https":
            pass  # redirected to HTTPS
        else:
            findings.append(Finding(
                "TR-HTTPS-REDIRECT", "Plain HTTP is not redirected to HTTPS", "high",
                f"Requests to {http_url} stay on unencrypted HTTP "
                f"(ended at {final}). Anyone on the same network can read and "
                "modify the traffic.",
                [f"http:// -> {final}"],
                "Redirect all HTTP traffic to HTTPS with a permanent redirect.",
            ))

    # 2. HSTS on the HTTPS response
    if not ctx.page.headers.get("Strict-Transport-Security", ""):
        findings.append(Finding(
            "TR-HSTS", "No Strict-Transport-Security header", "medium",
            "The site does not tell browsers to refuse future plain-HTTP "
            "connections, so an early request can still be downgraded.",
            [], 'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains".',
        ))

    # 3. Mixed content: http:// resources referenced by the HTTPS page
    seen, mixed = set(), []
    for match in _MIXED_ATTR.finditer(ctx.page.text):
        url = match.group(1).strip()
        if url not in seen:
            seen.add(url)
            mixed.append(url)
    if mixed:
        findings.append(Finding(
            "TR-MIXED", "Page loads resources over unencrypted HTTP", "high",
            f"{len(mixed)} resource(s) are fetched over http:// from an HTTPS "
            "page; their contents can be read or replaced in transit.",
            mixed[:10],
            "Load every script, style, image, and form action over HTTPS.",
        ))

    status = "fail" if findings else "pass"
    return [CheckOutcome(CHECK_ID, NAME, status)], findings