"""Sensitive data appearing in URLs the page hands out."""

import re
import urllib.parse

from ..model import CheckOutcome, Finding

CHECK_ID = "LE"
NAME = "Sensitive data in URLs"

_URL_ATTR = re.compile(
    r"""(?:src|href|action|data-src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
_INLINE_URL = re.compile(r"""["'(]((?:https?:)?//[^"'()\s<>,;]+)""")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Query parameter names that should never appear in a URL: URLs end up in
# server logs, browser history, and Referrer headers.
_SENSITIVE_PARAM = re.compile(
    r"""(?ix)\b(
        e[-_]?mail
      | pass(?:word|wd)
      | token
      | secret
      | api[-_]?key
      | access[-_]?key
      | auth(?:orization)?
      | session(?:id)?
      | ssn
      | phone|mobile
      | dob|birth
      | user(?:name|_?id)?
      | uid|uuid
      | credit[-_]?card|card[-_]?number|cvv
      | address
    )\b"""
)


def _urls_in(text: str, base_url: str):
    for match in _URL_ATTR.finditer(text):
        yield urllib.parse.urljoin(base_url, match.group(1).strip())
    for match in _INLINE_URL.finditer(text):
        raw = match.group(1)
        if raw.startswith("//"):
            raw = "https:" + raw
        yield urllib.parse.urljoin(base_url, raw)


def run(ctx):
    outcomes, findings = [], []
    if ctx.page is None:
        outcomes.append(CheckOutcome(CHECK_ID, NAME, "error", "page not fetched"))
        return outcomes, findings

    secret_params, pii_params, emails = set(), set(), set()
    for url in _urls_in(ctx.page.text, ctx.base_url):
        parsed = urllib.parse.urlparse(url)
        query = parsed.query
        if not query:
            continue
        try:
            params = urllib.parse.parse_qsl(query, keep_blank_values=True)
        except ValueError:
            continue
        for name, value in params:
            if _SENSITIVE_PARAM.search(name):
                if any(k in name.lower() for k in ("pass", "token", "secret", "key", "auth", "session", "cvv", "card")):
                    secret_params.add(f"{url.split('?')[0]}?{name}=...")
                else:
                    pii_params.add(f"{url.split('?')[0]}?{name}=...")
            for email in _EMAIL.findall(value):
                emails.add(f"{email}  (in ?{name}=... of {url.split('?')[0]})")

    if secret_params:
        findings.append(Finding(
            "LE-SECRET-PARAM", "Credentials or tokens appear in URLs", "high",
            "Query parameters that look like credentials, tokens, or session "
            "identifiers are placed in URLs. URLs are recorded in server logs, "
            "browser history, and Referrer headers, so anything in them leaks.",
            sorted(secret_params)[:10],
            "Send credentials in request bodies or headers, never in URLs.",
        ))

    if pii_params:
        findings.append(Finding(
            "LE-PII-PARAM", "Personal data appears in URLs", "medium",
            "Query parameters with personal-data-like names (email, phone, "
            "user id, address) are placed in URLs, which leaks them to logs "
            "and referrers.",
            sorted(pii_params)[:10],
            "Move personal data out of URLs into request bodies or headers.",
        ))

    if emails:
        findings.append(Finding(
            "LE-EMAIL-IN-URL", "Email addresses embedded in URLs", "high",
            "Email addresses appear inside query strings. They end up in "
            "access logs, analytics events, and referrer headers.",
            sorted(emails)[:10],
            "Remove email addresses from URLs; pass them only in encrypted "
            "request bodies.",
        ))

    if not findings:
        findings.append(Finding(
            "LE-CLEAN", "No sensitive data found in URLs", "info",
            "No credentials or personal-data-like query parameters were "
            "found in the URLs this page hands out.",
        ))

    status = "fail" if (secret_params or pii_params or emails) else "pass"
    outcomes.append(CheckOutcome(CHECK_ID, NAME, status))
    return outcomes, findings