"""Third-party tracker detection, from what the page itself references."""

import importlib.resources
import re
import urllib.parse
from collections import defaultdict

from ..model import CheckOutcome, Finding

CHECK_ID = "TP"
NAME = "Third-party trackers"

# Attributes whose value is a URL fetched when the page loads.
_URL_ATTR = re.compile(
    r"""(?:src|href|action|data-src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
# Raw URLs inside inline scripts and styles (fetch(), pixels, beacons).
_INLINE_URL = re.compile(r"""["'(]((?:https?:)?//[^"'()\s<>,;]+)""")

_tracker_db = None


def _trackers():
    """domain -> category, loaded once from the bundled list."""
    global _tracker_db
    if _tracker_db is None:
        ref = importlib.resources.files("tsuba").joinpath("data/tracker_domains.txt")
        db = {}
        for line in ref.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            domain, _, category = line.partition("\t")
            db[domain.strip().lower()] = category.strip() or "tracker"
        _tracker_db = db
    return _tracker_db


def is_tracker(host: str):
    """Return (tracker_domain, category) if host matches the tracker list."""
    host = host.lower()
    for domain, category in _trackers().items():
        if host == domain or host.endswith("." + domain):
            return domain, category
    return None


def _page_urls(text: str, base_url: str):
    """Every URL the page declares: attributes plus inline script/style text."""
    urls = []
    for match in _URL_ATTR.finditer(text):
        urls.append(urllib.parse.urljoin(base_url, match.group(1).strip()))
    for match in _INLINE_URL.finditer(text):
        raw = match.group(1)
        if raw.startswith("//"):
            raw = "https:" + raw
        urls.append(urllib.parse.urljoin(base_url, raw))
    return urls


def run(ctx):
    outcomes, findings = [], []
    if ctx.page is None:
        outcomes.append(CheckOutcome(CHECK_ID, NAME, "error", "page not fetched"))
        return outcomes, findings

    origin = urllib.parse.urlparse(ctx.base_url).netloc.lower()
    tracker_hits = defaultdict(set)   # (domain, category) -> {resource types}
    third_party = set()               # non-tracker external hosts

    for url in _page_urls(ctx.page.text, ctx.base_url):
        host = urllib.parse.urlparse(url).hostname
        if not host:
            continue
        host = host.lower()
        if host == origin or (host.endswith("." + origin) if origin else False):
            continue
        hit = is_tracker(host)
        if hit:
            tracker_hits[hit].add(host)
        else:
            third_party.add(host)

    if tracker_hits:
        lines = sorted(
            f"{domain} ({category})" for (domain, category) in tracker_hits
        )
        findings.append(Finding(
            "TP-TRACKERS", "Page references known third-party trackers", "medium",
            f"{len(lines)} known tracker host(s) are referenced by the page. "
            "They may receive visitor data such as IP address, user agent, "
            "and browsing behaviour.",
            lines,
            "Remove or consent-gate these integrations; document each one in "
            "your privacy notice.",
        ))

    if third_party:
        findings.append(Finding(
            "TP-THIRD-PARTY", "Page loads resources from third-party origins", "info",
            f"{len(third_party)} third-party host(s) are contacted when the page "
            "loads. Not identified as trackers, but they see the visitor's "
            "request (IP, user agent, referrer).",
            sorted(third_party)[:15],
            "Keep the list short and self-host what you can.",
        ))

    if not tracker_hits and not third_party:
        findings.append(Finding(
            "TP-CLEAN", "No third-party resources found", "info",
            "The page references only same-origin resources.",
            [],
        ))

    status = "fail" if tracker_hits else "pass"
    outcomes.append(CheckOutcome(CHECK_ID, NAME, status))
    return outcomes, findings