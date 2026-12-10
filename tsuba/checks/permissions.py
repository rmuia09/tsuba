"""Web permission surface: Permissions-Policy header and embedded frames."""

import re
import urllib.parse

from ..model import CheckOutcome, Finding

CHECK_ID = "PM"
NAME = "Browser permissions"

_IFRAME = re.compile(r"""<iframe[^>]*src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

_SENSITIVE_FEATURES = ("camera", "microphone", "geolocation", "usb", "bluetooth", "serial")


def run(ctx):
    outcomes, findings = [], []
    if ctx.page is None:
        outcomes.append(CheckOutcome(CHECK_ID, NAME, "error", "page not fetched"))
        return outcomes, findings

    policy = ctx.page.headers.get("Permissions-Policy", "")

    if not policy:
        findings.append(Finding(
            "PM-POLICY-MISSING", "No Permissions-Policy header", "low",
            "Without a Permissions-Policy, any script or embedded frame the "
            "page loads can ask the visitor for camera, microphone, or "
            "location access.",
            [],
            "Send a Permissions-Policy that denies sensitive features "
            'you do not use, e.g. "camera=(), microphone=(), geolocation=()".',
        ))
    else:
        missing = [f for f in _SENSITIVE_FEATURES if f not in policy.lower()]
        if missing:
            findings.append(Finding(
                "PM-POLICY-PARTIAL", "Permissions-Policy does not restrict some sensitive features", "info",
                "The header does not mention: " + ", ".join(missing) + ". "
                "Unrestricted features stay available to embedded content.",
                [policy],
                "Explicitly deny features the site does not use.",
            ))
        else:
            pass  # every sensitive feature is addressed

    # Third-party iframes: embedded frames can request permissions directly.
    origin = urllib.parse.urlparse(ctx.base_url).netloc.lower()
    third_party_frames = []
    for src in _IFRAME.findall(ctx.page.text):
        host = urllib.parse.urlparse(urllib.parse.urljoin(ctx.base_url, src)).hostname
        if host and host.lower() != origin:
            third_party_frames.append(urllib.parse.urljoin(ctx.base_url, src))
    if third_party_frames:
        findings.append(Finding(
            "PM-THIRD-PARTY-FRAMES", "Third-party iframes are embedded", "info",
            f"{len(third_party_frames)} iframe(s) come from other origins. "
            "Embedded frames can request device permissions (camera, "
            "microphone, location) and receive user interactions.",
            third_party_frames[:10],
            "Embed only what you need, from origins you trust, and restrict "
            "their permissions via Permissions-Policy.",
        ))

    if not findings:
        findings.append(Finding(
            "PM-CLEAN", "Permissions surface looks tight", "info",
            "A Permissions-Policy restricts sensitive features and no "
            "third-party iframes were found.",
        ))

    status = "pass"
    outcomes.append(CheckOutcome(CHECK_ID, NAME, status))
    return outcomes, findings