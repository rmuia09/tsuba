"""Static analysis (SAST) of a source tree for privacy issues.

`tsuba scan <directory>` walks the tree (skipping dependencies and build
output) and flags, per file and line:

- hardcoded secrets and API keys (evidence is redacted)
- personal data written to logs
- personal data stored in browser/app local storage
- cleartext http:// URLs
- tracking SDK references

It is a heuristic lint for privacy smells, not a cryptographic review: every
finding deserves a human look.
"""

import os
import re

from ..model import CheckOutcome, Finding

CHECK_ID = "SA"
NAME = "Static code analysis"

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".nuxt", "Pods", ".idea", ".pytest_cache",
}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5000

SCANNABLE_EXT = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".kts", ".swift",
    ".rb", ".go", ".php", ".c", ".h", ".cpp", ".m", ".mm", ".cs",
    ".xml", ".json", ".yaml", ".yml", ".env", ".properties", ".gradle",
    ".html", ".css", ".sh", ".bash", ".toml", ".ini", ".cfg", ".conf",
    ".sql", ".dart", ".plist",
}
ALWAYS_SCAN_NAMES = {".env", ".env.local", ".env.production", "secrets.yaml"}

# (label, pattern) — matched per line; evidence is redacted.
_SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Assigned secret literal", re.compile(
        r"""(?i)\b(api[_-]?key|secret|token|password|passwd|auth[_-]?token|access[_-]?key)\b"""
        r"""(\s*[:=]\s*|\s*=\s+)["'][^"']{8,}["']""")),
]

_SENSITIVE_WORD = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|email|e-mail|phone|"
    r"credit[_-]?card|card[_-]?number|ssn|user[_-]?id)\b"
)
_LOG_CALL = re.compile(r"\b(console\.(?:log|debug|info|warn)|Log\.[dviwe]|NSLog|print)\s*\(")
_STORAGE_CALL = re.compile(
    r"(?i)\b((?:local|session)Storage|SharedPreferences|NSUserDefaults)"
    r"\s*[.(]\s*(?:set(?:Item|Value|String|Bool)?)?\s*[(:]?"
)
_CLEARTEXT_URL = re.compile(r"""http://[^\s"'<>)]+""")
# Hosts and schemes that appear in identifiers, not network calls.
_CLEARTEXT_HOST_ALLOW = re.compile(
    r"""(?x)^http://(
        localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|
        (?:[a-z0-9.-]*\.)?(?:w3\.org|w3c\.org|schema\.org|xmlns\.com|apache\.org|
        example\.(?:com|org|net)|tsuba\.dev)
    )"""
)
_TRACKING_REF = re.compile(
    r"(?i)\b(googletagmanager|google-analytics|gtag\s*\(|fbq\s*\(|react-ga|"
    r"hotjar|clarity\.ms|mixpanel|amplitude\.getInstance|fullstory|"
    r"AppsFlyerLib|adjustSDK|BranchIO|taboola|criteo)\b"
)


def _iter_files(root: str):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if count >= MAX_FILES:
                return
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if name.lower() not in ALWAYS_SCAN_NAMES and ext not in SCANNABLE_EXT:
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            count += 1
            rel = os.path.relpath(path, root)
            yield rel, text


def _redact(line: str) -> str:
    line = line.strip()
    for _, pattern in _SECRET_PATTERNS:
        line = pattern.sub("<redacted>", line)
    return line[:160]


def run(ctx):
    outcomes, findings = [], []
    root = ctx.target_path
    if not os.path.isdir(root):
        outcomes.append(CheckOutcome(CHECK_ID, NAME, "error", f"not a directory: {root}"))
        return outcomes, findings

    secrets, logged, stored, cleartext, tracking = [], [], [], [], []
    for rel, text in _iter_files(root):
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(p.search(line) for _, p in _SECRET_PATTERNS):
                secrets.append(f"{rel}:{lineno}: {_redact(line)}")
            if _LOG_CALL.search(line) and _SENSITIVE_WORD.search(line):
                logged.append(f"{rel}:{lineno}: {line.strip()[:160]}")
            if _STORAGE_CALL.search(line) and _SENSITIVE_WORD.search(line):
                stored.append(f"{rel}:{lineno}: {line.strip()[:160]}")
            for url in _CLEARTEXT_URL.findall(line):
                if not _CLEARTEXT_HOST_ALLOW.match(url):
                    cleartext.append(f"{rel}:{lineno}: {url[:160]}")
            if _TRACKING_REF.search(line):
                tracking.append(f"{rel}:{lineno}: {line.strip()[:160]}")

    # Deduplicate, keep order, cap evidence per finding.
    def dedup(items, cap=15):
        seen, out = set(), []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out[:cap], len(seen)

    if secrets:
        shown, total = dedup(secrets)
        findings.append(Finding(
            "SA-SECRETS", "Secrets look hardcoded in source", "high",
            f"{total} line(s) look like committed credentials, API keys, or "
            "private keys. Anything in version control should be considered "
            "compromised if the repo was ever shared.",
            shown,
            "Move secrets to environment variables or a secrets manager and "
            "rotate every key found here.",
        ))

    if logged:
        shown, total = dedup(logged)
        findings.append(Finding(
            "SA-LOGGING", "Personal data may be written to logs", "medium",
            f"{total} log call(s) mention passwords, tokens, emails, or other "
            "personal data. Logs are copied to crash reporters, analytics, "
            "and support tooling.",
            shown,
            "Log identifiers, not personal data; redact before logging.",
        ))

    if stored:
        shown, total = dedup(stored)
        findings.append(Finding(
            "SA-STORAGE", "Personal data stored in unencrypted local storage", "medium",
            f"{total} storage call(s) write personal-data-like values to "
            "localStorage, sessionStorage, SharedPreferences, or NSUserDefaults, "
            "which are not encrypted at rest and can be read by anything on "
            "the device or in an XSS'd page.",
            shown,
            "Keep tokens in secure storage (Keychain / EncryptedSharedPreferences "
            "/ httpOnly cookies) and never store personal data in local storage.",
        ))

    if cleartext:
        shown, total = dedup(cleartext)
        findings.append(Finding(
            "SA-CLEARTEXT", "Code calls plain-http:// endpoints", "low",
            f"{total} http:// URL(s) appear in source (localhost and schema "
            "namespaces excluded). Any data sent to them travels unencrypted.",
            shown,
            "Use https:// everywhere; add a cleartext-traffic policy that "
            "fails the build on new http:// literals.",
        ))

    if tracking:
        shown, total = dedup(tracking)
        findings.append(Finding(
            "SA-TRACKING", "Tracking SDK references in code", "low",
            f"{total} line(s) reference known tracking or analytics SDKs. "
            "Make sure each one is documented in the privacy notice and "
            "gated by consent where required.",
            shown,
            "Document each SDK, gate on consent, and remove unused ones.",
        ))

    if not findings:
        findings.append(Finding(
            "SA-CLEAN", "No privacy smells found in source", "info",
            "No hardcoded secrets, sensitive logging, local-storage personal "
            "data, cleartext URLs, or tracking SDK references were found "
            "under the patterns Tsuba checks.",
        ))

    status = "fail" if (secrets or logged or stored) else "pass"
    outcomes.append(CheckOutcome(CHECK_ID, NAME, status))
    return outcomes, findings