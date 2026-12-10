"""Minimal HTTP fetching, built on the standard library only.

Tsuba never runs JavaScript and never contacts third-party hosts itself:
it fetches the target page and inspects what that page declares.
"""

import urllib.error
import urllib.parse
import urllib.request
import zlib

USER_AGENT = "tsuba/0.1 (privacy scanner; https://github.com/richardmuia/tsuba)"


class FetchResult:
    def __init__(self, url, status, headers, body, final_url, chain):
        self.url = url
        self.status = status
        self.headers = headers
        self.body = body
        self.final_url = final_url
        self.redirect_chain = chain  # list of (from_url, to_url)

    @property
    def text(self):
        charset = "utf-8"
        ctype = self.headers.get("Content-Type", "") if self.headers else ""
        for part in ctype.split(";")[1:]:
            part = part.strip()
            if part.lower().startswith("charset="):
                charset = part.split("=", 1)[1].strip("\"' ")
        return self.body.decode(charset, errors="replace")


def _decompress(body: bytes, headers) -> bytes:
    if headers and headers.get("Content-Encoding", "").lower() == "gzip":
        try:
            return zlib.decompress(body, 16 + zlib.MAX_WBITS)
        except zlib.error:
            pass
    return body


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    """Collects each hop instead of following silently."""

    def __init__(self, chain):
        self.chain = chain

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, timeout: float = 15.0, follow_redirects: bool = True):
    """Fetch a URL. Returns FetchResult, or raises an error describing the failure."""
    chain = []
    handlers = []
    if not follow_redirects:
        class _NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        handlers.append(_NoFollow())
    else:
        recorder = _RedirectRecorder(chain)
        handlers.append(recorder)

    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    )
    try:
        resp = opener.open(req, timeout=timeout)
        body = _decompress(resp.read(), resp.headers)
        return FetchResult(url, resp.status, dict(resp.headers), body, resp.geturl(), chain)
    except urllib.error.HTTPError as e:
        body = _decompress(e.read(), e.headers) if e.fp else b""
        return FetchResult(url, e.code, dict(e.headers or {}), body, url, chain)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ConnectionError(f"could not fetch {url}: {e}") from e


def normalize_target(target: str) -> str:
    """Add a scheme when the user passed a bare domain."""
    if "://" not in target:
        return "https://" + target
    return target


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except ValueError:
        return ""