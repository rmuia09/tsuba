"""Shared context passed to every check for one scan target."""

import urllib.parse

from . import fetch


class ScanContext:
    """Everything a check may need: the fetched page and a rate-limited fetcher."""

    def __init__(self, base_url: str, page=None, timeout: float = 15.0, target_path: str = ""):
        self.base_url = base_url
        self.page = page  # FetchResult of the main target
        self.timeout = timeout
        self.target_path = target_path  # for APK targets

    @property
    def host(self) -> str:
        return fetch.host_of(self.base_url)

    @property
    def same_origin(self):
        parsed = urllib.parse.urlparse(self.base_url)
        return f"{parsed.scheme}://{parsed.netloc}"