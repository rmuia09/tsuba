"""Orchestrates checks for one target (web URL or Android APK)."""

import os
from datetime import datetime, timezone

from . import fetch
from .checks import WEB_CHECKS, apk
from .context import ScanContext
from .model import CheckOutcome, ScanResult


def _web_target(target: str) -> bool:
    return not target.lower().endswith((".apk", ".aab"))


def scan(target: str, timeout: float = 15.0) -> ScanResult:
    started = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    result = ScanResult(target=target, target_type="", started_at=started)
    if _web_target(target):
        result.target_type = "web"
        _scan_web(result, target, timeout)
    else:
        result.target_type = "android"
        _scan_apk(result, target)
    return result


def _scan_web(result: ScanResult, target: str, timeout: float):
    url = fetch.normalize_target(target)
    result.target = url
    try:
        page = fetch.fetch(url, timeout=timeout)
    except ConnectionError as e:
        result.add(CheckOutcome("WEB", "Fetch target", "error", str(e)))
        return

    if page.status >= 400:
        result.add(CheckOutcome(
            "WEB", "Fetch target", "error",
            f"Target responded with HTTP {page.status}; scans need a fetchable page.",
        ))
        return

    ctx = ScanContext(base_url=url, page=page, timeout=timeout)
    for module in WEB_CHECKS:
        try:
            outcomes, findings = module.run(ctx)
        except Exception as e:  # a broken check must not kill the scan
            result.add(CheckOutcome(module.CHECK_ID, module.NAME, "error", f"check crashed: {e}"))
            continue
        for outcome in outcomes:
            result.checks_run.append(outcome)
        result.findings.extend(findings)


def _scan_apk(result: ScanResult, path: str):
    if not os.path.isfile(path):
        result.add(CheckOutcome("PK", "Read APK", "error", f"no such file: {path}"))
        return
    ctx = ScanContext(base_url=path, page=None, target_path=path)
    try:
        outcomes, findings = apk.run(ctx)
    except Exception as e:
        result.add(CheckOutcome(apk.CHECK_ID, apk.NAME, "error", f"check crashed: {e}"))
        return
    for outcome in outcomes:
        result.checks_run.append(outcome)
    result.findings.extend(findings)