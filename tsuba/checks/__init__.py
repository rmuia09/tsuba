"""Web checks: transport security, trackers, data leaks, and permissions."""

from . import transport, trackers, leaks, permissions

WEB_CHECKS = [transport, trackers, leaks, permissions]