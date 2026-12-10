"""Build minimal AXML (compiled AndroidManifest.xml) bytes for tests."""

import struct


def _utf16(s: str) -> bytes:
    return struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"


def string_pool(strings):
    offsets, pos = [], 0
    for s in strings:
        offsets.append(pos)
        pos += 2 + 2 * len(s) + 2
    strings_start = 28 + 4 * len(strings)
    size = strings_start + pos
    header = (struct.pack("<HHI", 0x0001, 28, size)
              + struct.pack("<5I", len(strings), 0, 0, strings_start, 0))
    return header + struct.pack(f"<{len(strings)}I", *offsets) + b"".join(_utf16(s) for s in strings)


def _attr_entry(pool, attr_name, raw_value=None, int_value=None, data_type=0x03):
    name_idx = pool.index(attr_name)
    if raw_value is not None:
        return struct.pack("<IIIHBBI", 0xFFFFFFFF, name_idx, pool.index(raw_value), 8, 0, 0x03, pool.index(raw_value))
    return struct.pack("<IIIHBBI", 0xFFFFFFFF, name_idx, 0xFFFFFFFF, 8, 0, data_type, int_value)


def start_element(pool, element_name, attrs):
    name_idx = pool.index(element_name)
    entries = b"".join(
        _attr_entry(pool, attr_name, raw_value=raw, int_value=intval, data_type=dt)
        for (attr_name, raw, intval, dt) in attrs
    )
    size = 36 + len(entries)
    return (
        struct.pack("<HHI", 0x0102, 16, size)
        + struct.pack("<IIII", 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx)
        + struct.pack("<6H", 20, 20, len(attrs), 0, 0, 0)
        + entries
    )


def document(strings, elements):
    pool = string_pool(strings)
    body = b"".join(elements)
    size = 8 + len(pool) + len(body)
    return struct.pack("<HHI", 0x0003, 8, size) + pool + body


def simple_manifest():
    """A manifest with one dangerous permission and two boolean app flags."""
    strings = [
        "manifest", "uses-permission", "name", "android.permission.CAMERA",
        "application", "usesCleartextTraffic", "allowBackup",
        "android.permission.INTERNET", "uses-sdk", "targetSdkVersion",
    ]
    elements = [
        start_element(strings, "uses-permission", [
            ("name", "android.permission.CAMERA", None, 0),
        ]),
        start_element(strings, "uses-permission", [
            ("name", "android.permission.INTERNET", None, 0),
        ]),
        start_element(strings, "application", [
            ("usesCleartextTraffic", None, 0xFFFFFFFF, 0x12),
            ("allowBackup", None, 0x00000001, 0x12),
        ]),
        start_element(strings, "uses-sdk", [
            ("targetSdkVersion", None, 33, 0x10),
        ]),
    ]
    return document(strings, elements)