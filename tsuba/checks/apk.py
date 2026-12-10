"""Android APK checks: permissions declared in the compiled manifest.

Parses the binary AndroidManifest.xml (AXML) directly, with a string-scan
fallback when a manifest uses structures the mini-parser does not handle.
"""

import re
import struct
import zipfile

from ..model import CheckOutcome, Finding

CHECK_ID = "PK"
NAME = "Android permissions"

# AXML chunk types
RES_XML_TYPE = 0x0003
STRING_POOL_TYPE = 0x0001
START_ELEMENT_TYPE = 0x0102
UTF8_FLAG = 0x100

# Permissions that touch personal data, grouped by what they expose.
DANGEROUS = {
    "location": (
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    ),
    "camera": ("android.permission.CAMERA",),
    "microphone": ("android.permission.RECORD_AUDIO",),
    "contacts": (
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
    ),
    "SMS": (
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH",
    ),
    "phone": (
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.USE_SIP",
    ),
    "storage": (
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
    ),
    "sensors & calendar": (
        "android.permission.BODY_SENSORS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
    ),
}
_PERMISSION_TO_GROUP = {p: g for g, ps in DANGEROUS.items() for p in ps}


def _parse_string_pool(data, chunk_start):
    (string_count, _style_count, flags, strings_start, _styles_start) = struct.unpack_from(
        "<5I", data, chunk_start + 8
    )
    utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from(f"<{string_count}I", data, chunk_start + 28)
    strings = []
    for offset in offsets:
        pos = chunk_start + strings_start + offset
        if utf8:
            _char_count, bytes_ahead = _read_utf8_len(data, pos)
            pos += _len_bytes(data, pos) + _len_bytes(data, pos + _len_bytes(data, pos))
            strings.append(data[pos : pos + bytes_ahead].decode("utf-8", "replace"))
        else:
            # UTF-16 pool: one 16-bit length word (two when the high bit is
            # set), then UTF-16LE data and a null terminator.
            if data[pos] & 0x80:
                char_count = ((int.from_bytes(data[pos:pos + 2], "little") & 0x7FFF) << 16
                              | int.from_bytes(data[pos + 2:pos + 4], "little"))
                pos += 4
            else:
                char_count = int.from_bytes(data[pos:pos + 2], "little")
                pos += 2
            strings.append(data[pos : pos + char_count * 2].decode("utf-16-le", "replace"))
    return strings


def _len_bytes(data, pos):
    return 2 if data[pos] & 0x80 else 1


def _read_utf8_len(data, pos):
    n = _len_bytes(data, pos)
    raw = int.from_bytes(data[pos : pos + n], "little") & (0x7FFF if n == 2 else 0x7F)
    return raw, n


def parse_manifest(data: bytes):
    """Return {element_name: [ {attr: value}, ... ]} for a compiled AXML file.

    Raises ValueError on anything it cannot parse; callers should fall back
    to a byte-level scan.
    """
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise ValueError("not an AXML document")

    strings = []
    elements = {}
    pos = 8  # skip the top-level RES_XML_TYPE header
    while pos + 8 <= len(data):
        chunk_type, _header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break
        if chunk_type == STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos)
        elif chunk_type == START_ELEMENT_TYPE:
            (_line, _comment, _ns, name_idx) = struct.unpack_from("<4I", data, pos + 8)
            (attr_start, attr_size, attr_count, _id_idx, _class_idx,
             _style_idx) = struct.unpack_from("<6H", data, pos + 24)
            # attributeStart is measured from the attrExt block, which begins
            # 16 bytes into the node (after the 8-byte header, line, comment).
            base = pos + 16 + attr_start
            attrs = {}
            for i in range(attr_count):
                off = base + i * attr_size
                _a_ns, a_name, raw_value, _vsize, _res0, data_type, data_value = struct.unpack_from(
                    "<IiiHBBi", data, off
                )
                name = strings[a_name] if 0 <= a_name < len(strings) else f"?{a_name}"
                if 0 <= raw_value < len(strings):
                    value = strings[raw_value]
                elif data_type == 0x12:  # TYPE_INT_DEC; booleans arrive as 0 / -1
                    value = "true" if data_value != 0 else "false"
                else:
                    value = str(data_value)
                attrs[name] = value
            element_name = strings[name_idx] if 0 <= name_idx < len(strings) else "?"
            elements.setdefault(element_name, []).append(attrs)
        pos += chunk_size
    if not strings:
        raise ValueError("no string pool found")
    return elements


def manifest_facts(path: str):
    """Extract permissions and privacy-relevant manifest attributes from an APK."""
    try:
        with zipfile.ZipFile(path) as apk:
            manifest = apk.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, KeyError) as e:
        raise ValueError(f"{path} does not look like an APK with a manifest: {e}") from e

    try:
        elements = parse_manifest(manifest)
        mode = "parsed"
    except ValueError:
        mode = "fallback"
        raw = manifest.decode("latin-1")
        perms = sorted(set(re.findall(r"android\.permission\.[A-Z0-9_]+", raw)))
        return {
            "mode": mode,
            "permissions": perms,
            "cleartext": None,
            "allow_backup": None,
            "target_sdk": None,
        }

    permissions = []
    for attrs in elements.get("uses-permission", []):
        name = attrs.get("name", "")
        if name:
            permissions.append(name)
    permissions.sort()

    app_attrs = elements.get("application", [{}])[0] if elements.get("application") else {}

    def _flag(name):
        value = app_attrs.get(name, "")
        return value if value else None

    target_sdk = None
    for attrs in elements.get("uses-sdk", []):
        if "targetSdkVersion" in attrs:
            try:
                target_sdk = int(attrs["targetSdkVersion"])
            except ValueError:
                pass

    return {
        "mode": mode,
        "permissions": permissions,
        "cleartext": _flag("usesCleartextTraffic"),
        "allow_backup": _flag("allowBackup"),
        "target_sdk": target_sdk,
    }


def run(ctx):
    outcomes, findings = [], []
    try:
        facts = manifest_facts(ctx.target_path)
    except ValueError as e:
        outcomes.append(CheckOutcome(CHECK_ID, NAME, "error", str(e)))
        return outcomes, findings

    perms = facts["permissions"]
    if facts["mode"] == "fallback":
        findings.append(Finding(
            "PK-PARSE", "Manifest read with the fallback scanner", "info",
            "The binary manifest could not be fully parsed; results come "
            "from a raw string scan and attribute details are unavailable.",
        ))

    if perms:
        findings.append(Finding(
            "PK-INVENTORY", "App requests these permissions", "info",
            f"{len(perms)} permission(s) declared in AndroidManifest.xml.",
            perms,
        ))
    else:
        findings.append(Finding(
            "PK-NONE", "No permissions declared", "info",
            "The manifest declares no permissions.",
        ))

    dangerous = []
    for perm in perms:
        group = _PERMISSION_TO_GROUP.get(perm)
        if group:
            dangerous.append((perm, group))
    if dangerous:
        lines = [f"{perm}  ({group})" for perm, group in dangerous]
        findings.append(Finding(
            "PK-DANGEROUS", "App requests permissions over personal data", "medium",
            "These permissions can access location, camera, microphone, "
            "contacts, SMS, phone identity, storage, or sensors. Each one "
            "needs a product reason and a privacy-notice entry.",
            lines,
            "Remove permissions the app does not use; document the rest.",
        ))

    if facts["cleartext"] == "true":
        findings.append(Finding(
            "PK-CLEARTEXT", "App allows cleartext (unencrypted) traffic", "medium",
            "android:usesCleartextTraffic is true: the app may send data "
            "over plain HTTP.",
            [], "Set usesCleartextTraffic=false and pin a network security config.",
        ))

    if facts["allow_backup"] == "true":
        findings.append(Finding(
            "PK-BACKUP", "App allows full data backup", "low",
            "android:allowBackup is true: app data, which may include "
            "credentials and personal data, can be extracted via adb backup "
            "on debuggable builds and included in device transfers.",
            [], "Set android:allowBackup=false or exclude sensitive files.",
        ))

    status = "fail" if (dangerous or facts["cleartext"] == "true") else "pass"
    outcomes.append(CheckOutcome(CHECK_ID, NAME, status))
    return outcomes, findings