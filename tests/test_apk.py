import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from axml import simple_manifest  # noqa: E402

from tsuba.checks.apk import manifest_facts, parse_manifest  # noqa: E402
from tsuba.context import ScanContext  # noqa: E402
from tsuba.checks import apk as apk_check  # noqa: E402


def test_parse_manifest_reads_permissions_and_flags():
    elements = parse_manifest(simple_manifest())
    assert elements["uses-permission"][0]["name"] == "android.permission.CAMERA"
    app = elements["application"][0]
    assert app["usesCleartextTraffic"] == "true"   # 0xFFFFFFFF encodes true
    assert app["allowBackup"] == "true"            # value 1 encodes true
    assert elements["uses-sdk"][0]["targetSdkVersion"] == "33"


def test_manifest_facts_from_apk(tmp_path):
    apk_path = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", simple_manifest())
        zf.writestr("classes.dex", b"dex\n")  # make it look like an APK

    facts = manifest_facts(str(apk_path))
    assert facts["mode"] == "parsed"
    assert "android.permission.CAMERA" in facts["permissions"]
    assert facts["cleartext"] == "true"
    assert facts["allow_backup"] == "true"
    assert facts["target_sdk"] == 33


def test_apk_check_flags_dangerous_permissions(tmp_path):
    apk_path = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", simple_manifest())

    ctx = ScanContext(base_url=str(apk_path), target_path=str(apk_path))
    outcomes, findings = apk_check.run(ctx)

    ids = {f.check_id for f in findings}
    assert "PK-INVENTORY" in ids
    assert "PK-DANGEROUS" in ids            # CAMERA is on the dangerous list
    assert "PK-CLEARTEXT" in findings_ids(findings) or "PK-CLEARTEXT" in ids
    assert "PK-BACKUP" in ids
    dangerous = next(f for f in findings if f.check_id == "PK-DANGEROUS")
    assert dangerous.severity == "medium"
    assert any("CAMERA" in e for e in dangerous.evidence)
    assert outcomes[0].status == "fail"


def findings_ids(findings):
    return {f.check_id for f in findings}


def test_not_an_apk_is_reported_as_error(tmp_path):
    bad = tmp_path / "not.apk"
    bad.write_bytes(b"not a zip file")
    ctx = ScanContext(base_url=str(bad), target_path=str(bad))
    outcomes, _ = apk_check.run(ctx)
    assert outcomes[0].status == "error"
