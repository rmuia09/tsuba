import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from axml import simple_manifest  # noqa: E402  (kept importable for other tests)

from tsuba import scanner  # noqa: E402
from tsuba.checks import sast  # noqa: E402
from tsuba.context import ScanContext  # noqa: E402

SEED = {
    "app/config.js": """
const API_KEY = "sk_live_51H8xQabc12345678";
const AWS_ID = "AKIAIOSFODNN7EXAMPLE";
const cfg = { password: "hunter2hunter2" };
""",
    "app/telemetry.js": """
console.log("login attempt", email, password);
mixpanel.track("signup", { email: user.email });
""",
    "app/store.js": """
localStorage.setItem("authToken", token);
sessionStorage.setItem("userEmail", email);
""",
    "app/net.js": """
const ENDPOINT = "http://api.internal.example/v1/users";
fetch("http://localhost:3000/dev");  // allowed
""",
    "app/ok.py": """
def ok():
    url = "https://api.example.com/v1"
    return url
""",
}


def make_tree(tmp_path):
    for rel, body in SEED.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    junk = tmp_path / "node_modules" / "junk.js"
    junk.parent.mkdir(parents=True, exist_ok=True)
    junk.write_text('const API_KEY = "sk_live_ignored_node_modules";')
    venv = tmp_path / ".venv" / "junk.py"
    venv.parent.mkdir(parents=True, exist_ok=True)
    venv.write_text('API_KEY = "sk_live_ignored_venv"')
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\nnotsource")
    return tmp_path


def find(result, check_id):
    return next((f for f in result.findings if f.check_id == check_id), None)


def test_sast_flags_all_categories(tmp_path):
    root = make_tree(tmp_path)
    result = scanner.scan(str(root))
    assert result.target_type == "code"

    secrets = find(result, "SA-SECRETS")
    assert secrets and secrets.severity == "high"
    assert any("<redacted>" in e for e in secrets.evidence)
    assert not any("hunter2hunter2" in e or "AKIAIOSFODNN7EXAMPLE" in e
                   for e in secrets.evidence)  # secrets never echoed back

    assert find(result, "SA-LOGGING")
    assert find(result, "SA-STORAGE")
    cleartext = find(result, "SA-CLEARTEXT")
    assert cleartext
    assert any("api.internal.example" in e for e in cleartext.evidence)
    assert not any("localhost" in e for e in cleartext.evidence)
    assert find(result, "SA-TRACKING")
    assert result.summary()["high"] >= 1


def test_sast_skips_ignored_directories(tmp_path):
    root = make_tree(tmp_path)
    ctx = ScanContext(base_url=str(root), target_path=str(root))
    _, findings = sast.run(ctx)
    everything = " ".join(e for f in findings for e in f.evidence)
    assert "ignored_node_modules" not in everything
    assert "ignored_venv" not in everything


def test_sast_clean_project(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text(
        'import os\nURL = os.environ["API_URL"]\nprint(os.environ["USER"])\n')
    result = scanner.scan(str(tmp_path))
    assert not any(f.check_id.startswith("SA-") and f.check_id != "SA-CLEAN"
                   for f in result.findings)
    assert any(f.check_id == "SA-CLEAN" for f in result.findings)
    assert all(c.status == "pass" for c in result.checks_run)


def test_missing_directory_is_an_error(tmp_path):
    result = scanner.scan(str(tmp_path / "nope"))
    assert any(c.status == "error" for c in result.checks_run)
