# Tsuba 🛡️

**A guard for your users' data.**

Tsuba is a lightweight, open-source privacy test suite for web and mobile apps.
Run one command against a URL or an `.apk` and get a report of common privacy
issues — third-party trackers, unencrypted requests, personal data in URLs,
and excessive permissions — before your users find them.

```
     ┌─────────────────────┐
     │  ⊙  tsuba           │   a guard for your users' data
     └─────────────────────┘
```

![Tsuba logo](assets/logo.svg)

A *tsuba* is the guard of a Japanese sword: the small piece that protects the
hand. Privacy checks should work the same way — simple, always there, and
protecting the people behind the screen.

## Quick start

```bash
pip install tsuba-scan

# Scan a website (text report to your terminal)
tsuba scan https://example.com

# Scan an Android app
tsuba scan ./app-release.apk

# Scan a source tree for privacy smells (SAST)
tsuba scan ./your-project

# Or use the local web dashboard
tsuba web            # opens a browser UI at http://127.0.0.1:8731
```

Try it immediately on the bundled demo — a deliberately leaky page the
dashboard serves itself:

```
tsuba web
# then open http://127.0.0.1:8731/ and scan http://127.0.0.1:8731/demo/
```

Useful flags:

```bash
tsuba scan https://example.com --format md --out report.md   # Markdown report file
tsuba scan https://example.com --format json                 # machine-readable
tsuba scan https://example.com --fail-on medium              # exit 1 on medium+ findings (CI)
```

## What it checks

| Check | What it flags |
|-------|---------------|
| **Transport security** | Plain HTTP not redirected to HTTPS, missing HSTS, mixed-content resources loaded over http:// |
| **Third-party trackers** | Scripts, pixels, and iframes from ~50 known tracker hosts (Google Analytics/Tag Manager, Meta, Hotjar, Criteo, Taboola, AppsFlyer, …), plus any other third-party origins |
| **Sensitive data in URLs** | Credentials, tokens, and session IDs in query strings (high); emails, phone numbers, user IDs (medium/high) — URLs end up in logs and Referrer headers |
| **Browser permissions** | Missing or partial Permissions-Policy header, third-party iframes that can request camera/microphone/location |
| **Android permissions** *(.apk / .aab)* | Full permission inventory, permissions touching personal data (location, camera, microphone, contacts, SMS, phone, storage, sensors), `usesCleartextTraffic=true`, `allowBackup=true` |
| **Static code analysis** *(directory)* | Hardcoded secrets and API keys (evidence redacted), personal data written to logs or localStorage, cleartext http:// endpoints, tracking SDK references |

Every finding comes with severity (high / medium / low / info), evidence from
the page or manifest, and a suggested fix. See
[sample-report/report.md](sample-report/report.md) for a real report of the
bundled demo page.

## How it works

- **Web targets:** Tsuba fetches the page (including the plain-HTTP fallback
  and the redirect chain), then inspects what the page *declares*: referenced
  scripts, pixels, iframes, form actions, and URLs in inline scripts.
- **Android targets:** Tsuba parses the compiled binary manifest inside the
  APK (no external tools needed) with a byte-level fallback scanner.
- **Source trees:** Tsuba walks the directory (skipping `node_modules`,
  `.venv`, build output, and binaries) and lints each source file line by
  line. It is a heuristic check for privacy smells — every finding deserves
  a human look, and secret evidence is redacted in reports.
- **Tsuba never runs your app's JavaScript and never contacts third-party
  hosts itself** — it only requests your target, so scanning stays quiet.
- **Zero dependencies:** the package is pure standard-library Python ≥ 3.9.

## The web dashboard

`tsuba web` starts a small local dashboard where you can paste a URL or drop
an APK file and read the report in the browser, with JSON and Markdown
download buttons. It binds to `127.0.0.1` by default — keep it that way.

## Using it in CI

```bash
tsuba scan https://staging.example.com --fail-on high
```

The exit code is `1` when findings at or above the `--fail-on` severity exist,
so a privacy regression fails the build. JSON output (`--format json`) is
stable for parsing into your own tooling.

## Sample reports

[sample-report/report.md](sample-report/report.md) is a real scan of the
bundled demo page (4 high · 3 medium · 1 low · 2 info), and
[sample-report/report.json](sample-report/report.json) is the same scan as
JSON. [sample-report/sast-report.md](sample-report/sast-report.md) is a SAST
scan of [examples/leaky-app](examples/leaky-app), a deliberately bad source
tree checked in for trying `tsuba scan ./examples/leaky-app` yourself.

## Development

```bash
git clone https://github.com/richardmuia/tsuba
cd tsuba
python3 -m venv .venv && .venv/bin/pip install -e . pytest
.venv/bin/python -m pytest
```

Checks live in `tsuba/checks/`, one module per area, each returning plain
`Finding` records. Adding a check is one module plus one entry in
`tsuba/checks/__init__.py`.

## Roadmap

- [ ] Crawl linked same-origin pages (not just the landing page)
- [ ] Cookie and `Set-Cookie` attribute checks (Secure, HttpOnly, SameSite)
- [ ] iOS IPA checks (Info.plist usage descriptions)
- [ ] Custom tracker-list and allow-list files per project

## Responsible use

**Only test apps you own or have permission to test.** Tsuba sends a
self-identifying user agent (`tsuba/0.1`) and only fetches the target you give
it, but it is still an automated client — respect the apps you point it at.

## License

MIT — see [LICENSE](LICENSE).
