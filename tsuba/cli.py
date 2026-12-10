"""tsuba command line interface."""

import argparse
import sys

from . import __version__, reporting
from . import scanner


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="tsuba",
        description="Tsuba 🛡️ — a guard for your users' data. "
                    "Lightweight privacy checks for web and mobile apps.",
    )
    parser.add_argument("--version", action="version", version=f"tsuba {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a URL, an .apk file, or a source directory")
    scan.add_argument("target", help="URL, path to an .apk, or directory of source code")
    scan.add_argument("--format", choices=reporting.FORMATS, default="text",
                      help="Report format (default: text)")
    scan.add_argument("--out", metavar="FILE", help="Write the report to a file instead of stdout")
    scan.add_argument("--fail-on", choices=list(reporting.SEVERITIES) + ["none"],
                      default="high",
                      help="Exit 1 when findings at this severity or above exist (default: high)")
    scan.add_argument("--timeout", type=float, default=15.0, metavar="SECONDS",
                      help="HTTP timeout per request (default: 15)")

    web = sub.add_parser("web", help="Run the local web dashboard")
    web.add_argument("--host", default="127.0.0.1",
                     help="Bind address (default: 127.0.0.1, local only)")
    web.add_argument("--port", type=int, default=8731, help="Port (default: 8731)")
    return parser


def _exit_code(result, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = reporting.SEVERITIES.index(fail_on)
    return 1 if any(
        reporting.SEVERITIES.index(f.severity) <= threshold for f in result.findings
    ) else 0


def main(argv=None):
    args = _build_parser().parse_args(argv)

    if args.command == "scan":
        try:
            result = scanner.scan(args.target, timeout=args.timeout)
        except ValueError as e:
            print(f"tsuba: {e}", file=sys.stderr)
            return 2
        report = reporting.render(result, args.format)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(report)
            print(f"Report written to {args.out}")
        else:
            sys.stdout.write(report)
        return _exit_code(result, args.fail_on)

    if args.command == "web":
        from .web import serve
        serve(args.host, args.port)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())