"""Command-line entry point."""
import argparse
from pathlib import Path

from . import __version__
from .audit import audit
from .report import write_reports


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="digital-exposure-audit",
        description="Review a single authorized public hostname using bounded DNS, HTTP and HTTPS checks.",
    )
    p.add_argument("hostname", help="Public hostname only, e.g. example.com")
    p.add_argument("--authorized", action="store_true", help="Confirm that you control the hostname or have permission to assess it.")
    p.add_argument("--timeout", type=float, default=6.0, help="Socket timeout in seconds (1–15; DNS uses the OS resolver).")
    p.add_argument("--output-dir", type=Path, default=Path("audit-output"), help="Folder for JSON, Markdown and SHA-256 manifest.")
    p.add_argument("--version", action="version", version=__version__)
    return p


def main(argv: list[str] | None = None) -> int:
    p = parser()
    args = p.parse_args(argv)
    if not args.authorized:
        p.error("Specify --authorized only for a hostname you are authorized to assess.")
    try:
        result = audit(args.hostname, args.timeout)
        target = write_reports(result, args.output_dir)
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    print(f"Evidence saved to: {target}")
    print("Review findings in context. A completed report does not imply a secure or compliant site.")
    return 0
