"""Command-line interface for subscription testing and config generation."""

import argparse
import math
from pathlib import Path
import sys

from . import __version__
from .config import render_config
from .probe import probe_nodes
from .report import render_report
from .subscription import SubscriptionError, load_subscription, parse_subscription


def _timeout(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number") from exc
    if not math.isfinite(number) or not 0 < number <= 5:
        raise argparse.ArgumentTypeError("timeout must be greater than 0 and at most 5 seconds")
    return number


def _workers(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("workers must be an integer") from exc
    if not 1 <= number <= 64:
        raise argparse.ArgumentTypeError("workers must be between 1 and 64")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Define file/URL inputs, output paths, and optional probe settings."""
    parser = argparse.ArgumentParser(
        prog="nodepilot", description="Test proxy subscription endpoints and generate a Mihomo config."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="base64 or plain-text subscription file")
    source.add_argument("--url", help="HTTP(S) subscription URL")
    parser.add_argument("--output", type=Path, default=Path("clash.yaml"), help="YAML output (default: clash.yaml)")
    parser.add_argument("--report", type=Path, default=Path("report.md"), help="Markdown output (default: report.md)")
    parser.add_argument("--timeout", type=_timeout, default=5.0, help="seconds per TCP/TLS phase, up to 5 (default: 5)")
    parser.add_argument("--workers", type=_workers, default=10, help="concurrent probes, 1–64 (default: 10)")
    parser.add_argument("--geo", action="store_true", help="look up public server IPs via ipwho.is (otherwise unknown)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run nodepilot; return 0 for completed runs, 2 for input/output errors."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        outputs = [args.output.resolve(), args.report.resolve()]
        if outputs[0] == outputs[1]:
            parser.error("--output and --report must be different paths")
        if args.input is not None and args.input.resolve() in outputs:
            parser.error("output paths must not overwrite the input subscription")
        subscription = parse_subscription(load_subscription(path=args.input, url=args.url))
        for issue in subscription.issues:
            print(f"Warning: line {issue.line_number}: {issue.reason}", file=sys.stderr)
        print(f"Testing {len(subscription.nodes)} nodes (timeout: {args.timeout:g}s per phase)...")
        results = probe_nodes(
            subscription.nodes, timeout=args.timeout, workers=args.workers, geo=args.geo,
        )
        config = render_config(results)
        report = render_report(results, subscription.issues)
        for path, text in ((args.output, config), (args.report, report)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        working = sum(result.working for result in results)
        print(f"Total: {len(results)} | Working: {working} | Dead: {len(results) - working}")
        print(f"Config: {args.output}\nReport: {args.report}")
        if not working:
            print("No working nodes. Auto rejects traffic; select DIRECT manually if needed.", file=sys.stderr)
        return 0
    except (SubscriptionError, OSError) as exc:
        print(f"nodepilot: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("nodepilot: interrupted", file=sys.stderr)
        return 130
