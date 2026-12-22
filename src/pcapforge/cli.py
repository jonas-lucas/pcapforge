"""Command-line interface for pcapforge."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pcapforge import __version__
from pcapforge.core.engine import ForensicEngine
from pcapforge.core.registry import build_default_registry
from pcapforge.exporters import export_json, export_markdown, export_text


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="pcapforge",
        description="Modular PCAP forensics and Root-me challenge dissector.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("pcap", nargs="?", type=Path, help="Path to the PCAP/PCAPNG file.")
    parser.add_argument(
        "-m",
        "--module",
        action="append",
        dest="modules",
        help="Module slug to run (can be specified multiple times).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--reveal-secrets",
        action="store_true",
        help="Expose raw reconstructed credentials/secrets instead of masking them.",
    )
    parser.add_argument(
        "--list-modules",
        action="store_true",
        help="List available dissector modules and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    registry = build_default_registry()

    if args.list_modules:
        for mod in registry.list_modules():
            meta = mod.metadata
            print(f"{meta.slug} ({meta.id}) - {meta.name} [{', '.join(meta.protocols)}]")
        return 0

    if args.pcap is None:
        parser.error("the following arguments are required: pcap")

    engine = ForensicEngine(registry=registry)
    try:
        result = engine.run(args.pcap, module_slugs=args.modules)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(export_json(result, reveal_secrets=args.reveal_secrets))
    elif args.format == "markdown":
        print(export_markdown(result, reveal_secrets=args.reveal_secrets))
    else:
        print(export_text(result, reveal_secrets=args.reveal_secrets))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
