"""Command-line interface for pwnlab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .models import BinaryError, TriageResult
from .scaffold import create_scaffold
from .triage import triage


def _text_report(result: TriageResult) -> str:
    info = result.info
    lines = [
        "pwnlab %s :: %s-bit %s :: %s" % (__version__, info.bits, info.architecture, info.elf_type),
        "SHA-256: " + result.sha256,
        "Entry: %s | NX: %s | RELRO: %s | Canary: %s"
        % (hex(info.entry_point), info.nx, info.relro, info.stack_canary),
        "Interpreter: %s" % (info.interpreter or "not present"),
        "Needed libraries: %s" % (", ".join(info.needed_libraries) or "none found"),
        "libc candidates:",
    ]
    lines.extend("  " + path for path in result.libc_candidates)
    if not result.libc_candidates:
        lines.append("  none found nearby")
    lines.append("loader candidates:")
    lines.extend("  " + path for path in result.loader_candidates)
    if not result.loader_candidates:
        lines.append("  none found nearby")
    lines.append("Note: stack-canary detection is a symbol-string heuristic; absence is inconclusive.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwnlab",
        description="Statically triage a local ELF and generate a CTF starter workspace; never executes the binary.",
    )
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("triage", help="Inspect ELF metadata and nearby libc/loader candidates.")
    inspect.add_argument("binary", help="Path to an ELF binary or shared library.")
    inspect.add_argument("--format", choices=("text", "json"), default="text")

    init = commands.add_parser("init", help="Generate solve.py, Dockerfile, manifest, and a local binary copy.")
    init.add_argument("binary", help="Path to the authorized CTF/lab ELF binary.")
    init.add_argument("-o", "--output", default="pwnlab-work", help="Output directory (default: ./pwnlab-work).")
    init.add_argument("--mode", choices=("local", "gdb", "remote"), default="local")
    init.add_argument("--host", help="Remote template host; required with --mode remote.")
    init.add_argument("--port", type=int, help="Remote template port; required with --mode remote (1-65535).")
    init.add_argument("--libc", help="Exact libc ELF to copy into the generated workspace.")
    init.add_argument("--ld", help="Matching dynamic loader ELF to copy into the workspace.")
    init.add_argument("--force", action="store_true", help="Replace existing generated files in the output directory.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "init":
        if args.mode == "remote":
            if not args.host or args.port is None:
                parser.error("--mode remote requires non-empty --host and --port")
            if not 1 <= args.port <= 65535:
                parser.error("--port must be between 1 and 65535")
        elif args.host is not None or args.port is not None:
            parser.error("--host and --port can only be used with --mode remote")

    try:
        if args.command == "triage":
            result = triage(Path(args.binary))
            output = json.dumps(result.to_dict(), indent=2) if args.format == "json" else _text_report(result)
            print(output)
        else:
            result = create_scaffold(
                Path(args.binary),
                Path(args.output),
                args.mode,
                host=args.host,
                port=args.port,
                libc=Path(args.libc) if args.libc else None,
                loader=Path(args.ld) if args.ld else None,
                force=args.force,
            )
            print(_text_report(result))
            print("\nCreated workspace: %s" % Path(args.output).expanduser().resolve())
    except (OSError, BinaryError, ValueError) as exc:
        print("pwnlab: error: %s" % exc, file=sys.stderr)
        return 1
    return 0
