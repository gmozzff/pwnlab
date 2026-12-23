"""Command-line interface for pwnlab."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .models import BinaryError, TriageResult
from .scaffold import DEFAULT_BASE_IMAGE, DEFAULT_GDB_SCRIPT, create_scaffold
from .triage import triage


def _text_report(result: TriageResult) -> str:
    info = result.info
    lines = [
        f"pwnlab {__version__} :: {info.bits}-bit {info.architecture} :: {info.elf_type}",
        "SHA-256: " + result.sha256,
        f"Entry: {hex(info.entry_point)} | NX: {info.nx} | RELRO: {info.relro} | Canary: {info.stack_canary}",
        "Interpreter: %s" % (info.interpreter or "not present"),
        "Needed libraries: %s" % (", ".join(info.needed_libraries) or "none found"),
    ]
    if info.build_id:
        lines.append("Build-ID: " + info.build_id)
    if info.rpath:
        lines.append("RPATH: " + ":".join(info.rpath))
    if info.runpath:
        lines.append("RUNPATH: " + ":".join(info.runpath))
    if info.glibc_banner:
        lines.append("glibc banner: " + info.glibc_banner)
    lines.append("libc candidates:")
    lines.extend("  " + path for path in result.libc_candidates)
    if not result.libc_candidates:
        lines.append("  none found nearby")
    lines.append("loader candidates:")
    lines.extend("  " + path for path in result.loader_candidates)
    if not result.loader_candidates:
        lines.append("  none found nearby")
    lines.append("Note: stack-canary detection is a symbol-string heuristic; absence is inconclusive.")
    return "\n".join(lines)


def _markdown_report(result: TriageResult) -> str:
    info = result.info
    lines = [
        f"# pwnlab {__version__} Triage Report",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| Architecture | `{info.bits}-bit {info.architecture}` ({info.byte_order}) |",
        f"| ELF Type | `{info.elf_type}` |",
        f"| Entry Point | `{hex(info.entry_point)}` |",
        f"| SHA-256 | `{result.sha256}` |",
        f"| NX | `{info.nx}` |",
        f"| RELRO | `{info.relro}` |",
        f"| Stack Canary | `{info.stack_canary}` |",
        f"| Interpreter | `{info.interpreter or 'not present'}` |",
        f"| Needed Libraries | `{', '.join(info.needed_libraries) or 'none found'}` |",
    ]
    if info.build_id:
        lines.append(f"| GNU Build-ID | `{info.build_id}` |")
    if info.rpath:
        lines.append(f"| RPATH | `{':'.join(info.rpath)}` |")
    if info.runpath:
        lines.append(f"| RUNPATH | `{':'.join(info.runpath)}` |")
    if info.glibc_banner:
        lines.append(f"| glibc Banner | `{info.glibc_banner}` |")
    lines.extend(["", "## Nearby Runtime Candidates", ""])
    lines.append(f"- **libc**: {', '.join(f'`{p}`' for p in result.libc_candidates) or 'none found nearby'}")
    lines.append(f"- **loader**: {', '.join(f'`{p}`' for p in result.loader_candidates) or 'none found nearby'}")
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
    inspect.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    init = commands.add_parser("init", help="Generate solve.py, Dockerfile, manifest, and a local binary copy.")
    init.add_argument("binary", help="Path to the authorized CTF/lab ELF binary.")
    init.add_argument("-o", "--output", default="pwnlab-work", help="Output directory (default: ./pwnlab-work).")
    init.add_argument("--mode", choices=("local", "gdb", "remote"), default="local")
    init.add_argument("--host", help="Remote template host; required with --mode remote.")
    init.add_argument("--port", type=int, help="Remote template port; required with --mode remote (1-65535).")
    init.add_argument("--libc", help="Exact libc ELF to copy into the generated workspace.")
    init.add_argument("--ld", help="Matching dynamic loader ELF to copy into the workspace.")
    init.add_argument("--base-image", default=DEFAULT_BASE_IMAGE, help="Docker base image (default: ubuntu:24.04).")
    init.add_argument("--gdb-script", default=DEFAULT_GDB_SCRIPT, help="GDB commands embedded in solve.py.")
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
            if args.format == "json":
                output = json.dumps(result.to_dict(), indent=2)
            elif args.format == "markdown":
                output = _markdown_report(result)
            else:
                output = _text_report(result)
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
                base_image=args.base_image,
                gdb_script=args.gdb_script,
            )
            print(_text_report(result))
            print(f"\nCreated workspace: {Path(args.output).expanduser().resolve()}")
    except (OSError, BinaryError, ValueError) as exc:
        print(f"pwnlab: error: {exc}", file=sys.stderr)
        return 1
    return 0
