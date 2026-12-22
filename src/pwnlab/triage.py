"""Static triage and conservative nearby libc/loader discovery."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .elf import parse_binary
from .models import BinaryError, BinaryInfo, TriageResult


def inspect_path(path: Path) -> tuple[bytes, BinaryInfo]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise BinaryError("Cannot read %s: %s" % (path, exc)) from exc
    return data, parse_binary(data)


def _compatible_elf(path: Path, architecture: str, bits: int) -> bool:
    try:
        info = parse_binary(path.read_bytes())
    except (OSError, BinaryError):
        return False
    return info.architecture == architecture and info.bits == bits


def discover_runtime_files(binary: Path, architecture: str, bits: int, interpreter: str | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    directories = {binary.parent, binary.parent / "lib"}
    if interpreter:
        interpreter_path = Path(interpreter)
        directories.add(interpreter_path.parent)

    multiarch = {
        "x86_64": "x86_64-linux-gnu",
        "i386": "i386-linux-gnu",
        "aarch64": "aarch64-linux-gnu",
        "arm": "arm-linux-gnueabihf",
        "riscv": "riscv64-linux-gnu" if bits == 64 else "riscv32-linux-gnu",
    }.get(architecture)
    if multiarch:
        directories.update((Path("/lib") / multiarch, Path("/usr/lib") / multiarch))
    directories.update((Path("/lib"), Path("/lib64"), Path("/usr/lib"), Path("/usr/lib64")))

    libc: dict[str, Path] = {}
    loaders: dict[str, Path] = {}
    for directory in directories:
        if not directory.is_dir():
            continue
        for pattern in ("libc.so*", "libc-*.so*"):
            for candidate in directory.glob(pattern):
                if candidate.is_file() and _compatible_elf(candidate, architecture, bits):
                    libc[str(candidate.resolve())] = candidate.resolve()
        for pattern in ("ld-linux*.so*", "ld-*.so*", "ld.so*"):
            for candidate in directory.glob(pattern):
                if candidate.is_file() and _compatible_elf(candidate, architecture, bits):
                    loaders[str(candidate.resolve())] = candidate.resolve()
    return tuple(sorted(libc)), tuple(sorted(loaders))


def triage(path: Path) -> TriageResult:
    data, raw_info = inspect_path(path)
    libc, loaders = discover_runtime_files(
        path.resolve(), raw_info.architecture, raw_info.bits, raw_info.interpreter
    )
    return TriageResult(hashlib.sha256(data).hexdigest(), raw_info, libc, loaders)
