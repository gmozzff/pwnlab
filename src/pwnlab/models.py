"""Immutable data returned by pwnlab's static ELF inspection."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


class BinaryError(ValueError):
    """Raised when an input is not a supported, well-formed ELF file."""


@dataclass(frozen=True)
class BinaryInfo:
    architecture: str
    bits: int
    byte_order: str
    elf_type: str
    entry_point: int
    interpreter: str | None
    nx: str
    relro: str
    stack_canary: str
    needed_libraries: tuple[str, ...]
    build_id: str | None = None
    rpath: tuple[str, ...] = ()
    runpath: tuple[str, ...] = ()
    glibc_banner: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["entry_point"] = hex(self.entry_point)
        result["needed_libraries"] = list(self.needed_libraries)
        result["rpath"] = list(self.rpath)
        result["runpath"] = list(self.runpath)
        return result


@dataclass(frozen=True)
class TriageResult:
    sha256: str
    info: BinaryInfo
    libc_candidates: tuple[str, ...]
    loader_candidates: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "binary": self.info.to_dict(),
            "libc_candidates": list(self.libc_candidates),
            "loader_candidates": list(self.loader_candidates),
        }
