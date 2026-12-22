"""Bounds-checked ELF metadata reader. Input files are never executed."""

from __future__ import annotations

import struct

from .models import BinaryError, BinaryInfo

ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 1
ET_EXEC = 2
ET_DYN = 3
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

MACHINES = {
    3: "i386",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


def _span(data: bytes, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise BinaryError("Truncated ELF " + label + ".")
    return data[offset : offset + size]


def parse_binary(data: bytes) -> BinaryInfo:
    """Extract loader and common hardening metadata from a little/big-endian ELF."""
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise BinaryError("Input is not an ELF file.")
    elf_class, encoding = data[4], data[5]
    if elf_class not in (1, 2):
        raise BinaryError("Unsupported ELF class; expected ELF32 or ELF64.")
    if encoding not in (1, 2):
        raise BinaryError("Unsupported ELF byte order.")
    if data[6] != 1:
        raise BinaryError("Unsupported ELF identification version.")

    bits = 32 if elf_class == 1 else 64
    endian = "<" if encoding == 1 else ">"
    header_size = 52 if bits == 32 else 64
    _span(data, 0, header_size, "header")
    header_format = endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    fields = struct.unpack_from(header_format, data, 16)
    elf_kind, machine, version = fields[0], fields[1], fields[2]
    entry, ph_offset, declared_size, ph_entry_size, ph_count = fields[3], fields[4], fields[7], fields[8], fields[9]
    if version != 1 or declared_size != header_size:
        raise BinaryError("Invalid ELF version or header size.")
    ph_format = endian + ("IIIIIIII" if bits == 32 else "IIQQQQQQ")
    ph_min_size = 32 if bits == 32 else 56
    if ph_count in (0, 0xFFFF) or ph_entry_size < ph_min_size or ph_offset < header_size:
        raise BinaryError("Unsupported or invalid ELF program-header table.")
    table_size = ph_count * ph_entry_size
    _span(data, ph_offset, table_size, "program-header table")

    loads: list[tuple[int, int, int]] = []
    dynamic_ranges: list[tuple[int, int]] = []
    interpreter: str | None = None
    has_relro = False
    stack_flags: int | None = None
    for index in range(ph_count):
        position = ph_offset + index * ph_entry_size
        values = struct.unpack_from(ph_format, data, position)
        if bits == 32:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = values
        else:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = values
        if p_type == PT_LOAD:
            if p_filesz > p_memsz:
                raise BinaryError("ELF load segment file size exceeds its memory size.")
            _span(data, p_offset, p_filesz, "load segment")
            loads.append((p_offset, p_vaddr, p_filesz))
        elif p_type == PT_DYNAMIC:
            _span(data, p_offset, p_filesz, "dynamic section")
            dynamic_ranges.append((p_offset, p_filesz))
        elif p_type == PT_INTERP:
            raw = _span(data, p_offset, p_filesz, "interpreter")
            interpreter = raw.split(b"\0", 1)[0].decode("utf-8", errors="replace") or None
        elif p_type == PT_GNU_STACK:
            stack_flags = p_flags
        elif p_type == PT_GNU_RELRO:
            has_relro = True

    dynamic_format = endian + ("iI" if bits == 32 else "qQ")
    dynamic_size = struct.calcsize(dynamic_format)
    dynamic: list[tuple[int, int]] = []
    for offset, size in dynamic_ranges:
        if size % dynamic_size:
            raise BinaryError("Malformed ELF dynamic section size.")
        terminated = False
        for cursor in range(offset, offset + size, dynamic_size):
            tag, value = struct.unpack_from(dynamic_format, data, cursor)
            if tag == DT_NULL:
                terminated = True
                break
            dynamic.append((tag, value))
        if not terminated:
            raise BinaryError("Unterminated ELF dynamic section.")

    bind_now = any(tag == DT_BIND_NOW for tag, _ in dynamic)
    bind_now = bind_now or any(tag == DT_FLAGS and value & DF_BIND_NOW for tag, value in dynamic)
    bind_now = bind_now or any(tag == DT_FLAGS_1 and value & DF_1_NOW for tag, value in dynamic)
    if not has_relro:
        relro = "none"
    else:
        relro = "full" if bind_now else "partial"

    needed_offsets = [value for tag, value in dynamic if tag == DT_NEEDED]
    string_address = next((value for tag, value in dynamic if tag == DT_STRTAB), None)
    string_size = next((value for tag, value in dynamic if tag == DT_STRSZ), None)
    needed: list[str] = []
    if needed_offsets:
        if string_address is None or string_size is None:
            raise BinaryError("ELF DT_NEEDED entries are missing their string table.")
        string_file_offset: int | None = None
        for file_offset, virtual_address, file_size in loads:
            if virtual_address <= string_address and string_size <= file_size - (string_address - virtual_address):
                string_file_offset = file_offset + string_address - virtual_address
                break
        if string_file_offset is None:
            raise BinaryError("ELF dynamic string table is outside file-backed load segments.")
        strings = _span(data, string_file_offset, string_size, "dynamic string table")
        for value in needed_offsets:
            if value >= len(strings):
                raise BinaryError("ELF DT_NEEDED offset is outside its string table.")
            name = strings[value:].split(b"\0", 1)[0].decode("utf-8", errors="replace")
            if not name:
                raise BinaryError("ELF DT_NEEDED entry is empty.")
            needed.append(name)

    if stack_flags is None:
        nx = "unknown"
    else:
        nx = "disabled" if stack_flags & PF_X else "enabled"
    if elf_kind == ET_DYN:
        kind = "DYN (PIE/shared object)"
    elif elf_kind == ET_EXEC:
        kind = "EXEC"
    else:
        kind = "other (%d)" % elf_kind
    arch = MACHINES.get(machine, "machine-%d" % machine)
    canary = "symbol string detected" if b"__stack_chk_fail" in data or b"__stack_chk_guard" in data else "not detected"
    return BinaryInfo(
        architecture=arch,
        bits=bits,
        byte_order="little-endian" if encoding == 1 else "big-endian",
        elf_type=kind,
        entry_point=entry,
        interpreter=interpreter,
        nx=nx,
        relro=relro,
        stack_canary=canary,
        needed_libraries=tuple(needed),
    )
