"""Synthetic ELF, malformed-input, and CLI integration tests."""

from __future__ import annotations

import io
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from pwnlab.cli import main
from pwnlab.elf import parse_binary
from pwnlab.models import BinaryError


def _elf64_fixture() -> bytes:
    payload = bytearray(256)
    interpreter = b"/lib64/ld-linux-x86-64.so.2\0"
    payload[16 : 16 + len(interpreter)] = interpreter
    strings = b"\0libc.so.6\0"
    payload[64 : 64 + len(strings)] = strings
    dynamic_entries = ((1, 1), (5, 0x400000 + 64), (10, len(strings)), (30, 8), (0, 0))
    for index, entry in enumerate(dynamic_entries):
        struct.pack_into("<qQ", payload, 96 + index * 16, *entry)
    payload[184 : 184 + len(b"__stack_chk_fail\0")] = b"__stack_chk_fail\0"

    segment_offset = 64 + 5 * 56
    ident = b"\x7fELF" + bytes((2, 1, 1)) + (b"\0" * 9)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0x400000, 64, 0, 0, 64, 56, 5, 0, 0, 0
    )
    programs = (
        (1, 5, segment_offset, 0x400000, 0, len(payload), len(payload), 0x1000),
        (2, 6, segment_offset + 96, 0x400000 + 96, 0, 80, 80, 8),
        (3, 4, segment_offset + 16, 0x400000 + 16, 0, len(interpreter), len(interpreter), 1),
        (0x6474E551, 6, 0, 0, 0, 0, 0, 16),
        (0x6474E552, 4, segment_offset + 96, 0x400000 + 96, 0, 16, 16, 8),
    )
    program_headers = b"".join(struct.pack("<IIQQQQQQ", *program) for program in programs)
    return header + program_headers + payload


def _elf32_big_endian_fixture() -> bytes:
    ident = b"\x7fELF" + bytes((1, 2, 1)) + (b"\0" * 9)
    header = struct.pack(">16sHHIIIIIHHHHHH", ident, 2, 3, 1, 0x1000, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    program = struct.pack(">IIIIIIII", 1, 84, 0x1000, 0, 3, 3, 5, 4)
    return header + program + b"\x90\xc3\x00"


class TestELFParser(unittest.TestCase):
    def test_dynamic_metadata_and_hardening(self) -> None:
        info = parse_binary(_elf64_fixture())
        self.assertEqual((info.architecture, info.bits), ("x86_64", 64))
        self.assertIn("PIE", info.elf_type)
        self.assertEqual(info.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(info.needed_libraries, ("libc.so.6",))
        self.assertEqual((info.nx, info.relro), ("enabled", "full"))
        self.assertEqual(info.stack_canary, "symbol string detected")

    def test_partial_and_missing_relro_and_executable_stack(self) -> None:
        raw = bytearray(_elf64_fixture())
        dynamic_offset = 64 + 5 * 56 + 96
        struct.pack_into("<qQ", raw, dynamic_offset + 3 * 16, 30, 0)
        info = parse_binary(bytes(raw))
        self.assertEqual(info.relro, "partial")

        no_relro = bytearray(_elf64_fixture())
        struct.pack_into("<I", no_relro, 64 + 4 * 56, 0)
        struct.pack_into("<I", no_relro, 64 + 3 * 56 + 4, 7)
        info = parse_binary(bytes(no_relro))
        self.assertEqual((info.relro, info.nx), ("none", "disabled"))

    def test_elf32_big_endian(self) -> None:
        info = parse_binary(_elf32_big_endian_fixture())
        self.assertEqual((info.architecture, info.bits, info.byte_order), ("i386", 32, "big-endian"))
        self.assertEqual((info.nx, info.relro), ("unknown", "none"))

    def test_malformed_and_truncated_inputs_are_rejected(self) -> None:
        fixture = _elf64_fixture()
        for end in range(len(fixture)):
            with self.subTest(length=end), self.assertRaises(BinaryError):
                parse_binary(fixture[:end])
        with self.assertRaises(BinaryError):
            parse_binary(b"not an ELF")

    def test_deterministic_malformed_header_fuzz(self) -> None:
        rng = random.Random(0xF00D)
        offsets = (4, 5, 6, 18, 32, 52, 54, 56, 64, 68, 72, 440)
        for _ in range(256):
            candidate = bytearray(_elf64_fixture())
            candidate[rng.choice(offsets)] = rng.randrange(256)
            try:
                info = parse_binary(bytes(candidate))
            except BinaryError:
                continue
            self.assertIn(info.bits, (32, 64))


    def test_build_id_runpath_and_glibc_banner(self) -> None:
        payload = bytearray(512)
        strings = b"\0libc.so.6\0$ORIGIN/lib:/opt/pwn\0/usr/local/lib\0"
        payload[64 : 64 + len(strings)] = strings
        dynamic_entries = (
            (1, 1),
            (5, 0x400000 + 64),
            (10, len(strings)),
            (15, 11),
            (29, 32),
            (0, 0),
        )
        for index, entry in enumerate(dynamic_entries):
            struct.pack_into("<qQ", payload, 128 + index * 16, *entry)
        build_id_bytes = bytes.fromhex("deadbeef0123456789abcdef")
        note = struct.pack("<III", 4, len(build_id_bytes), 3) + b"GNU\0" + build_id_bytes
        payload[256 : 256 + len(note)] = note
        banner = b"GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) stable release version 2.39.\0"
        payload[320 : 320 + len(banner)] = banner

        segment_offset = 64 + 3 * 56
        ident = b"\x7fELF" + bytes((2, 1, 1)) + (b"\0" * 9)
        header = struct.pack(
            "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0x400000, 64, 0, 0, 64, 56, 3, 0, 0, 0
        )
        programs = (
            (1, 5, segment_offset, 0x400000, 0, len(payload), len(payload), 0x1000),
            (2, 6, segment_offset + 128, 0x400000 + 128, 0, 96, 96, 8),
            (4, 4, segment_offset + 256, 0x400000 + 256, 0, len(note), len(note), 4),
        )
        raw = header + b"".join(struct.pack("<IIQQQQQQ", *p) for p in programs) + payload
        info = parse_binary(raw)
        self.assertEqual(info.build_id, "deadbeef0123456789abcdef")
        self.assertEqual(info.rpath, ("$ORIGIN/lib", "/opt/pwn"))
        self.assertEqual(info.runpath, ("/usr/local/lib",))
        self.assertIn("release version 2.39", info.glibc_banner or "")

class TestCLI(unittest.TestCase):
    def test_triage_json_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "challenge"
            binary.write_bytes(_elf64_fixture())
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(["triage", str(binary), "--format", "json"]), 0)
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["binary"]["needed_libraries"], ["libc.so.6"])
            self.assertEqual(len(report["sha256"]), 64)

    def test_remote_init_generates_files_without_connecting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fixture.elf"
            output = Path(tmp) / "workspace"
            binary.write_bytes(_elf64_fixture())
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(
                    main(
                        [
                            "init",
                            str(binary),
                            "--output",
                            str(output),
                            "--mode",
                            "remote",
                            "--host",
                            "ctf.example.org",
                            "--port",
                            "31337",
                        ]
                    ),
                    0,
                )
            self.assertTrue((output / "challenge").is_file())
            solve = (output / "solve.py").read_text(encoding="utf-8")
            compile(solve, str(output / "solve.py"), "exec")
            self.assertIn('DEFAULT_MODE = "remote"', solve)
            self.assertIn('REMOTE_HOST = "ctf.example.org"', solve)
            self.assertIn("remote(REMOTE_HOST, REMOTE_PORT)", solve)
            dockerfile = (output / "Dockerfile").read_text(encoding="utf-8")
            self.assertIn("ubuntu:24.04", dockerfile)
            manifest = json.loads((output / "pwnlab.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["remote_port"], 31337)

    def test_exact_runtime_files_are_copied_and_selected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "challenge.elf"
            libc = Path(tmp) / "custom-libc.so.6"
            loader = Path(tmp) / "custom-ld.so"
            output = Path(tmp) / "workspace"
            fixture = _elf64_fixture()
            binary.write_bytes(fixture)
            libc.write_bytes(fixture)
            loader.write_bytes(fixture)
            self.assertEqual(
                main(["init", str(binary), "-o", str(output), "--libc", str(libc), "--ld", str(loader)]), 0
            )
            self.assertEqual((output / "libc.so.6").read_bytes(), fixture)
            self.assertEqual((output / "ld.so").read_bytes(), fixture)
            self.assertIn('"/challenge/ld.so"', (output / "Dockerfile").read_text(encoding="utf-8"))
            self.assertTrue(json.loads((output / "pwnlab.json").read_text(encoding="utf-8"))["exact_runtime_files_copied"])

    def test_existing_output_requires_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fixture.elf"
            output = Path(tmp) / "workspace"
            binary.write_bytes(_elf64_fixture())
            self.assertEqual(main(["init", str(binary), "-o", str(output)]), 0)
            original = (output / "solve.py").read_text(encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(main(["init", str(binary), "-o", str(output)]), 1)
            self.assertEqual((output / "solve.py").read_text(encoding="utf-8"), original)
            self.assertIn("use --force", stderr.getvalue())

    def test_remote_mode_requires_explicit_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fixture.elf"
            binary.write_bytes(_elf64_fixture())
            stderr = io.StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
                main(["init", str(binary), "--mode", "remote"])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("requires non-empty --host and --port", stderr.getvalue())

    def test_module_command_end_to_end(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fixture.elf"
            binary.write_bytes(_elf64_fixture())
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(root / "src")
            result = subprocess.run(
                [sys.executable, "-m", "pwnlab", "triage", str(binary), "--format", "json"],
                cwd=str(root),
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["binary"]["architecture"], "x86_64")


    def test_triage_markdown_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "challenge"
            binary.write_bytes(_elf64_fixture())
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(["triage", str(binary), "--format", "markdown"]), 0)
            rendered = stdout.getvalue()
            self.assertIn("# pwnlab", rendered)
            self.assertIn("| Architecture |", rendered)
            self.assertIn("`libc.so.6`", rendered)

    def test_custom_base_image_gdb_script_and_pinned_solver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "challenge.elf"
            libc = Path(tmp) / "libc.so.6"
            loader = Path(tmp) / "ld.so"
            output = Path(tmp) / "workspace"
            fixture = _elf64_fixture()
            binary.write_bytes(fixture)
            libc.write_bytes(fixture)
            loader.write_bytes(fixture)
            self.assertEqual(
                main(
                    [
                        "init",
                        str(binary),
                        "-o",
                        str(output),
                        "--libc",
                        str(libc),
                        "--ld",
                        str(loader),
                        "--base-image",
                        "ubuntu:22.04",
                        "--gdb-script",
                        "b *main+4\nc",
                    ]
                ),
                0,
            )
            solve = (output / "solve.py").read_text(encoding="utf-8")
            compile(solve, str(output / "solve.py"), "exec")
            self.assertIn('LIBC = ELF("./libc.so.6", checksec=False)', solve)
            self.assertIn('CMD = ["./ld.so", "--library-path", ".", BINARY]', solve)
            self.assertIn("b *main+4", solve)
            dockerfile = (output / "Dockerfile").read_text(encoding="utf-8")
            self.assertIn("FROM ubuntu:22.04", dockerfile)
            manifest = json.loads((output / "pwnlab.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["docker_base_image"], "ubuntu:22.04")

if __name__ == "__main__":
    unittest.main()
