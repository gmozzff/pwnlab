# Changelog

All notable changes to this project are documented here.

## [0.1.0] - 2026-12-22

### Added

- Bounds-checked ELF32/ELF64 metadata triage with interpreter, dependencies, NX, and RELRO reporting.
- Nearby libc and dynamic-loader candidate discovery without running the challenge.
- LOCAL/GDB/REMOTE pwntools starter and Dockerfile generation with optional exact libc/loader copies.
- Synthetic ELF, malformed input, and CLI integration tests.
