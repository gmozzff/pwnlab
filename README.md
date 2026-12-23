# pwnlab

Offline ELF triage and starter workspace generation for authorized binary exploitation CTFs and labs. The CLI inspects files without executing them, then can create a pwntools `solve.py`, a Dockerfile, a binary copy, and a JSON manifest.

## Features

- Dependency-free ELF32/ELF64 header and program-header parsing.
- Reports architecture, interpreter, needed libraries, NX stack, RELRO, PIE/shared-object type, and a cautious stack-canary string heuristic.
- Searches nearby/common Linux library directories for compatible libc and loader ELF files.
- Generates local, GDB, or explicit remote pwntools starters.
- Copies a user-selected libc/loader pair into the output and configures the generated Dockerfile to launch through that loader.

## Scope and safety

Use pwnlab only for binaries and endpoints you are authorized to analyze. Triage never executes a challenge, invokes `ldd`, or connects to the network. `init` copies the selected binary and optional libraries into the chosen output folder. Remote mode only writes a template; it does not open a connection.

## Supported inputs

The parser supports ELF32 and ELF64 in either byte order. It recognizes common i386, ARM, x86-64, AArch64, and RISC-V machine IDs; unknown machine IDs are still reported. Extended program-header counts are rejected. Runtime-file pairing requires matching reported architecture and bitness.

## Architecture

`src/pwnlab/elf.py` reads bounded ELF metadata and dynamic tags. `triage.py` discovers compatible local runtime candidates. `scaffold.py` renders the solver, Dockerfile, and manifest. `cli.py` validates arguments and prints reports. None of these modules launches the challenge binary.

## Installation

Requires Python 3.9 or newer. Install from a checkout:

```sh
python -m pip install .
```

The pwnlab package itself has no third-party dependencies. A generated `solve.py` imports pwntools; install pwntools separately in the environment where you intend to run that solver.

## CLI

```text
pwnlab triage BINARY [--format {text,json}]
pwnlab init BINARY [-o DIRECTORY] [--mode {local,gdb,remote}]
                 [--host HOST --port PORT] [--libc FILE --ld FILE] [--force]
```

`triage` exits `0` on success and `1` on I/O or malformed-input errors. Invalid arguments use argparse status `2`. `init` requires `--host` and `--port` for remote mode, accepts ports from 1 through 65535, and never connects to that endpoint. Existing generated files require `--force` before replacement.

## Examples

Inspect hardening and runtime requirements:

```sh
pwnlab triage ./challenge
pwnlab triage ./challenge --format json
```

Create local and GDB templates:

```sh
pwnlab init ./challenge --output work-local --mode local
pwnlab init ./challenge --output work-gdb --mode gdb
```

Generate a remote template and bind it to a supplied CTF endpoint:

```sh
pwnlab init ./challenge --output work-remote --mode remote --host ctf.example.org --port 31337
```

Copy an exact glibc runtime pair into the workspace:

```sh
pwnlab init ./challenge --output work-pinned --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2
```

The generated Dockerfile uses the copied loader and libc when a matching pair is supplied. Without them, it uses the Ubuntu 24.04 runtime. Review the Dockerfile and dependencies before building it.

## Generated files

- `challenge`: copy of the selected ELF binary.
- `solve.py`: pwntools starter with LOCAL/GDB/REMOTE selection and an interactive handoff.
- `Dockerfile`: container starter; an explicitly selected loader/libc pair is invoked when provided.
- `pwnlab.json`: source hash, triage details, mode, and copied runtime filenames.
- `libc.so.6` and `ld.so`: present only when supplied as a compatible pair.

## Runtime discovery and limits

Candidate discovery checks the challenge directory, its `lib` subdirectory, the interpreter directory, and common Linux library paths. Candidates must parse as ELF and match architecture/bitness. Finding a file does not prove it is the challenge's intended runtime; use `--libc` and `--ld` to select exact files.

NX and RELRO come from program headers and dynamic tags. PIE/shared-object classification uses the ELF type. Canary detection searches for common symbol strings, so a missing string is inconclusive and a present string is not proof that every function is protected. The generated Ubuntu base image and system packages are not fully content-pinned; supplying exact runtime files pins the glibc pair used for challenge launch.

## Testing

```sh
python -m unittest discover -s tests -v
```

Install the development extra to run Ruff and the suite. Tests use synthetic ELF fixtures to cover dependencies, interpreter, hardening flags, malformed/truncated headers, output generation, and CLI behavior. CI runs Ruff, tests, and a wheel build on Python 3.9–3.13. No CTF binary is needed or included.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and review expectations. Keep parser changes bounds-checked and add synthetic tests for new ELF cases.

## Roadmap

- Add section/symbol summaries and stronger canary detection from dynamic symbols.
- Add optional QEMU command generation for cross-architecture labs.
- Add a Docker build smoke test using redistributable synthetic fixtures.

## License

Released under the [MIT License](LICENSE).

## Local Verification

Run the unit test suite with the Python standard library only:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
