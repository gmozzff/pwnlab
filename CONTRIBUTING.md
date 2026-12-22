# Contributing

Contributions that improve safe static triage and make generated files clearer are welcome.

## Development setup

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]"
python -m ruff check .
python -m unittest discover -s tests -v
```

The package has no runtime dependencies. Generated `solve.py` files use pwntools and are separate from the pwnlab CLI dependency set.

## Change expectations

- Do not execute an analyzed challenge binary as part of triage.
- Keep ELF reads bounds-checked and add malformed-input tests.
- Explain heuristic limitations and ensure generated templates contain no credentials.
- Do not include challenge binaries without permission to redistribute them.
- Use concise English commit messages and include verification details in pull requests.
