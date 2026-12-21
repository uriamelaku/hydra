# Contributing to Hydra

Read [CLAUDE.md](CLAUDE.md) for this repository’s coding conventions before making changes.
[PLAN.md](PLAN.md) describes the overall design.

## Development environment

With Python 3.12, run `make setup` from the repository root. Activate the environment
with `source .venv/bin/activate` in each shell you use for development and commits.

## Checks

Run `make test` for the test suite. Run `make lint` to format files with Ruff,
check lint rules, and type-check the package with mypy.

## Commits

Run `pip install pre-commit && pre-commit install` once in the active environment.
Each commit checks formatting, lint rules, and types without rewriting files.

- Small, focused commits with present-tense messages: `add scope gate`, `wire auth head`.
