# Task for Codex — developer tooling (no security-testing logic involved)

This task is pure developer-experience / build tooling for a Python project.
It does not involve writing any attack, scanning, or security-testing logic —
you are only adding standard project scaffolding (pre-commit hooks, a
Makefile, and contributor docs) around an existing codebase. You will not
need to read or understand what the application itself does.

You are working in parallel with another AI session that is extending the
application logic. To avoid collisions, **follow this file exactly** and stay
inside the scope below.

## Before you touch anything

1. `git pull` to get the latest `main`.
2. Skim `CLAUDE.md` only for its two command lines under "Format & lint before
   commit" and "How to run" — you need those commands, nothing else.
3. Create and work on your own branch:
   ```
   git checkout -b codex/dev-tooling
   ```
   **Never commit or push directly to `main`.** Push only to
   `codex/dev-tooling`. The repo owner will merge it later.

## The task: three small, independent additions

### 1. Pre-commit hooks

Add a `.pre-commit-config.yaml` at the repo root that runs, on every commit:
- `ruff format --check .`
- `ruff check .`
- `mypy hydra`

Use the standard `pre-commit` framework conventions (e.g. the `ruff-pre-commit`
and a local `mypy` hook, or whatever is idiomatic — use your best judgment,
this is generic Python tooling). Add one paragraph to a new `CONTRIBUTING.md`
(see below) explaining how to install it: `pip install pre-commit && pre-commit install`.

### 2. A Makefile

Add a `Makefile` at the repo root with these targets, each just wrapping an
existing command (look at `CLAUDE.md`'s "How to run" section and
`requirements.txt` for exact commands — do not invent new functionality):

- `make setup` — create a venv and `pip install -r requirements.txt`
- `make test` — `pytest -q`
- `make lint` — `ruff format . && ruff check . && mypy hydra`
- `make demo` — start the bundled demo app with uvicorn on port 3000
  (`uvicorn demo.vulnerable_app:app --port 3000`)
- `make run` — run the CLI terminal view against `http://localhost:3000`
- `make dashboard` — run the CLI with `--dashboard` against
  `http://localhost:3000`

Keep each target to one or two lines. Do not add logic beyond invoking the
existing commands.

### 3. CONTRIBUTING.md

Add a `CONTRIBUTING.md` at the repo root covering, briefly (this is a
developer-experience doc, not a design doc — keep it short, a few short
sections):
- How to set up a dev environment (`make setup`, or the manual venv steps).
- How to run tests, lint, and type-checking (`make test`, `make lint`).
- The pre-commit hook setup from item 1.
- A one-paragraph pointer to `CLAUDE.md` ("this repo's coding conventions
  live in CLAUDE.md — read it before making changes") and to `PLAN.md`
  ("the overall design is in PLAN.md") — do not repeat their content, just
  link to them.
- Commit style: small, focused commits, present-tense messages (copy the one
  line from `CLAUDE.md`'s "Commit style" section).

## Do NOT touch

- Anything under `hydra/` (the application code itself)
- Anything under `demo/`, `evals/`, `tests/`
- `README.md`, `PLAN.md`, `CLAUDE.md`, `requirements.txt`, `pyproject.toml`,
  `targets.yaml`, `.env.example`, `docker-compose.yml`,
  `.github/workflows/ci.yml`

This task only adds the three new files listed above. If you think something
else needs to change to make them work, stop and note it in your final report
instead of editing it.

## Verify your work before pushing

```bash
pip install pre-commit
pre-commit run --all-files
```

Fix anything that fails. Then confirm `make lint` and `make test` both run
successfully (they should just invoke the same commands CI already runs).

## Commit and push

```bash
git add -A
git commit -m "add pre-commit hooks, makefile, and contributing guide"
git push -u origin codex/dev-tooling
```

Then stop. Do not open a PR, do not merge, do not touch `main`. Report back
what you added and confirm `pre-commit run --all-files` and `make lint` both
passed.
