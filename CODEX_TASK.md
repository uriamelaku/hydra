# Task for Codex — a sixth attack head: CSRF

You are working on **Hydra**, an autonomous security testing agent, in parallel
with another AI session that is working on Docker/CI integration. To avoid
collisions, **follow this file exactly** and stay inside the scope below.

## Before you touch anything

1. Read `PLAN.md` (the design) and `CLAUDE.md` (the coding rules) in full.
   Follow `CLAUDE.md`'s golden rules and clean-code conventions on every line
   you write.
2. `git pull` first to get the latest `main`.
3. Create and work on your own branch:
   ```
   git checkout -b codex/csrf-head
   ```
   **Never commit or push directly to `main`.** Push only to `codex/csrf-head`.
   The other session (or the repo owner) will merge it into `main` later.

## The task

Add a sixth attack head: **CSRF (Cross-Site Request Forgery) detection**,
following the exact pattern of the five existing heads. Look at
`hydra/attackers/business_logic.py` first — it is the shortest example — then
`hydra/attackers/base.py` to see the shared mechanics (`LLMAttacker`).

### Files to add

- `hydra/attackers/csrf.py` — a new `CSRFAttacker(LLMAttacker)` class. Give it:
  - `name = "csrf"`
  - a `system` prompt specialized in CSRF (state-changing requests with no
    anti-CSRF token / no `SameSite` cookie protection)
  - a one-line `task` ("Propose CSRF issues to test.")

  This is the entire file — look at `business_logic.py`'s length as your target.

### Files to edit (small, additive edits only)

- `hydra/attackers/__init__.py` — import `CSRFAttacker`, add it to `__all__`
  and to the list returned by `default_heads()`.
- `hydra/llm/mock_scripts.py` — add ONE new entry to `DEMO_SCRIPTS`, keyed by a
  distinctive phrase that appears only in the CSRF prompt (e.g.
  `"csrf issues"` — match the exact wording of your `task` string). The value
  must be a `findings` list with one realistic CSRF finding, in exactly the
  same shape as the other entries (title, severity, evidence, proof,
  recommendation, standard, and a `check` with method/path/expect_status/
  expect_contains). Point the `check` at a new endpoint you add to the demo
  app (next item).
- `demo/vulnerable_app.py` — add ONE new FastAPI endpoint with a real,
  reproducible CSRF flaw: a state-changing `POST` endpoint that has no CSRF
  token check (e.g. `POST /api/account/email` that changes the account email
  with no token required, returning something your `check.expect_contains`
  can match).
- `evals/planted.yaml` — add one entry: `id: p6`, `head: csrf`, a one-line
  `description` matching the endpoint you planted.
- `README.md` — add exactly one row to the "The heads" table for `csrf`. Do
  not touch any other part of the README.

### Do NOT touch

- `hydra/core/` (models, config, scope, events, orchestrator, run) — the
  shared mechanics already support a sixth head with zero changes there.
- `hydra/verify/`, `hydra/chaining/`, `hydra/report/`, `hydra/dashboard/`
- `hydra/recon/`
- `.env.example`, `targets.yaml`, `pyproject.toml`, `requirements.txt`
- Any existing attacker file other than `hydra/attackers/__init__.py`

If you think one of these needs a change to complete the task, STOP and leave
a note in your final report instead of editing it — the other session may be
changing the same area concurrently.

## Verify your work before pushing

Run, in order, and fix anything that fails:

```bash
ruff format .
ruff check .
mypy hydra
pytest -q
```

`tests/test_heads.py` is parametrized over `default_heads()`, so adding your
head to that list automatically gives it test coverage — you should not need
to write a new test file. If `pytest -q` doesn't show a new passing case for
`csrf`, you missed a step above.

Then do a full offline smoke test:

```bash
uvicorn demo.vulnerable_app:app --port 3000 &
python -m hydra.main --target http://localhost:3000
```

Confirm the output includes a `head.finding` line for `csrf` and that
`verify.kept` reports it reproduced (not `verify.dropped`). If it's dropped,
your `check` doesn't match what your new endpoint actually returns — fix the
endpoint or the check until it reproduces.

## Commit and push

Small, focused commit, present tense, matching `CLAUDE.md`'s style:

```bash
git add -A
git commit -m "add csrf attack head"
git push -u origin codex/csrf-head
```

Then stop. Do not open a PR, do not merge, do not touch `main`. Report back
what you did and the exact output of the smoke test above.
