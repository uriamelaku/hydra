# CLAUDE.md — working rules for Hydra

Hydra is an autonomous, target-agnostic security testing agent.
Read `PLAN.md` for the full design. This file is the short contract for **how we code here**.
Follow it on every change.

---

## Golden rules (do not break these)

1. **Scope gate is sacred.** No attack code ever runs without passing `core/scope.py`.
   Default behavior is local-only. Never add a bypass, never widen scope silently.
2. **The LLM is swappable.** Only `llm/` may import `openai`. Everything else depends on
   the abstract `LLMClient`. Adding a provider must not touch attack code.
3. **UI only listens.** Logic emits `Event`s to the bus. Logic must never import the
   dashboard or print UI directly. The terminal and web views are subscribers.
4. **Every finding needs a reproducible proof.** If the verifier can't re-run it, it is
   dropped. No unverified findings in the report.
5. **Structured output, not prose.** The model returns JSON validated against our models.
   Never parse free text into a `Finding`.

---

## Clean-code conventions

Simplicity first. If a reviewer would call it clever, rewrite it to be obvious.

- **Python 3.12**, full **type hints** on every function signature and dataclass.
- **Small functions, one job each.** A function that does two things becomes two functions.
- **Simple, descriptive names.** `scope.py`, `verifier.py`, `find_endpoints()`.
  No abbreviations, no `mgr`, `tmp`, `data2`. A name should say what it is.
- **One responsibility per module**, as laid out in `PLAN.md`'s directory map. New attack
  class → new file in `attackers/`. Don't grow a god-module.
- **Docstrings** on every public module, class and function: one line on *what* and *why*,
  not a restatement of the code.
- **No magic values.** Constants and settings live in `core/config.py`.
- **Async by default** for anything doing I/O (HTTP, model calls). No blocking calls in
  async paths.
- **Dataclasses / pydantic models** for data that moves between layers — never loose dicts
  across module boundaries.
- **Fail loudly and early.** Validate inputs at the edge; raise clear errors.
- **Keep secrets out of code.** Read keys from the environment (`.env`, git-ignored).
  Never hardcode or commit a key. `.env.example` documents what is needed.
- **Format & lint before commit:** `ruff format . && ruff check . && mypy hydra`.
- **A new head or feature comes with at least one test** in `tests/`.

## Commit style
- Small, focused commits with present-tense messages: `add scope gate`, `wire auth head`.
- Don't commit `.env`, API keys, downloaded targets, or generated reports.

## How to run (filled in as we build)
```
# setup
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # then put your OpenAI key in .env

# run against the demo target (terminal view)
python -m hydra.main --target http://localhost:3000            # (scope-gated)

# run with the live web dashboard, then open http://localhost:8000
python -m hydra.main --target http://localhost:3000 --dashboard
```
