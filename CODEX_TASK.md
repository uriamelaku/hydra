# Task for Codex — harden the OpenAI client (no attack/security-testing logic)

Hydra's `OpenAIClient` (`hydra/llm/openai_client.py`) currently has no retry
logic, no request timeout, and no distinction between a transient failure
(rate limit, timeout, a flaky connection) and a real, permanent failure
(bad API key, bad request). A single hiccup from OpenAI's API right now
fails the entire head/chain call instead of retrying. This task hardens
that one file. It has nothing to do with attack or security-testing logic —
you're improving the reliability of an HTTP client wrapper around an SDK,
nothing else. You do not need to read or understand the rest of the
codebase beyond what's described below.

You are working in parallel with another AI session that is actively
extending Hydra's attack and recon logic elsewhere in the repo. To avoid
collisions, **follow this file exactly** and stay inside the scope below.

## Before you touch anything

1. `git pull` to get the latest `main`.
2. Skim `CLAUDE.md`'s "Format & lint before commit" and "How to run" lines,
   and golden rule #2 ("The LLM is swappable. Only `llm/` may import
   `openai`.") — you're working inside the one file that's allowed to.
3. Create and work on your own branch:
   ```
   git checkout -b codex/harden-openai-client
   ```
   **Never commit or push directly to `main`.** Push only to
   `codex/harden-openai-client`. The repo owner will merge it later.

## Background: what you're editing

Read `hydra/llm/client.py` (the abstract `LLMClient` interface — don't
change it) and `hydra/llm/openai_client.py` (the file you're editing) in
full first; both are short. `OpenAIClient.complete()` currently does one
unprotected call to `self._client.chat.completions.create(...)` and parses
the JSON response, with no retry and no explicit timeout.

## The task

Edit **only** `hydra/llm/openai_client.py`, plus add **one** new test file.

### 1. Add a request timeout

Accept an optional `timeout_seconds: float` constructor parameter (pick a
sensible default, e.g. `30.0`, as a module-level constant — no magic
numbers inline) and pass it to `AsyncOpenAI(api_key=api_key,
timeout=timeout_seconds)` (check the `openai` SDK's actual parameter name
for this in its installed version — `pip show openai` then look at
`AsyncOpenAI.__init__`'s signature, or its docs).

### 2. Add retry with backoff for transient failures only

Wrap the `chat.completions.create(...)` call in retry logic:
- Retry on the OpenAI SDK's own transient-error types: look at what
  `openai` exports (e.g. `openai.APIConnectionError`, `openai.APITimeoutError`,
  `openai.RateLimitError`, `openai.InternalServerError` — confirm the exact
  names by checking the installed `openai` package, e.g.
  `python -c "import openai; print([n for n in dir(openai) if 'Error' in n])"`).
- Do **not** retry on non-transient errors (e.g. `openai.AuthenticationError`,
  `openai.BadRequestError`, `openai.PermissionDeniedError`) — these should
  raise immediately, unretried, since retrying them can't help.
- Use a small, fixed number of attempts (module-level constant, e.g.
  `_MAX_ATTEMPTS = 3`) with a short exponential backoff between attempts
  (e.g. `asyncio.sleep(2 ** attempt)` or similar — keep it simple and
  testable; don't add a third-party retry library dependency, write it by
  hand, it's a small amount of logic).
- After exhausting retries, raise a clear error. Define a small
  `class LLMRequestError(Exception):` in this same file (so callers get one
  stable exception type regardless of which OpenAI error ultimately caused
  the failure) with a message that includes the original error and the
  number of attempts made.
- Keep `complete()`'s public signature and return type exactly as they are
  now — this is an internal reliability improvement, not an interface
  change. `LLMAttacker` and other callers must keep working unmodified.

### 3. Fail loudly on bad JSON (already partially done — review it)

`_parse_json` already raises `ValueError` if the model's response isn't a
JSON object. Leave that behavior as-is; just make sure your retry logic
doesn't accidentally swallow that error (a bad JSON response is not a
transient API failure, so it should never be retried — it means the model
answered, just not usefully).

### 4. `tests/test_openai_client.py` (new file)

You cannot call the real OpenAI API in tests (no API key, no network in
CI). Instead, monkeypatch/mock `openai.AsyncOpenAI` (or more precisely,
mock the `.chat.completions.create` method on the client instance) so your
tests run with zero network calls and zero cost. Follow the mocking style
already used elsewhere in this repo for other external dependencies (skim
`tests/test_verifier.py` for the general flavor of "build a fake that
raises/returns what we want, then assert on the result" — adapt the same
idea here using Python's `unittest.mock` since there's no HTTP layer to
intercept this time).

Cover at least:
- A successful call on the first attempt returns the parsed dict (no
  retries happen).
- A transient error (e.g. `openai.APIConnectionError`) on the first call,
  then success on the second, still returns the correct result (confirms
  retry-then-succeed works, and that it actually retried exactly once).
- Exhausting all attempts on a persistent transient error raises
  `LLMRequestError`, not the raw OpenAI exception.
- A non-transient error (e.g. `openai.AuthenticationError`) raises
  immediately, with no retry attempted (assert the mock was called exactly
  once).
- Malformed JSON from a successful response still raises `ValueError`
  immediately, without being treated as retryable.

Keep the test file fast — don't actually sleep for the real backoff
duration in tests; monkeypatch `asyncio.sleep` (or whatever sleep call you
use) to a no-op in these tests so the suite stays fast.

## Do NOT touch

- Anything under `hydra/attackers/`, `hydra/recon/`, `hydra/verify/`,
  `hydra/chaining/`, `hydra/core/`, `hydra/report/`, `hydra/dashboard/`,
  `hydra/ui/`
- `hydra/llm/client.py`, `hydra/llm/mock_client.py`, `hydra/llm/mock_scripts.py`,
  `hydra/llm/__init__.py` (the factory's call signature must keep working —
  if you add a new constructor parameter with a default value, that's fine
  and backward compatible; don't make it required)
- `demo/`, `evals/`
- Any existing test file other than adding the new `tests/test_openai_client.py`
- `README.md`, `PLAN.md`, `CLAUDE.md`, `requirements.txt`, `pyproject.toml`,
  `targets.yaml`, `.env.example`, `docker-compose.yml`,
  `.github/workflows/ci.yml`, `.pre-commit-config.yaml`, `Makefile`,
  `CONTRIBUTING.md`, `CODEX_TASK.md`

If you believe something outside this list genuinely needs to change, stop
and note it in your final report instead of editing it.

## Verify your work before pushing

```bash
ruff format . && ruff check . && mypy hydra
pytest -q
```

All of the above must pass, and the new tests must run fast (well under a
second total — no real sleeping, no real network calls).

## Commit and push

```bash
git add -A
git commit -m "harden OpenAIClient with timeout and retry-on-transient-error"
git push -u origin codex/harden-openai-client
```

Then stop. Do not open a PR, do not merge, do not touch `main`. Report back
what you added, which `openai` exception types you confirmed exist in the
installed version, and confirm `ruff`, `mypy`, and `pytest` all passed.
