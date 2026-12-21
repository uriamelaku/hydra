# Task for Codex — SARIF report exporter (no attack/security-testing logic)

This task adds a standard **output format converter**: turning Hydra's
already-computed findings into [SARIF](https://sarif.readthedocs.io/) 2.1.0,
the JSON format GitHub Code Scanning, Azure DevOps, and most CI systems use
to ingest static-analysis results. You are not writing anything that attacks
a target or decides what counts as a vulnerability — Hydra has already done
that by the time your code runs. You are only serializing a list of already-
built `Finding` objects into a well-known JSON schema. You do not need to
understand how Hydra finds anything, only the shape of the `Finding` object
(shown below) and the SARIF schema.

You are working in parallel with another AI session that is actively
extending Hydra's attack and recon logic. To avoid collisions, **follow this
file exactly** and stay inside the scope below.

## Before you touch anything

1. `git pull` to get the latest `main` (it has moved since your last task —
   there's a `hydra/core/dedup.py`, an APK target type, a source-directory
   target type, and more; none of that is relevant to this task).
2. Skim `CLAUDE.md`'s "Format & lint before commit" and "How to run" lines.
3. Create and work on your own branch:
   ```
   git checkout -b codex/sarif-export
   ```
   **Never commit or push directly to `main`.** Push only to
   `codex/sarif-export`. The repo owner will merge it later.

## Background: the `Finding` model

Read `hydra/core/models.py`. The relevant class is:

```python
class Finding:
    id: str
    title: str
    severity: Severity        # StrEnum: INFO, LOW, MEDIUM, HIGH, CRITICAL
    head: str                 # which head/scanner produced it, e.g. "auth"
    evidence: str
    proof: str
    recommendation: str
    standard: str              # e.g. "CWE-798 ..."
    check: ProofCheck | FileCheck | ApkCheck | None
    verified: bool
```

You only need `id`, `title`, `severity`, `head`, `evidence`, `recommendation`,
and `standard`. Ignore `check`, `proof`, and `verified` — they're not part of
the SARIF output.

Also read `hydra/core/models.py`'s `Target` class (`kind`, `location`) — SARIF
needs the scanned artifact's location.

## The task

### 1. `hydra/report/sarif.py` (new file)

A pure module, no I/O, following the existing style of `hydra/report/builder.py`
(read that file first for the project's conventions — docstrings, type hints,
small functions). Export one public function:

```python
def build_sarif(target: Target, findings: list[Finding]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log (as a plain dict) from verified findings."""
```

Requirements:
- Valid SARIF 2.1.0 structure: `$schema`, `version`, one `run` with a `tool.driver`
  (name `"Hydra"`, a made-up `version` string is fine, e.g. `"0.1.0"`) and a
  `results` array.
- Each `Finding` becomes one SARIF `result`:
  - `ruleId`: the finding's `head` (e.g. `"auth"`, `"source_secrets"`).
  - `level`: map `Severity` → SARIF level: CRITICAL/HIGH → `"error"`,
    MEDIUM → `"warning"`, LOW/INFO → `"note"`.
  - `message.text`: the finding's `title`, followed by its `evidence` and,
    if non-empty, its `recommendation` (join them into one readable string;
    use your judgment on exact formatting).
  - `locations`: one `physicalLocation.artifactLocation.uri` set to
    `target.location` (it's fine that this isn't always a file path — e.g.
    a URL for a web target; SARIF's `uri` field doesn't require a local file).
  - Include `properties.standard` with the finding's `standard` string, when
    it's non-empty, so the CWE/OWASP reference isn't lost.
- Also populate `tool.driver.rules`: one `reportingDescriptor` per distinct
  `head` value seen among the findings, with `id` = the head name.
- Keep every function small and single-purpose, matching this repo's style
  (see `CLAUDE.md`). Don't use a SARIF library dependency — build the dict
  by hand, it's simple enough and keeps `requirements.txt` untouched.

### 2. Wire it into the CLI — the ONLY existing file you may edit

Edit `hydra/main.py` only, and only additively:

- Add an argparse option:
  ```python
  parser.add_argument(
      "--format",
      choices=["html", "sarif", "both"],
      default="html",
      help="report format(s) to write (default: html)",
  )
  ```
- `orchestrator.run(target)` already returns `list[Finding]` — capture it:
  `findings = await orchestrator.run(target)` inside `_run()`.
- If `args.format` is `"sarif"` or `"both"`, after the run, write a SARIF file:
  ```python
  import json
  from pathlib import Path
  from hydra.report.sarif import build_sarif

  sarif_path = Path("reports/report.sarif")
  sarif_path.parent.mkdir(parents=True, exist_ok=True)
  sarif_path.write_text(json.dumps(build_sarif(target, findings), indent=2))
  ```
  (Place this logic in a small new private function in `main.py`, e.g.
  `_write_sarif(target, findings)`, called from `_run()` — don't inline a big
  block.) Note `args` and `target` aren't currently passed into `_run()`
  beyond `target` itself — you may need to pass `args.format` through as a
  parameter to `_run()`. Keep the diff minimal.
- Do **not** touch `hydra/core/orchestrator.py`, `hydra/report/builder.py`,
  `hydra/report/__init__.py`, or `hydra/core/run.py` — the SARIF path is
  entirely a CLI-level concern, kept separate from the HTML report path.

### 3. `tests/test_sarif.py` (new file)

Follow the style of `tests/test_report.py` (read it first). Cover at least:
- A finding of each severity maps to the right SARIF `level`.
- The SARIF output is valid JSON-serializable (`json.dumps(...)` doesn't raise).
- `tool.driver.rules` contains one entry per distinct head, no duplicates.
- A finding with an empty `standard` doesn't produce an empty
  `properties.standard` key (just omit `properties` or the key entirely).
- `target.location` appears in each result's `artifactLocation.uri`.

## Do NOT touch

- Anything under `hydra/attackers/`, `hydra/recon/`, `hydra/verify/`,
  `hydra/chaining/`, `hydra/llm/`, `hydra/core/orchestrator.py`,
  `hydra/core/scope.py`, `hydra/core/dedup.py`
- `demo/`, `evals/`
- Any existing test file other than adding the new `tests/test_sarif.py`
- `README.md`, `PLAN.md`, `CLAUDE.md`, `requirements.txt`, `pyproject.toml`,
  `targets.yaml`, `.env.example`, `docker-compose.yml`,
  `.github/workflows/ci.yml`, `.pre-commit-config.yaml`, `Makefile`,
  `CONTRIBUTING.md` (your own earlier work — leave it as-is)

If you believe something outside this list genuinely needs to change, stop
and note it in your final report instead of editing it.

## Verify your work before pushing

```bash
ruff format . && ruff check . && mypy hydra
pytest -q
python -m hydra.main --target http://localhost:3000 --format sarif
cat reports/report.sarif | python -m json.tool >/dev/null && echo "valid JSON"
```

(The last two lines need the demo app running: in another terminal,
`uvicorn demo.vulnerable_app:app --port 3000`.)

## Commit and push

```bash
git add -A
git commit -m "add SARIF report export for CI integration"
git push -u origin codex/sarif-export
```

Then stop. Do not open a PR, do not merge, do not touch `main`. Report back
what you added, and confirm `ruff`, `mypy`, and `pytest` all passed, plus the
SARIF file you generated validated as JSON.
