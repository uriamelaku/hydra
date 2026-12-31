# Hydra

![CI](https://github.com/uriamelaku/hydra/actions/workflows/ci.yml/badge.svg)

**An autonomous, target-agnostic security testing agent.**
Point it at a web app, a source directory, or an Android APK you own. It
discovers what the target is, attacks it from seven angles at once (or scans it
deterministically, for source/APK targets), verifies every finding by
re-running it, chains related findings into real attack narratives, and hands
you a report.

Detection quality is measured by `evals/score.py` against the vulnerable demo
app bundled in this repo — see [Evals](#evals) below, including what the
default mock-mode score does and does not prove.

## Why

Most scanners run a fixed checklist and dump raw output. Hydra is different:

- **Agnostic.** It doesn't need per-target config. It fingerprints the target
  first, then decides what to attack — the same tool works on a web app, a
  source directory, or an Android APK.
- **Attacker-minded.** Six specialized agents ("heads") probe different
  surfaces in parallel, and a chaining step links individual findings into
  attack chains (e.g. *leaked key → broken access control → data exposure*).
- **Trustworthy.** Every finding carries a machine-checkable proof (an HTTP
  check, a file-content check, or a manifest check, depending on target kind).
  The verifier re-runs it live. A finding that doesn't reproduce is dropped —
  nothing in the report is unverified.
- **Resilient.** The two non-LLM target kinds (source, APK) never call a
  model at all — they're plain deterministic logic. The LLM path itself
  retries transient API failures with backoff, validates every response
  against the real JSON Schema it was asked to follow (logging a warning
  rather than crashing on drift), and tolerates a model that answers
  slightly malformed JSON instead of killing the run.
- **Safe by design.** A hard scope gate means Hydra physically refuses to
  attack anything not explicitly authorized. Local targets only, by default.

The name: a hydra attacks from many heads at once. Each head is a plug-in.

## How it works

```
  target (a URL)
       │
       ▼
  scope gate   ──► refuses anything not in targets.yaml (local-only by default)
       │
       ▼
  recon        ──► fingerprint + map the attack surface
       │
       ▼
  orchestrator ──► wake the heads that apply
       │
   ┌───┴───┬──────────┬───────────┬────────────────┐
   ▼       ▼          ▼           ▼                ▼
 auth   injection  secrets   data exposure   business logic      ← parallel (asyncio)
   └───┬───┴──────────┴───────────┴────────────────┘
       ▼
  dedupe       ──► drop a proof the same head proposed twice
       ▼
  verify       ──► re-run each finding's proof; drop what doesn't reproduce
       │
       ▼
  chain        ──► link verified findings into attack narratives
       │
       ▼
  report       ──► HTML report with chains, findings, evidence and fixes (or SARIF)
```

(For `source` and `apk` targets, recon and the single deterministic head
replace the fingerprint/surface/heads stages above — everything from dedupe
onward is identical.)

Every stage emits events on a shared bus. A **live terminal view** and a
**live web dashboard** (FastAPI + WebSocket) both subscribe to the same
events — the logic never knows a UI exists.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # defaults to the free mock model — no key needed

# start the bundled vulnerable demo target
uvicorn demo.vulnerable_app:app --port 3000 &

# run Hydra against it, in the terminal
python -m hydra.main --target http://localhost:3000

# ...or with the live animated dashboard
python -m hydra.main --target http://localhost:3000 --dashboard
# then open http://localhost:8000
```

Each run writes a new timestamped file under `reports/`. Add `--format sarif` to
write a SARIF 2.1.0 log for CI tools instead of HTML, or `--format both` for the two
side by side under the same name.

### Running against a real target: OWASP Juice Shop

The bundled `demo/vulnerable_app.py` is a lightweight stand-in. To see Hydra
against a real, messy, intentionally vulnerable application instead:

```bash
docker compose up juice-shop        # starts Juice Shop on http://localhost:3000
python -m hydra.main --target http://localhost:3000 --dashboard
```

Juice Shop is already covered by the local-only scope gate (it runs on
`localhost`), so no change to `targets.yaml` is needed.

To use a real model instead of the free mock, set in `.env`:

```
HYDRA_LLM=openai          # or: anthropic
HYDRA_MODEL=gpt-4o        # or: claude-sonnet-4-6
OPENAI_API_KEY=sk-...     # or: ANTHROPIC_API_KEY=sk-ant-...
```

Swapping models is a one-line config change, proven by two independent
providers behind the same `LLMClient` interface — see [`hydra/llm/`](hydra/llm).

## Safety: the scope gate

Hydra **refuses to run** against anything not explicitly authorized.
Loopback targets (`localhost`, `127.0.0.1`) are always allowed, because they
can only be software on your own machine. Anything else must be listed in
[`targets.yaml`](targets.yaml) by host. There is no bypass flag.

The gate covers every request, not only the starting address. A path supplied by
the model or a redirect that leads to another host is refused before it is sent,
and the run logs a `scope.request_blocked` event.

```yaml
allow:
  - http://localhost:3000
```

## Target types

Hydra currently supports three target kinds:

- **`web`** (default) — a running web app / API, attacked by the six LLM
  heads below plus one deterministic head (`security_headers`).
- **`source`** — a local source directory, scanned by a **deterministic**
  secret-detection head that never calls the model (hardcoded AWS keys,
  Stripe-style keys, private key blocks, Slack tokens, generic API key
  assignments). Its proof is re-reading the file to confirm the secret is
  still there.
- **`apk`** — an Android APK, inspected by a **deterministic** manifest/
  permission head via [androguard](https://github.com/androguard/androguard)
  (pure Python, no Android SDK/decompiler/emulator needed): `debuggable`,
  `allowBackup`, cleartext traffic, exported components with no permission
  guard, and a short list of sensitive requested permissions. Its proof is
  re-parsing the manifest and confirming the same condition still holds.
  The manifest-parsing logic is covered by unit tests built against a
  hand-written manifest tree (`tests/test_apk_exposure.py`); it hasn't yet
  been smoke-tested against a real compiled `.apk` in this environment,
  since building or fetching one needs Android build tooling or network
  access this sandbox doesn't have.

```bash
python -m demo.generate_vulnerable_source   # writes a local, gitignored fixture with fake secrets
python -m hydra.main --target demo/vulnerable_source --kind source

python -m hydra.main --target /path/to/app.apk --kind apk
```

(The source-directory fixture is generated, not committed, on purpose: a file
with secret-shaped strings — even fake demo ones — gets rejected by GitHub's
push protection.)

## The heads

| Head | Looks for |
|---|---|
| `auth` | Broken access control, authentication flaws |
| `injection` | SQL / command injection |
| `data_exposure` | Readable config files, leaked data |
| `secrets` | API keys and credentials shipped to clients |
| `business_logic` | Invalid operations a real app shouldn't accept |
| `csrf` | State-changing requests with no anti-CSRF protection |
| `security_headers` | Missing hardening headers (CSP, HSTS, X-Frame-Options, ...) |

Adding an LLM-driven head is one small file in [`hydra/attackers/`](hydra/attackers)
— see `LLMAttacker` in [`base.py`](hydra/attackers/base.py). Nothing else changes.
A check with a single, well-defined right answer (like `security_headers`) instead
subclasses `Attacker` directly and skips the model entirely — see
[`security_headers.py`](hydra/attackers/security_headers.py).

## Verification — no finding ships unverified

Each finding carries a `ProofCheck`: a concrete HTTP request and what the
response must contain. The [verifier](hydra/verify/verifier.py) re-runs that
check live. A finding that doesn't reproduce never reaches the report.

## Evals

[`evals/score.py`](evals/score.py) runs Hydra against the bundled
[vulnerable demo app](demo/vulnerable_app.py) — which has seven **known,
intentionally planted** vulnerabilities, one per head — and scores the
verified findings against that list:

```bash
uvicorn demo.vulnerable_app:app --port 3000 &
python -m evals.score
```

```
Found 7/7 planted vulnerabilities:
  [x] p1: broken access control on /api/users/{id}
  [x] p2: SQL injection in /api/search
  [x] p3: publicly readable /config.json
  [x] p4: hardcoded API key in /static/app.js
  [x] p5: negative-amount transfer accepted
  [x] p6: account email change accepted with no anti-CSRF token
  [x] p7: no hardening headers (CSP, HSTS, X-Frame-Options, etc.) are ever set

Run time: 0.1s
```

A finding counts for a planted bug only if it comes from the right head **and**
its reproducible proof points at the planted location (`match` in
[`planted.yaml`](evals/planted.yaml)). The command exits non-zero when anything
is missed, so CI can gate on it.

**Read the mode before quoting the number.** With the default `HYDRA_LLM=mock`
the model's answers are scripted for this exact demo app, so 7/7 only proves the
pipeline is wired end to end — the script prints a note saying so. Detection
quality is the score with a real provider (`HYDRA_LLM=openai` or `anthropic`).
Every report also states which mode produced it, and mock-mode reports carry a
red "DEMO MODE" banner (SARIF logs carry the same notice in the run's properties).

## Project layout

```
hydra/
├── core/          orchestrator, scope gate, event bus, config, dedup, shared models
├── llm/           the model layer — OpenAI + Anthropic clients, shared retry
│                  decorator, schema validation with self-correction, a versioned
│                  prompt registry, token/cost tracking, and an opt-in response cache
├── recon/         fingerprint, surface probing, crawling, API schema reading, response sampling, source + APK inspection
├── attackers/     the heads — one file per attack class, all plug-ins
│                  (two are deterministic and never call the model: source_secrets, apk_exposure)
├── verify/        re-runs proofs (HTTP, file, or APK manifest), drops anything unreproducible
├── chaining/      links verified findings into attack chains
├── report/        HTML report and SARIF log builders
├── ui/            terminal event subscriber
└── dashboard/     FastAPI + WebSocket live dashboard
demo/              local, intentionally vulnerable targets (web app + generated source dir)
evals/             scoring against known planted vulnerabilities
```

Full design rationale lives in [`PLAN.md`](PLAN.md); coding conventions in
[`CLAUDE.md`](CLAUDE.md).

## Development

```bash
pytest -q                       # tests
ruff format . && ruff check .   # format + lint
mypy hydra evals                # strict type-checking
```

## Roadmap

- A public attack-clock leaderboard (optional, fun)
- Smoke-test the APK pipeline against a real compiled `.apk`, and the web
  pipeline against a real external target (e.g. OWASP Juice Shop), not just
  the bundled demo app
- Run a real (non-mock) model end-to-end at least once, against each provider

See `PLAN.md` for the full roadmap.
