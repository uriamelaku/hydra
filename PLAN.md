# Hydra — Project Plan

> Autonomous, target-agnostic security testing agent.
> Point it at a system you own, it attacks from every angle, and returns a verified report.

This document is the source of truth for **what** we are building and **why**.
It is meant to be stable; we will extend it, but we try not to contradict it.
For **how to write the code** (conventions, run commands), see `CLAUDE.md`.

---

## 1. Vision

Most vulnerability scanners run a fixed list of checks and dump raw findings.
Hydra is different in three ways:

1. **It is agnostic.** You don't configure it per target. It first *discovers* what
   the target is (tech stack, endpoints, auth, inputs) and only then decides how to
   attack it. The same tool works on a web app today and a different project tomorrow.
2. **It thinks like an attacker.** Multiple specialized LLM agents ("heads") probe
   different attack surfaces in parallel, and a chaining step links single findings
   into real attack chains (e.g. *leaked key → authenticated API → broken access
   control → full data dump*).
3. **It is trustworthy.** Every finding must carry a reproducible proof. A finding
   that cannot be re-verified is discarded. The output is measured, not vibes.

The name: a Hydra attacks from many heads at once. Each head is an attack module.

---

## 2. Goals & non-goals

### Goals
- A single entry point: give it a target, get a report.
- Target-agnostic via an explicit **recon → plan → attack** flow.
- Multi-agent, parallel (`asyncio`) attack execution.
- Finding **chaining** into attack narratives.
- **Verification** layer that re-runs each finding's proof.
- **Two visual layers**: a live terminal view and a live web dashboard with animation.
- A detailed **HTML report** with an executive summary and an attack-chain graph.
- **Evals**: run against a target with known planted vulns and measure found/missed.
- A hard **scope gate**: only attacks explicitly authorized, local-only by default.
- Clean, modular, well-named Python that reads well in an interview.

### Non-goals (for now)
- Not a hosted SaaS. It runs locally / in CI.
- Not a replacement for a professional human pentest.
- No attacking of third-party systems. By design, it refuses unauthorized targets.
- Week-1 depth is intentionally shallow; breadth comes later via plug-in modules.

---

## 3. Core concepts

| Concept | Meaning |
|---|---|
| **Target** | The system under test. A web/API base URL, an APK, or a source directory. |
| **Scope** | The allow-list of what Hydra is permitted to touch (`targets.yaml`). |
| **Recon** | The discovery phase that fingerprints the target and maps its surface. |
| **Head (Attacker)** | A plug-in module specialized in one class of attack. |
| **Finding** | A single discovered issue, with severity, evidence and a reproducible proof. |
| **Chain** | An ordered set of findings that compose into a larger attack. |
| **Event** | A structured message describing something that just happened, streamed to the UI. |
| **Report** | The final HTML artifact summarizing everything. |

---

## 4. Architecture

### 4.1 The pipeline

```
  target (url / apk / source dir)
        │
        ▼
  ┌───────────────┐
  │  scope gate   │   refuses anything not in targets.yaml (local-only by default)
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │  recon        │   fingerprint tech, map endpoints / inputs / auth
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │  orchestrator │   choose which heads to wake, given recon results
  └───────────────┘
        │
   ┌────┴────┬─────────┬──────────────┬─────────┐
   ▼         ▼         ▼              ▼         ▼
 auth   business   injection   data-exposure  secrets      ← heads, run in parallel
   └────┬────┴─────────┴──────────────┴─────────┘
        ▼
  ┌───────────────┐
  │  chaining     │   link findings into attack chains
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │  verify       │   re-run each proof; drop anything that can't reproduce
  └───────────────┘
        │
        ▼
  report (HTML + attack chains, and/or SARIF)

  ── throughout, every stage emits Events ──►  terminal view  &  web dashboard
```

### 4.2 Directory structure

Broad and separated: each responsibility lives in its own package, with simple names.

```
hydra/
├── hydra/                      # the package
│   ├── __init__.py
│   ├── main.py                 # CLI entry point: parse args, run the pipeline
│   │
│   ├── core/                   # orchestration & cross-cutting concerns
│   │   ├── orchestrator.py     # drives recon → heads → chaining → verify → report
│   │   ├── scope.py            # the scope gate: is this target authorized?
│   │   ├── http_client.py      # the HTTP client that checks scope on every request
│   │   ├── events.py           # Event types + an event bus the UI subscribes to
│   │   ├── run.py              # shared wiring: the CLI and dashboard build a run the same way
│   │   ├── dedup.py            # drop a proof the same head proposed twice
│   │   ├── config.py           # load settings (model, keys, scope file)
│   │   └── models.py           # shared dataclasses: Target, Finding, Chain, Severity
│   │
│   ├── llm/                    # the model layer (swappable)
│   │   ├── client.py           # abstract LLMClient interface
│   │   ├── openai_client.py    # OpenAI implementation
│   │   ├── anthropic_client.py # Anthropic implementation (same interface, same tests)
│   │   ├── retry.py            # the shared retry-on-transient-error decorator
│   │   ├── schema_validator.py # checks a response against the JSON Schema it was given
│   │   ├── structured_call.py  # retries a request with validation feedback, then warns
│   │   ├── prompts.py          # a versioned registry of every head's (system, task)
│   │   ├── usage.py            # token/cost accounting across either real provider
│   │   ├── cache.py            # opt-in response cache (never wired in by default)
│   │   ├── mock_client.py      # scripted client for demos & tests (no API cost)
│   │   └── mock_scripts.py     # the canned responses the mock client returns
│   │
│   ├── recon/                  # discovery
│   │   ├── fingerprint.py      # detect tech stack
│   │   ├── surface.py          # probe a fixed set of common paths
│   │   ├── crawl.py            # follow links/forms; discover paths, params, forms
│   │   ├── api_schema.py       # read the target's OpenAPI/Swagger document: endpoints, inputs
│   │   ├── sample.py           # GET each readable endpoint once; keep short, secret-masked snippets
│   │   ├── result.py           # the bundled recon result handed to the heads
│   │   ├── source.py           # list files to scan, for source-directory targets
│   │   └── apk.py              # manifest/permission parsing via androguard, for APK targets
│   │
│   ├── attackers/              # the heads — one file per attack class
│   │   ├── base.py             # LLMAttacker base class the LLM-driven heads inherit
│   │   ├── auth.py
│   │   ├── business_logic.py
│   │   ├── injection.py
│   │   ├── data_exposure.py
│   │   ├── secrets.py
│   │   ├── csrf.py
│   │   ├── security_headers.py # deterministic, no LLM: missing hardening headers (CSP, HSTS, ...)
│   │   ├── source_secrets.py   # deterministic, no LLM: regex secret scan for SOURCE targets
│   │   └── apk_exposure.py     # deterministic, no LLM: manifest/permission exposure for APK targets
│   │
│   ├── chaining/
│   │   └── chainer.py          # combine verified findings into chains, via the LLM
│   │
│   ├── verify/
│   │   └── verifier.py         # re-run proofs, keep only reproducible findings
│   │
│   ├── report/
│   │   ├── builder.py          # assemble the report model
│   │   ├── sarif.py            # convert verified findings to a SARIF log for CI tools
│   │   └── template.html       # the HTML template
│   │
│   ├── ui/                     # event subscribers that render (never drive logic)
│   │   └── terminal.py         # live terminal view of a run
│   │
│   └── dashboard/              # the live web UI
│       ├── server.py           # FastAPI app + WebSocket, subscribes to the event bus
│       └── static/
│           └── index.html      # single-page dashboard (animation lives here)
│
├── demo/
│   ├── vulnerable_app.py       # a local, intentionally vulnerable target for demos & tests
│   └── generate_vulnerable_source.py  # writes the source-scan fixture (fake secrets, git-ignored)
│
├── evals/
│   ├── planted.yaml              # the list of known planted vulns we score against
│   └── score.py                # compare findings against planted, print metrics
│
├── tests/
├── targets.yaml                # the scope allow-list
├── requirements.txt
├── .env.example                # shows which env vars to set (never commit real keys)
├── README.md
├── CLAUDE.md                   # coding conventions & run instructions
└── PLAN.md                     # this file
```

Rationale: `core` holds the brain, `attackers` is where Hydra grows (add a file = add a
head), `llm` isolates the model so it is swappable. In practice, *how to talk to a target*
turned out to belong in `recon/` (one module per target kind: `fingerprint.py` + `surface.py`
+ `crawl.py` + `api_schema.py` for web, `source.py` for a source directory, `apk.py` for an APK) rather than a
separate `targets/` adapter layer — the orchestrator dispatches on `Target.kind` directly to
the matching recon + head pair, which stayed simpler than an extra abstraction for three
target kinds.

---

## 5. Data models

Everything flows as small, explicit dataclasses (see `core/models.py`).

- **`Severity`** — enum: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- **`Target`** — kind (`web` / `apk` / `source`), location, and scope metadata.
- **`Finding`**
  - `id`, `title`, `severity`
  - `head` — which attacker produced it
  - `evidence` — the concrete request/response or code snippet that shows it
  - `proof` — a reproducible step (what the verifier re-runs)
  - `recommendation` — how to fix it
  - `standard` — mapping, e.g. the relevant OWASP category
  - `verified` — bool, set by the verifier
- **`Chain`** — ordered list of `Finding`s + a human-readable narrative.
- **`Event`** — `kind` (e.g. `recon.started`, `head.finding`, `verify.dropped`),
  `payload`, `timestamp`. The UI renders events; the logic never knows about the UI.

The LLM is always asked to return **structured JSON** that maps onto `Finding`, never
free text. This is both cleaner and a core AI-engineering skill to show off.

---

## 6. The LLM layer

- `LLMClient` is an abstract interface with one main method, roughly
  `async complete(*, system, user, schema) -> dict`.
- `OpenAIClient` and `AnthropicClient` both implement it, each against its own API and
  each importing only its own SDK — proving the "swappable" claim with two real
  providers, not just a hypothetical second implementation.
- Both providers share one `with_retry` decorator (`llm/retry.py`): retry a transient
  failure (timeout, rate limit, flaky connection) with backoff; let a permanent one
  (bad key, bad request) through immediately, since retrying it can't help.
- `MockClient` returns scripted responses for a known demo target — this lets the whole
  pipeline and both UIs run with **zero API cost**, which is how we develop and test.
- Swapping the model is a one-line config change (`HYDRA_LLM=openai` or `anthropic`).
  No attack code imports either SDK directly.
- `llm/schema_validator.py` checks a response against the real JSON Schema it was given.
  `llm/structured_call.py` uses that check to let the model correct itself: on a
  mismatch it retries with the validation errors appended to the prompt, and only after
  every attempt still fails does it emit one warning (`head.schema_warning` /
  `chain.schema_warning` on the bus) — so drift is both self-corrected when possible and
  always visible when it isn't, instead of being silently coerced away.
- `llm/prompts.py`'s `PROMPT_REGISTRY` records every head's and the chainer's
  hand-authored `(system, task)` prompt, versioned, as it is constructed — one place to
  see every prompt in use, and a place to keep an old wording addressable instead of
  silently overwriting it when a prompt gets tuned.
- `llm/usage.py`'s `UsageTracker` records real token usage from either provider, grouped
  by provider and model; the orchestrator emits one `run.usage` event with the total and
  an estimated cost if any prices were configured. The mock client never touches it —
  there is nothing to report on a free run.
- `llm/cache.py`'s `CachingLLMClient` can wrap either real client to skip re-paying for
  an identical request. It is never wired in by default — a head is judging a live
  target, so silently reusing a stale judgment should never be the default — only
  enabled by setting `HYDRA_CACHE_FILE`, meant for iterating on a prompt without
  re-paying for the same call.

---

## 7. Visualization

Two views, both fed by the **same event bus** — the UI is a subscriber, never the driver.

- **Terminal view** — a live, readable log of heads waking, probing, finding, and of the
  verifier keeping/dropping findings. Zero extra infra; always available.
- **Web dashboard** — `FastAPI` serves one `index.html`; a `WebSocket` streams events.
  Each event animates: an agent node lights up, an attack arrow fires, a flag turns red,
  the attack-chain graph grows. This is the "wow" artifact for the interview.

Because both only consume events, we can replay a saved event log to reproduce a run —
useful for demos and for recording a video.

---

## 8. Safety — the scope gate

This is a first-class feature, not an afterthought.

- Hydra reads `targets.yaml`, an explicit allow-list of authorized targets.
- **Default is local-only**: unless a target is listed and explicitly marked, Hydra only
  acts against localhost / loopback and refuses anything else, loudly, before any attack.
- **Every request is checked**, including each redirect hop and every model-supplied path,
  by the one HTTP client the pipeline uses (`core/http_client.py`).
- Rationale we can state in an interview: *"By design you physically cannot point it at a
  system you don't own."* That line is the difference between a security engineer and
  someone running a script.

---

## 9. Evals & metrics

- We keep a target with a **known** set of planted vulnerabilities (`evals/planted.yaml`).
- After a run, `evals/score.py` compares Hydra's verified findings to the planted list
  and prints: **found / missed / false-positives**, plus run time and estimated cost.
- The headline we are working toward: *"found 13/15 planted, 0 false positives,
  in ~18 min for ~$2 — plus N real findings on a real project."*
- Metrics are the real differentiator; they prove the tool works.

---

## 10. Roadmap

### Week 1 — a thin vertical slice that runs end-to-end
Demo target: **OWASP Juice Shop** (a deliberately vulnerable web app, Docker, legal to attack).

| Day | Deliverable |
|---|---|
| 1–2 | Skeleton: `models`, `config`, `scope gate`, `event bus`, `LLMClient` + `MockClient`, basic recon. |
| 3   | First head (`auth` / access-control) against Juice Shop. |
| 4–5 | Live web dashboard wired to the event bus, with animation. |
| 6   | Verifier + HTML report builder. |
| 7   | Second head + first chain + a README with real numbers. |

Milestone: one command runs recon → one or two heads → verify → report, visible live.

### Later
- ✅ More heads (injection, data exposure, secrets, business logic, csrf — six total).
- ✅ Security Headers head: a seventh, deterministic (no-LLM) web head that checks the
  fingerprinted response for standard hardening headers (CSP, HSTS, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy) against the OWASP Secure
  Headers Project baseline — a recognized, well-defined check, so it's a lookup rather
  than a model call, same reasoning as `source_secrets`/`apk_exposure`.
- ✅ APK target groundwork (ties directly to Appdome's world) — manifest/permission
  exposure via androguard, unit-tested against a hand-built manifest tree; not yet
  smoke-tested against a real compiled `.apk` (needs Android build tooling or network
  access this sandbox doesn't have).
- ✅ Source-directory target (deterministic hardcoded-secret scanning, no LLM call).
- ✅ CI integration: ruff + mypy + pytest + evals on every push.
- ✅ Real crawling + parameter/form discovery, dedup across heads, bounded concurrency,
  hardened OpenAI and Anthropic clients (shared timeout + retry-on-transient-error).
- ✅ API schema discovery: recon reads the target's own OpenAPI/Swagger document, so an
  API-only target (like the demo app, which links to nothing) still gives the heads its
  routes and inputs.
- ✅ Response sampling: recon sends one GET to each documented GET endpoint and discovered
  path, and gives the heads a short, secret-masked snippet to base proofs on. Documented
  state-changing methods are recorded, never called, during recon.
- ✅ SARIF export: `--format sarif` (or `both`) writes a SARIF 2.1.0 log for CI tools,
  one file per run. Not yet uploaded to a real CI code-scanning service.
- ✅ Scope on every request: model-supplied paths and redirect hops are checked before
  they are sent, not only the starting address.
- ✅ No empty proofs: a finding whose proof states no expected result is dropped.
- ✅ Validate the model's structured output against the real schema it was asked to
  follow, self-correcting with retried feedback before only then logging a warning.
- ✅ A versioned prompt registry, token/cost accounting, and an opt-in response cache —
  the production-plumbing layer around the model, not the attack logic itself.
- ✅ Richer chaining: the model is given each finding's severity and a short evidence
  snippet (not just its title) to actually reason about how one finding enables another;
  chains are ranked by combined severity and deduped when the model proposes the same
  finding set twice. `SEVERITY_ORDER` is now one shared constant (`core/models.py`),
  not duplicated between the report and the chainer.
- ✅ Config hardening and demo-mode honesty: `.env` is loaded at startup (shell env
  still wins), an unknown `HYDRA_LLM` or a real provider missing its key is a hard
  error instead of a silent fall-back to mock, every report is stamped with its run
  mode/id/version and a mock run gets a visible "DEMO MODE" banner so a screenshot
  can't be mistaken for a real finding, and each run writes its own timestamped
  report instead of overwriting the last one.
- ✅ Evals score by proof location, not just head name: a finding only counts as
  matching a planted bug if its reproducible proof also points at that bug's path
  (or, for `security_headers`, the specific missing header) — crediting any finding
  from the right head regardless of what it actually found was too generous.
- ✅ Dashboard hardening: cards only show once a finding is actually verified
  (`verify.kept`) and disappear on `verify.dropped`, so the live view matches the
  report; target/model text is rendered via `textContent` (no HTML injection from a
  target-controlled string); replayed events are skipped after a reconnect.
- ✅ Windows portability: project-owned HTML (dashboard page, report template, the
  report itself) is read/written with an explicit `encoding="utf-8"`, since Windows'
  default text encoding is the locale code page, not UTF-8.
- Still open:
  - Confirming a real (non-mock) model run end-to-end (blocked so far only by sandbox
    network restrictions on api.openai.com — the plumbing is built and unit-tested;
    in progress locally).
  - Two "wow"-factor visuals from §7/§9 that were simplified during building and never
    circled back to: the report's attack-chain section is a plain text arrow-chain
    (`A → B → C` + narrative), not a drawn graph; the live dashboard animates pipeline
    *stages* lighting up, not individual agent/attack-chain nodes growing. Functionally
    nothing is missing (the chain data and every event are there to render either way) —
    this is presentation polish for a demo, not an engineering gap.
  - Saved-event-log replay (§7's "replay a saved event log to reproduce a run, useful
    for demos and recording a video") was never built — today only a live run streams
    events; there's no record/replay mode.
  - A real external, authorized target (deliberately not done — no authorization exists
    yet).
  - A public "break-the-clock" leaderboard (optional, fun, not required).

---

## 11. Tech stack

- **Python 3.12**, `asyncio` throughout.
- **openai** and **anthropic** — the two interchangeable model providers.
- **jsonschema** — validates a model's structured response against its real schema.
- **httpx** — async HTTP against web targets.
- **FastAPI** + **uvicorn** + **websockets** — the dashboard.
- **dataclasses** — settings and all shared models (no pydantic: `jsonschema` already
  covers the one place runtime validation earns its keep — the model's own output —
  so a second, heavier validation layer over our own dataclasses wasn't needed).
- **rich** — the terminal view.
- **pyyaml** — the scope file.
- Dev: **pytest**, **ruff** (lint + format), **mypy** (types).

---

## 12. Open questions (to revisit)
- Exact OpenAI model per task (a cheaper model for routing, a stronger one for analysis?).
- How far to push dynamic execution of web targets vs. request-level probing in week 1.
- Report styling — plain and clean first; polish later.

---

## 13. Honest review & roadmap: from "runs end-to-end" to "worth trusting"

This section is a candid assessment written after reading the full codebase and
after a real-model run (OpenAI, `gpt-4o-mini`) against a locally-hosted,
intentionally-vulnerable OWASP-API-Top-10 practice API. It is the source of
truth for *what to build next and in what order*. It replaces the scattered
"still open" bullets in §10 with a prioritized plan.

The verdict up front: **the architecture is good and mostly done; the testing
depth is shallow, and depth — not structure — is what's missing.** Hydra today
is an excellent single-request, unauthenticated scanner with a clean pipeline.
A tool worth trusting has to log in, carry state across several steps, and never
cry wolf. None of those three are true yet.

### 13.1 What already works (do not rebuild)

These are solid and should be treated as the stable base:

- The **scope gate** (`core/scope.py` + `core/http_client.py`): checked on every
  request and redirect hop, local-only by default, no bypass. Keep this exactly
  as strict — every improvement below must still pass through it.
- The **swappable LLM layer** (`llm/`): two real providers behind one interface,
  shared retry, schema validation with self-correction, versioned prompt
  registry, token/cost accounting, opt-in cache. This is production-grade
  plumbing and is ready to carry heavier use.
- The **deterministic heads** (`security_headers`, `source_secrets`,
  `apk_exposure`): correct, fast, no model cost, re-verifiable. The right pattern
  for any check with one well-defined answer.
- **Event bus + two UIs, dedup, SARIF, per-run reports, demo-mode honesty.**
  Clean separation; nothing here is holding the tool back.

### 13.2 What the real run actually showed

Run against the practice API with a real model, the output was:

- **One arguably-real finding** (excessive data exposure in an order response).
- **Two false positives**: endpoints that returned `401 Unauthorized` were
  reported as "Missing Authentication" / "Unauthorized Access" findings. A `401`
  is the server *correctly refusing* — reporting it as a hole is backwards.
- Everything else was the deterministic `security_headers` head.
- **Every genuinely interesting class the target is built to teach was missed** —
  broken object/function-level authorization, mass assignment, JWT forgery,
  SSRF, injection, rate-limiting — because all of them live behind a login and
  require more than one request to prove.

Two root causes explain almost all of this, and they drive the roadmap:

1. **Hydra never authenticates.** The heads only ever see what an anonymous
   visitor sees, so on any real app the entire authenticated surface — i.e. the
   interesting part — is invisible, and what's left is public pages and refusals.
2. **A "proof" is a single request, and "verified" only means "reproduced".**
   The verifier (`verify/verifier.py`) re-sends the one request and checks the
   status/body/header matched what the model predicted. It confirms the request
   *reproduces*; it does **not** confirm the response *demonstrates a security
   failure*. A model that predicts `401` gets its `401`, so the finding is
   "verified" and kept. Reproducibility is not the same as vulnerability.

### 13.3 The gaps, ranked by how much they matter

| # | Gap | Why it matters | Rough size |
|---|-----|----------------|-----------|
| G1 | **No authentication / session state** | Without a login the whole authenticated surface is invisible; most real findings are unreachable. Foundational — unblocks G2, G5. | Large |
| G2 | **Single-request proofs; no multi-step / stateful attacks** | BOLA, BFLA, mass assignment, password-reset abuse, SSRF, injection-then-read all need an ordered sequence (and often two identities). The `ProofCheck` model itself only holds one request. | Large |
| G3 | **No false-positive discipline (reproduced ≠ vulnerable)** | The tool reports server refusals as holes. One false positive costs more trust than three real findings earn. Directly fixes what the real run got wrong. | Medium |
| G4 | **Detection & precision are not measured on anything real** | `evals/` only scores the 7 planted bugs in the bundled demo, in mock mode — that proves wiring, not detection. "Measured, not vibes" (§9) isn't true yet on a real target, and false positives aren't counted at all. | Medium |
| G5 | **Narrow vulnerability-class coverage** | Current heads are mostly single-request web issues. The API-Top-10 classes (object/function-level authz, mass assignment, JWT, SSRF, NoSQL/SQL, rate-limit, LLM prompt-injection) are mostly unreachable until G1+G2 land, then each is a small head. | Medium (incremental) |
| G6 | **Chaining amplifies whatever it's given** | The chainer weaves *verified* findings into narratives — including false positives — making wrong results look more convincing. Mostly resolved for free once G3 stops false positives reaching it. | Small |
| G7 | **Only one weak model, tried once, unmeasured** | `gpt-4o-mini` is cheap and is part of why the false positives happened. No strong-model run, no recorded cost/time/precision baseline. | Small–Medium |
| G8 | **Cost & speed controls for heavier runs** | Usage is tracked but not bounded. Multi-step testing multiplies calls; needs a budget/cap and per-task model choice (cheap for routing, strong for judgment). | Medium |
| G9 | **Presentation polish** | Attack-chain graphic (today a text arrow-chain), per-head live animation (today pipeline-stage animation), and run record/replay. Real but cosmetic. | Small each |
| G10 | **Reliability against messy real targets** | Timeouts, partial responses, rate-limited/again targets, retries without hammering. Matters once pointed at real apps rather than the tidy demo. | Medium |

### 13.4 Prioritized roadmap

Ordered so each phase unlocks the next and so the trust-critical fix (G3) lands
early. **Everything stays behind the scope gate and local-only by default.**

**Phase 1 — Stop lying (G3, G6).** *Smallest, highest trust-per-unit-effort; do
it first.* Before a finding can be kept, its proof must demonstrate a *failure*,
not a refusal: at minimum, never keep a finding whose own proof expects a
`401`/`403`/"unauthorized" outcome, and prefer a **control comparison** — the
action succeeds where an anonymous or wrong-user request is refused. This single
change would have dropped both false positives from the real run, and it stops
the chainer from dressing them up. No new capability required.

**Phase 2 — Log in (G1).** An auth step in recon that performs a configured
register/login flow and an authenticated HTTP client that carries the resulting
token/cookie, so heads can run both unauthenticated *and* as a real user. Keep
it declarative and target-agnostic (a small auth profile per target), never
hardcoded. This is the foundational unlock.

**Phase 3 — Act in steps, as more than one identity (G2).** Generalize a proof
from one `ProofCheck` into a short **ordered sequence** with value capture
(capture a field from response N, reuse it in request N+1) and a notion of **two
identities** (user A's resource, fetched as user B). This is the model-level
change that makes BOLA, BFLA, mass assignment and reset-abuse *provable* instead
of guessable. Depends on Phase 2.

**Phase 4 — Measure, on something real (G4, G7).** Extend `evals/` to score
against a real, authenticated known-holes target (its answer key kept **out of
this public repo**), reporting found / missed **and false-positive count /
precision**, plus time and cost — and run it with a strong model to set an
honest baseline. This is how we'll know Phases 1–3 actually worked, and it keeps
the project's "measured, not vibes" promise.

**Phase 5 — Breadth (G5).** With auth + stateful proofs in place, add/strengthen
one head per class: object- and function-level access control, mass assignment,
JWT attacks (several are near-deterministic), SSRF (needs an out-of-band
confirmation channel), NoSQL/SQL injection, rate-limiting. Each is a small file,
so this phase is incremental and easy to parallelize or stop at any point.

**Phase 6 — Make heavier runs cheap and reliable (G8, G10).** Per-task model
selection, a run budget/cap, and resilience against messy targets (timeouts,
backoff that doesn't hammer, partial data).

**Phase 7 — Polish (G9).** Drawn attack-chain graph, per-head live animation,
and event-log record/replay for demos. Deliberately last: it makes a good tool
look good, but does nothing for a tool that isn't yet trustworthy.
