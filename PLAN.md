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
- Still open work is no longer tracked as scattered bullets here. It is organized,
  de-duplicated and ordered into a single prioritized roadmap in **§13**, which
  folds in the three parallel coverage reviews that preceded it. §13 is the source
  of truth for what to build next and in what order.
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

## 13. Honest review & the single prioritized roadmap

This section is the **source of truth for what to build next and in what order**.
It was written after reading the full codebase, after a real-model run against a
locally-hosted, intentionally-vulnerable practice API, and after three parallel
coverage reviews — one on the classic web/API classes, one on the harder
multi-step and authenticated attacks, and one on everything around the web app
(exposed secrets, dependencies and supply chain, cloud/infra, mobile apps, the
browser side, and discovery depth). Those three reviews and the earlier separate
roadmap are now **folded into this one plan and superseded by it** (see the note
at the end of this section). It replaces the scattered "still open" bullets in §10.

The verdict up front: **the architecture is good and mostly done; the testing
depth is shallow, and depth — not structure — is what's missing.** Hydra today
is an excellent single-request, unauthenticated scanner with a clean pipeline.
A tool worth trusting has to stop crying wolf, log in, and carry state across
several steps. None of those three are true yet, and everything below is ordered
around fixing them before adding breadth.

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
  for any check with one well-defined answer — most of the new breadth below
  follows it.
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
  broken object/function-level authorization, mass assignment, token forgery,
  SSRF, injection, rate-limiting — because all of them live behind a login and
  require more than one request to prove.

Two root causes explain almost all of this, and they drive the order of the plan:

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
| G2 | **Single-request proofs; no multi-step / stateful attacks** | Access-control, mass assignment, reset abuse, SSRF, injection-then-read all need an ordered sequence (and often two identities). The `ProofCheck` model itself only holds one request. | Large |
| G3 | **No false-positive discipline (reproduced ≠ vulnerable)** | The tool reports server refusals as holes. One false positive costs more trust than three real findings earn. Directly fixes what the real run got wrong. | Medium |
| G4 | **Detection & precision are not measured on anything real** | `evals/` only scores the planted bugs in the bundled demo, in mock mode — that proves wiring, not detection. "Measured, not vibes" (§9) isn't true yet on a real target, and false positives aren't counted at all. | Medium |
| G5 | **Narrow vulnerability-class coverage** | Current heads are mostly single-request web issues. Whole families (access-control, injection breadth, exposed secrets beyond five patterns, dependencies/supply chain, cloud/infra, mobile, the browser side) have no head or only a shallow one. | Medium (incremental) |
| G6 | **Chaining amplifies whatever it's given** | The chainer weaves *verified* findings into narratives — including false positives — making wrong results look more convincing. Mostly resolved for free once G3 stops false positives reaching it. | Small |
| G7 | **Only one weak model, tried once, unmeasured** | A cheap model, run once, is part of why the false positives happened. No strong-model run, no recorded cost/time/precision baseline. | Small–Medium |
| G8 | **Cost & speed controls for heavier runs** | Usage is tracked but not bounded. Multi-step testing multiplies calls; needs a budget/cap and per-task model choice (cheap for routing, strong for judgment). | Medium |
| G9 | **Presentation polish** | Attack-chain graphic (today a text arrow-chain), per-head live animation (today pipeline-stage animation), and run record/replay. Real but cosmetic. | Small each |
| G10 | **Reliability against messy real targets** | Timeouts, partial responses, rate-limited targets, retries without hammering. Matters once pointed at real apps rather than the tidy demo. | Medium |

### 13.4 The roadmap

Ordered so each phase unlocks the next and so the trust-critical fixes land
first. **Everything stays behind the scope gate and local-only by default**, and
**nothing merges without review**. The guiding sequence, agreed across all three
coverage reviews, is: *fix the small existing bugs → log in and act in steps →
then grow breadth → polish the demo last.*

#### Phase 1 — Correctness & honesty first (G3, G6, plus existing-code defects)

*Smallest, highest trust-per-unit-effort; nothing new is added until this is done.*

- **Reproduced ≠ vulnerable.** Before a finding can be kept, its proof must
  demonstrate a *failure*, not a refusal: never keep a finding whose own proof
  expects a `401`/`403`/"unauthorized" outcome, and prefer a **control
  comparison** — the action succeeds where an anonymous or wrong-user request is
  refused. This one change would have dropped both false positives from the real
  run and stops the chainer (G6) from dressing them up. No new capability needed.
- **Fix the CSRF false positive.** The current `csrf` head flags any token-less
  state-change, but a request authenticated by a bearer token or custom header
  (not a cookie) is not CSRF-able. Gate the head on cookie-based auth before it
  reports. Pure precision win, tiny.
- **Fix the known defects in the existing scanners** (found by reading the code;
  most reproduced by direct calls). Each is small and each is a *silent miss* or a
  *false alarm* today:
  - The web secret-masking helper only knows a handful of key prefixes, so some
    real key types (and DB URLs with passwords) pass through in plain text to the
    model provider — against that module's own promise. Widen it (shared with the
    secrets work in Phase 5).
    Two secrets of the same type in one file collapse into one finding, because the
    proof is only file + pattern; the second is silently dropped.
  - A project stored under a folder literally named `build`/`dist`/`venv` is skipped
    entirely, because the skip-directory check looks at parent folders of the
    target too — zero files scanned, report looks clean.
  - Linked JavaScript is fetched during crawl and then discarded (only HTML is
    kept), so the secrets head is told to look in scripts it usually never sees.
  - Source scans silently stop at a file-count and file-size limit without saying
    so, so "no findings" can mean "not looked at".
  - The APK rules misfire at the edges: the normal launcher activity is reported as
    an unguarded export; cleartext-traffic default is judged without regard to the
    target SDK version; any permission (even one every app gets) counts as a guard.
- **Say what was *not* covered.** Add a coverage line to the report/run output:
  limits reached, files skipped, hosts refused. "No findings" must never be
  confused with "did not look".

#### Phase 2 — Log in (G1 / the identity foundation)

The single highest-leverage unlock. An auth step in recon that performs a
configured register/login flow and an authenticated HTTP client that carries the
resulting token/cookie, so heads can run both unauthenticated *and* as a real
user. Keep it declarative and target-agnostic (a small auth profile per target,
credentials in config/env and never committed), performed through the **same
scoped client** so logging in is itself scope-gated. Recon should sample key
endpoints **both anonymously and authenticated** so heads can see the difference.
Let a proof reference an *identity* rather than a frozen token, so the verifier
resolves a fresh credential at verify time (which also fixes token expiry).

#### Phase 3 — Act in steps, as more than one identity (G2 / the stateful foundation)

Generalize a proof from one `ProofCheck` into a short **ordered sequence** with
value capture (capture a field from response N, reuse it in request N+1) and a
notion of **two identities** (user A's resource, fetched as user B). During recon,
map which endpoints *emit* identifiers and which *consume* them, so heads propose
realistic orderings instead of guessing. Upgrade chaining so a chain can be
**executed and verified as a sequence**, not only narrated — this closes the loop
between §1's promise and the code. Every hop still goes through the scoped client;
prefer idempotent/reversible steps and surface what will be sent.

#### Phase 4 — Measure, on something real (G4, G7)

Extend `evals/` to score against a real, authenticated known-holes target (its
answer key kept **out of this public repo**), reporting found / missed **and
false-positive count / precision**, plus time and cost — and run it with a strong
model to set an honest baseline. This is how we'll know Phases 1–3 worked, and it
keeps the "measured, not vibes" promise. Every new check should also ship with one
planted example it must find and one clean example it must leave alone.

#### Phase 5 — Breadth of coverage (G5)

With honesty, auth and stateful proofs in place, grow coverage. This is where the
three reviews' long gap lists live; it is incremental and easy to stop at any
point. Ordered within the phase by payoff-per-effort:

**5a — Cheap deterministic heads (can start alongside Phase 2; no auth needed).**
Each is a small lookup, not a model call, in the `security_headers` pattern:
token weaknesses (`alg:none`, unsigned acceptance, trivially weak signing secrets
on a token the tool already holds); CORS misconfiguration (reflected origin or
`*` together with credentials); misconfiguration breadth (directory listing,
dangerous HTTP methods, verbose stack-trace errors, exposed `/.git`, `/.env`,
Swagger/metrics/debug endpoints); cookie flags (missing `HttpOnly`/`Secure`/
`SameSite` on session cookies); header *quality* rather than mere presence (a
content policy that allows everything, ignored `frame-ancestors`), checked on more
than the root path.

**5b — The access-control family (needs Phase 2 + Phase 3).** The highest-impact
coverage, and the classes the real run missed: broken **object-level**
authorization (two identities + control comparison — the Phase 1 discipline
applied to access control), broken **function-level** authorization (a low-privilege
identity reaching an admin-only function), and **mass assignment** (POST an
unexpected privileged field, then read the object back to confirm it stuck).
Deeper **authentication-flow** attacks (no-rate-limit login/OTP, predictable
reset tokens, user enumeration) also live here.

**5c — Injection breadth (needs a richer proof model).** Reflected XSS (the single
most glaring absence relative to the CWE Top 25 — reflect a marked payload, confirm
it returns unencoded); blind SQL and command injection by behaviour (boolean- and
time-based — the near-false-positive-free signal, which fits the "proof must
reproduce" model well); and one small head each for path traversal, SSTI, XXE,
open redirect and file upload.

**5d — Beyond the web app.** Breadth outward from the running site, mostly
rule-based:
  - *Secrets, everywhere.* One shared, much larger key-pattern list reused across
    source, web and mobile (the Phase 1 masking fix is the start of it); read whole
    served JavaScript files and source maps rather than snippets; scan local `.git`
    history (a deleted key still lives in old commits). Always store a one-way
    fingerprint, never the value, and **never test whether a key works**.
  - *Dependencies & supply chain.* Read lockfiles and compare exact versions to a
    pre-downloaded, offline vulnerability database (npm and Python first); flag
    known-malicious packages, loose/un-pinned installs, hallucinated/nonexistent
    package names, and unsafe CI pipelines (unpinned actions, broad permissions,
    untrusted input in commands). A vulnerable version present is labelled "present",
    not "exploitable". (Hydra's own CI and `requirements.txt` are a fair first test.)
  - *Cloud, infra & exposed files.* Public files that should not be (`.git/config`,
    `.env`, backups, DB dumps, status/debug pages — require content unique to the
    file type plus a nonexistent-path control to avoid "always-200" sites); risky
    container/compose setup (root, host access, open DB ports, baked-in secrets);
    open app databases and public storage buckets (these live on *other hosts* — see
    the scope note below).
  - *Mobile (APK).* Read code and resources (androguard already a dependency, no SDK
    needed): secrets in code/resources/bundled JS, network-security config, broken
    certificate/hostname checks, unsafe embedded browser, server addresses that
    reveal undocumented endpoints. A code match proves a risky call *exists*, not
    that it is *reached* — severity must say so. Do a real compiled-APK smoke test
    before trusting the behavioural ones.
  - *Browser side.* The classes that only a real browser can prove — DOM-based XSS,
    cross-window messaging, tokens in browser storage, insecure WebSockets — plus
    reusing that browser as the proof channel for reflected/stored XSS from 5c.

**5e — Discovery depth (raises the ceiling for everything above).** Endpoints
hidden in JavaScript; the site's own maps (`robots.txt` contents, `sitemap.xml`,
`/.well-known/`); a real, bounded, technology-aware path list with a fake-OK
control; richer tech fingerprinting; more API descriptions (GraphQL, Postman);
browser-driven crawl for JS-built pages; combining source + mobile + URL for one
target so routes found in code are tested live; a bounded local-port scan on
approved hosts; and a subdomain list from public certificate records (opt-in,
produces a list only — discovered hosts are never auto-added to scope).

#### Phase 6 — Make heavier runs cheap and reliable (G8, G10)

Per-task model selection (cheap for routing, strong for judgment), a run
budget/cap, and resilience against messy targets (timeouts, backoff that doesn't
hammer, partial data).

#### Phase 7 — Presentation polish (G9)

Deliberately last — it makes a good tool look good but does nothing for a tool
that isn't yet trustworthy. Draw the attack-chain graph in the report (today a
plain-text `A → B → C`); animate individual head and attack-arrow nodes in the
live dashboard (today pipeline stages); and record a run's event log for repeatable
demos and recordings.

### 13.5 Standing rules for every addition

Carried over from all three reviews; these bind every item in Phase 5 onward:

1. **Scope first.** No new traffic path without the gate and a test showing it
   refuses an unapproved host. Classes that touch *other hosts* (open databases,
   storage buckets, subdomains, out-of-band SSRF confirmation) are refused unless
   the owner listed each host — which needs the gate to grow **host + path-prefix**
   rules, since approving a shared cloud host must not approve everyone's data.
   Until then those classes report "found, not tested".
2. **Rules before the model.** Most new checks have one right answer — follow the
   deterministic-head pattern. Use the model to explain and to link, not to decide
   a yes/no that a lookup can settle.
3. **New proof types stay small**, and each gets its own re-check in the verifier.
4. **Reproduced is not dangerous.** Every finding states which it is: *present*,
   *reachable*, or *shown to be exploitable*.
5. **Secrets never travel.** Mask in the report, the event stream and the prompt;
   never test a found key; report "exposed, not tested".
6. **Target files are hostile.** Never install, build or run anything from a
   scanned project; bound the size of unpacked archives and APKs.
7. **Volumetric tests are bounded and gated.** Rate-limit/resource-abuse checks
   prove "N requests in a row, no throttle" with a tiny bounded burst — never a
   flood. "Scope is sacred" (`CLAUDE.md`) covers these explicitly.
8. **A coverage page in the report.** List every class as checked, not applicable,
   or not checked — a scanner is trusted by what it admits it didn't look at.

### 13.6 This section supersedes the earlier planning documents

This §13 folds in and replaces four earlier, still-open planning pull requests, so
the repository ends with **one source of truth**:

- the separate roadmap PR (the honest review this section grew from), and
- the three parallel coverage reviews — classic web/API classes, advanced
  multi-step/authenticated attacks, and the areas beyond the web app.

Once this is merged, those four pull requests can be closed in its favour, and no
separate `docs/coverage-*.md` files are kept. The specific planted-weakness list of
the local practice target is deliberately **not** reproduced here, because this
repository is public.

### 13.7 Smaller items carried over from the superseded documents

§13.4 keeps the main lines of the earlier documents. These smaller items appeared
only in them, and are kept here so closing those pull requests loses nothing. None
is started, and all follow the rules in §13.5.

**Measurement (Phase 4), from the acceleration plan:**

- The real-model run is done by the owner, locally and with the owner's own API key
  (a few dollars), not from CI or a sandbox. The demo app stays the fast, offline
  smoke test.
- Done when a real-model run has produced a saved report and a score: found, missed,
  false positives, run time and estimated cost.

**More checks (Phase 5):**

- *Web and API:* SSRF; NoSQL injection; prompt injection against a target's own LLM
  features; default credentials; undocumented or deprecated API versions reported as a
  finding. Unsafe use of upstream APIs stays out of scope: it is barely testable from
  outside.
- *Secrets:* unnamed secrets (`password = "..."`, random-looking strings) with filters
  for placeholders; published keys whose power later grew, reported as "check
  restrictions".
- *Supply chain:* booby-trapped assistant and editor settings in a repository; old
  libraries served to the browser; libraries inside an APK.
- *Cloud and infrastructure:* Terraform and Kubernetes templates; weak TLS setup;
  subdomains pointing at deleted resources (never claimed by Hydra).
- *Android:* unverified app links and broad file sharing; weak cryptography; unsafe
  storage and logs; debug signing and very old supported versions; running the app on an
  emulator.
- *Browser:* outside scripts without an integrity check and mixed content; client-side
  redirects, template injection, prototype pollution and DOM clobbering; rare classes
  such as cross-site leaks and DNS rebinding.

**Safety condition for any browser-based check:** a browser does not pass through
`core/http_client.py`. All of its traffic must go through a local proxy that applies the
scope gate, and tests must show that redirects, WebSockets, workers and pop-ups to an
unapproved host are blocked, before such a check ships.

**Deliberately not planned:** trying found keys, claiming abandoned addresses, guessing
passwords at scale, load attacks, internet-wide search, or scanning cloud accounts with
the owner's credentials.

**Later, not scheduled:** one real external target, only with explicit authorization
(without it the scope gate refuses by design), and an optional public
"break-the-clock" leaderboard.

**Full research, with sources and sizing:** the reviews of
[classic web and API classes](https://github.com/uriamelaku/hydra/blob/358f6dbcbf11876d65f95698f65ba705ac625801/docs/coverage-classic-web.md),
[advanced multi-step attacks](https://github.com/uriamelaku/hydra/blob/b6617a7a64edc54b84720b9ced1671ff9321610d/docs/coverage-advanced-attacks.md) and
[areas beyond the web app](https://github.com/uriamelaku/hydra/blob/c99cb60f55ea7e84175b4da8f7c3b9f0906766d2/docs/coverage-beyond-web.md)
remain readable in the repository's history.
