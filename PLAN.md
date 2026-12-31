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
- Still open (now organized, in order, into the acceleration plan in §13):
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

## 13. Acceleration plan — galloping to the vision

The skeleton runs end-to-end in demo mode. What turns it from *looks done* into the
serious tool §1 describes is, in order: **prove it works, make it shine, then deepen
it.** Stage 1 and stage 2 can run in parallel. Nothing merges to `main` without
review, and every target still passes the scope gate (§8).

### Stage 1 — make it real (prove detection)
The headline number in §9 is still unmeasured: the demo score comes from scripted
mock answers, so it proves only that the pipeline is wired, not that Hydra finds
anything on its own. Stage 1 runs Hydra with a real model and records a real score.

- **Measured on a hard practice target**, not only the demo app. A deliberately
  vulnerable practice project lives in its own folder on the owner's machine (built
  separately); its planted weaknesses are kept out of this repository, which is
  public. The demo app stays as the fast, offline smoke test.
- The run uses the owner's own API key, locally, and costs a few dollars — so it is
  run by the owner, not from CI or a sandbox.
- **Done when:** a real-model run produces a saved report and a score (found /
  missed / false-positives, run time, estimated cost) against the practice target.

### Stage 2 — make it shine (the demo, in parallel)
The three §7/§9 "wow" items that were simplified during building, each independent
and mergeable on its own:

- Draw the attack-chain graph in the report, instead of the plain-text `A → B → C`.
- Animate individual head and attack-arrow nodes in the live dashboard, not just
  pipeline stages.
- Record a run's event log and replay it, for a repeatable demo or a recorded video.
- **Done when:** each of the three works and is merged separately.

### Stage 3 — deepen it
Once Hydra has proven itself and the demo shines:

- Stronger, deeper attack heads, beyond today's breadth-first set.
- One real, authorized external target — which needs explicit authorization first,
  or the scope gate refuses it by design.
