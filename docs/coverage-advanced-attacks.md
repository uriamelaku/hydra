# Coverage: advanced, multi-step attacks

> One of three parallel coverage reviews of Hydra. This one covers the **harder,
> modern attacks that need depth rather than breadth**: authentication and
> session handling, broken access control between two different users
> (horizontal and vertical), business-logic flaws, and multi-step attack chains
> where several requests in sequence are needed.
>
> It is research and planning only. Nothing here is built yet, and nothing here
> changes Hydra's scope gate: every proposal below stays local-only by default,
> keeps the "every request is scope-checked" rule, and keeps the "no finding
> without a reproducible proof" rule.

---

## Why this angle matters

Hydra today proves each finding with **one HTTP request** and it **never logs
in**. The verifier (`hydra/verify/verifier.py`) re-runs a single `ProofCheck`:
one method, one path, optional static headers and body, and checks the status
or a substring. There is no concept of an authenticated session, no notion of
"user A versus user B", and no way to run request 2 using something that request
1 returned.

That is exactly where the most serious real-world bugs live. The practice target
in this project (a local copy of OWASP crAPI) makes the point concretely: of its
~18 documented challenges, the majority — BOLA on vehicles and mechanic reports,
broken authentication via password reset, BFLA (deleting another user's video),
mass assignment to get a free refund, JWT forgery — **cannot be proven in a
single unauthenticated GET**. They need an identity, and most need a sequence.

So the coverage gaps in this lane are not "add one more head". They rest on
**two missing foundations**, and several attack heads become possible only once
those foundations exist. The rest of this document is organized that way:
foundations first, then the heads that build on them.

Industry direction backs this framing. Palo Alto Unit 42's **BOLABuster** work
(2024–2025) automates broken-object-level-authorization testing by
**registering/logging in at least two users, collecting their tokens, mapping
producer→consumer endpoint dependencies, and then having one user call another
user's object** — the exact capabilities Hydra lacks. XBOW and the 2025–2026
academic benchmarks for autonomous web pentesting all report the same thing: the
single-request, unauthenticated bugs are largely solved; authenticated,
stateful, multi-step exploitation is the open frontier and where the real
findings (and the real false-positive risk) now sit.

---

## Foundation 1 — Identity and sessions (authenticated testing)

**What it is, in plain terms.** The ability for Hydra to be *logged in* as one
or more test users while it probes, instead of always knocking on the door as an
anonymous stranger. Concretely: hold a credential (a cookie or a bearer token)
and attach it to requests, and know how it was obtained so the verifier can get a
fresh one.

**Does Hydra handle this today?** No. `ProofCheck` can carry static `headers`, so
in theory a human could paste a token into a check — but nothing *acquires* a
token, nothing refreshes an expired one, recon samples only anonymous GETs, and
no head is told "here is a valid session". A token pasted by hand also expires,
which would make the verifier drop a real finding the next time it runs.

**How much it matters.** Foundational — and the single highest-leverage gap in
this whole lane. Without it, every authenticated bug class below is out of reach,
and Hydra structurally cannot touch most of what a real API exposes (crAPI, and
almost any real target, hides its interesting endpoints behind a login). This is
the one that most directly explains "the last real-model run missed exactly these".

**Rough size of work.** Medium–large, and it is the prerequisite for most of what
follows, so it should be built first. Sketch that respects the current design:

- A small `auth/` concept (e.g. `recon/identity.py` + a `Session` model in
  `core/models.py`): config lists one or more test identities — a login request
  (method, path, body) and where the credential comes back (a `Set-Cookie`, or a
  JSON field like `token`). Hydra performs the login through the **same scoped
  HTTP client**, so logging in is itself scope-gated.
- Extend `ProofCheck` with an optional `identity` reference instead of only raw
  `headers`, so a proof says "as user A" rather than carrying a frozen token. The
  verifier resolves that to a *fresh* credential at verify time — which fixes the
  expiry problem and keeps proofs reproducible.
- Recon samples key endpoints **both anonymously and authenticated**, so heads
  can see the difference (an endpoint that returns data only when logged in is a
  very different target).

**Scope note.** Credentials belong in config/env, never committed, same rule as
API keys in `CLAUDE.md`. Login still only ever runs against an authorized target.

---

## Foundation 2 — Stateful, multi-request sequences

**What it is, in plain terms.** The ability to run a short *sequence* of requests
where a later request uses a value from an earlier one — e.g. "create an order,
read back its `order_id`, then act on that `order_id`". Most real exploits are a
little story, not a single line.

**Does Hydra handle this today?** No, in two distinct senses:

1. **Recon** records that state-changing methods (POST/PUT/PATCH/DELETE) exist
   but deliberately never calls them (`recon/sample.py`), so Hydra never observes
   what a write actually does or returns.
2. **The chainer builds a *narrative*, not an *execution*.** `chaining/chainer.py`
   asks the model to link already-verified findings into a story ("leaked key →
   authenticated API → data dump"), and that story is prose in the report. The
   verifier still checks each finding **independently, with one request**. There
   is no step that runs finding-2's request *using finding-1's output*. So a chain
   that only works as a sequence is never actually proven as a sequence — which is
   precisely the "multi-step attack chains" gap.

**How much it matters.** Foundational and high. This is what separates "a scanner
that finds isolated weaknesses" from "a tool that demonstrates an attack". It is
also what the vision in `PLAN.md` §1 explicitly promises ("chaining a single
finding into a real attack chain") but the code does not yet deliver as a
*reproducible* artifact.

**Rough size of work.** Large; the deepest item here. Sketch:

- A `ProofSequence`: an ordered list of steps, each a request, with a way to
  **capture** a value from a response (a JSON path or a regex) into a named
  variable and **substitute** it into a later step. The verifier gains a branch
  that runs the sequence start-to-finish and checks the final expectation — every
  step still going through the scoped client, so each hop is scope-checked.
- Producer→consumer dependency mapping during recon (Unit 42's framing): mark
  endpoints that *emit* identifiers and those that *consume* them, so heads and
  the chainer can propose realistic orderings instead of guessing.
- Upgrade chaining so a chain can be **executed and verified as a sequence**, not
  only narrated. This closes the loop between `PLAN.md`'s promise and the code.

**Guardrail.** This introduces real writes against the target. It stays safe by
construction: only against in-scope/local targets, and the sequence runner should
prefer idempotent/reversible steps and surface what it will send, consistent with
Hydra's "you physically cannot point it at a system you don't own" stance.

---

## Head gaps that build on the foundations

Each of these is a relatively small head **once Foundations 1 and 2 exist**; most
are impossible without them.

### Broken object-level authorization (BOLA / IDOR) — two-user differential

**What it is.** User A asks for user B's object (a vehicle, an invoice, a report)
by its ID and gets it, because the server checks that *you are logged in* but not
that *you own the thing*. crAPI challenges 1–2 and 4.

**Today?** Partially, and weakly. The `auth` head is a single-request LLM head; it
can guess "try `/api/users/2`" (and does, on the toy demo app, where IDs are
sequential and there is no auth at all). But it has **no second user to compare
against**, so on any real app it cannot tell "I'm allowed to see this" from "I
just saw someone else's data", and it cannot discover a non-sequential ID
(crAPI uses GUIDs — you must *obtain* user B's real ID from somewhere). BOLA
famously returns a normal `200`, so status alone is not proof.

**Matters:** very high — BOLA/BAC is OWASP API #1 and OWASP Web A01, and the
flagship crAPI challenge.

**Size:** small-to-medium head on top of the foundations. The real design is the
**differential check**: establish A's own object as a baseline, obtain B's ID (via
a producer endpoint), then show A reading B's object. The proof is "A's session +
B's id → B's data", which Foundation 1 (identities) + Foundation 2 (producer→
consumer) make expressible and reproducible.

### Broken function-level authorization (BFLA) — vertical escalation

**What it is.** A regular user calls an **admin / privileged** function (delete
any video, promote an account) that should be refused for their role. crAPI
challenge 7.

**Today?** No. No role model, no admin-endpoint discovery, no privileged vs.
unprivileged comparison.

**Matters:** high.

**Size:** small head on the foundations. Needs at least two identities of
*different privilege*, then "low-priv identity successfully calls a function only
the admin identity should reach". Shadow/undocumented admin routes can be guessed
from REST conventions (`/admin/...`, `DELETE /resource/{id}`), which pairs well
with recon's existing path discovery.

### Authentication-flow attacks (password reset, token forgery, brute force)

**What it is.** Attacks on the *login and recovery machinery itself*: brute-forcing
an OTP / reset flow because there is no rate limiting (crAPI challenge 3), and
forging a session token — e.g. a JWT accepted with `alg:none` or a weak/leaked
signing key (crAPI challenge 15). This project even ships a `keys/jwks.json`,
a strong hint JWT handling is in scope.

**Today?** No. The `auth` head's name is about *access control*, not about the
authentication mechanism; there is no JWT handling, no reset-flow modeling, no
rate-limit probing.

**Matters:** high — full account takeover.

**Size:** medium. Two fairly independent sub-pieces:
- **JWT weaknesses** — a largely *deterministic* head (like `security_headers`):
  decode a token Hydra holds, test `alg:none`, test known/weak secrets against the
  shipped JWKS, check expiry/signature enforcement. Deterministic ⇒ cheap, no
  model call, and a very clean reproducible proof.
- **Reset/OTP & rate-limit abuse** — needs Foundation 2 (a sequence: request
  reset → iterate guesses) and overlaps with the rate-limiting idea below. Keep
  guess volume tiny and local-only.

### Mass assignment / excessive-property binding

**What it is.** Sending extra fields a client was never meant to set
(`"isAdmin": true`, `"balance": 1000`, `"refunded": true`) and having the server
accept them. crAPI challenges 8–10.

**Today?** No head at all.

**Matters:** high — it is the mechanism behind crAPI's "free item" and
"+$1,000 balance" bugs, and it maps to OWASP API #6.

**Size:** small-to-medium head, but it depends on both foundations: you must be
authenticated to a writable resource (F1) and usually read the object back to
*confirm the extra field stuck* (F2). The API schema recon already parses request
bodies, so the head can propose which extra properties to try from the documented
model plus common privileged names.

### Rate-limiting / resource-abuse (OWASP API #4)

**What it is.** A sensitive or expensive action that can be repeated without
limit — which both enables the brute-force above and is a finding in itself
(crAPI challenge 6).

**Today?** No.

**Matters:** medium.

**Size:** small, but **handle with care** — this is the one class that shades into
denial-of-service. Keep it to a *small, bounded* burst that proves "N identical
requests in a row all returned 200 with no throttling", never a flood, and only
against a local/authorized target. Proving absence-of-a-limit cheaply, without
behaving like an attacker, is the whole design problem here.

---

## Suggested order of work

1. **Foundation 1 (identities/sessions).** Unlocks the most and is the clearest
   explanation for the missed findings. Build first.
2. **BOLA two-user differential** and **BFLA**. Highest-value heads, and they need
   only Foundation 1 plus a light producer→consumer notion.
3. **Foundation 2 (stateful sequences)** and the **executable, verified chain**.
   The deepest work; delivers on `PLAN.md`'s core promise.
4. **Mass assignment**, then **JWT** (cheap, deterministic, satisfying), then
   **auth-flow / rate-limiting** (needs the most care around not being abusive).

## What stays unchanged

- The scope gate is untouched: default local-only, every request (including every
  new write and every sequence hop and login) checked by the one scoped client.
- No finding without a reproducible proof: the verifier still re-runs everything,
  now including fresh logins and full sequences, and still drops what it cannot
  reproduce.
- The LLM stays swappable and confined to `llm/`; the new heads reason through the
  abstract client exactly as today's heads do.

---

### Sources

- OWASP Top 10:2025 — https://owasp.org/Top10/2025/0x00_2025-Introduction/
- OWASP API Security Top 10 (BOLA #1, BFLA, mass assignment, unrestricted resource
  consumption) — https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Web Security Testing Guide, Business Logic Testing —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/
- Palo Alto Unit 42, "Automated BOLA Detection and AI" (BOLABuster: multi-user
  tokens, producer/consumer dependency mapping) —
  https://unit42.paloaltonetworks.com/automated-bola-detection-and-ai/
- PortSwigger, "Smashing the state machine" / web race conditions (multi-request,
  stateful exploitation) — https://portswigger.net/research/smashing-the-state-machine
- RFC 9700, OAuth 2.0 Security Best Current Practice (Jan 2025) —
  https://www.rfc-editor.org/rfc/rfc9700.html
- XBOW, "We ran 1,060 autonomous attacks" —
  https://xbow.com/blog/we-ran-1060-autonomous-attacks
- OWASP crAPI (the practice target in this project) — https://github.com/OWASP/crAPI
