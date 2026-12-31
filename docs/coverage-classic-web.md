# Coverage: classic web & API vulnerability classes

> Research & planning only. This document maps the **well-established** web and
> API vulnerability classes — the ones a complete scanner is expected to cover —
> against what Hydra detects today, and sizes the work to close each gap.
> It proposes no detection code and runs Hydra against nothing. Every proposal
> here stays behind the scope gate (`core/scope.py`) and local-only by default,
> exactly as `PLAN.md` §8 and `CLAUDE.md` require.

This is one of three parallel coverage reviews. This one owns **breadth of the
classic classes**: OWASP Top 10, OWASP API Security Top 10, and the common
injection / access-control / authentication / misconfiguration families. The
*harder* modern and multi-step business-logic attacks, and the areas beyond the
classic web app (client-side, cloud/infra, supply chain), are covered by the
other two reviews, so they are only pointed at here, not detailed.

---

## 1. The reference lists this is measured against

Four current, authoritative catalogues define "classic":

- **OWASP Top 10:2025** — the 8th edition, broadest web risk list.
  ([owasp.org](https://top10.owasp.org/2025/0x00_2025-Introduction/))
- **OWASP API Security Top 10:2023** — still the current edition as of late 2026;
  no successor announced.
  ([owasp.org](https://owasp.org/API-Security/editions/2023/en/0x11-t10/))
- **CWE Top 25 Most Dangerous Software Weaknesses (2026)**, published Jan 2026.
  ([cwe.mitre.org](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html))
- **OWASP Web Security Testing Guide (WSTG)** — the test-by-test checklist.
  ([owasp.org](https://owasp.org/www-project-web-security-testing-guide/))

### OWASP Top 10:2025
A01 Broken Access Control (now **includes SSRF**) · A02 Security Misconfiguration ·
A03 Software Supply Chain Failures *(new)* · A04 Cryptographic Failures ·
A05 Injection · A06 Insecure Design · A07 Authentication Failures ·
A08 Software or Data Integrity Failures · A09 Security Logging & Alerting Failures ·
A10 Mishandling of Exceptional Conditions *(new)*.

### OWASP API Security Top 10:2023
API1 Broken Object Level Authorization (BOLA) · API2 Broken Authentication ·
API3 Broken Object Property Level Authorization (incl. mass assignment) ·
API4 Unrestricted Resource Consumption · API5 Broken Function Level Authorization
(BFLA) · API6 Unrestricted Access to Sensitive Business Flows · API7 SSRF ·
API8 Security Misconfiguration · API9 Improper Inventory Management ·
API10 Unsafe Consumption of APIs.

### CWE Top 25 (2026), top ranks
CWE-79 XSS (#1) · CWE-78 OS Command Injection (#2, up from #9) · CWE-89 SQLi (#3) ·
CWE-306 Missing Authentication (#4) · CWE-284 Improper Access Control (#5) ·
CWE-94 Code Injection (#6) · CWE-22 Path Traversal (#7) · CWE-502 Insecure
Deserialization (#8) · CWE-862 Missing Authorization (#10) · CWE-918 SSRF (#13) ·
CWE-287 Improper Authentication (#14) · CWE-434 Unrestricted Upload (#15) ·
CWE-200 Information Exposure (#21) · CWE-863 Incorrect Authorization (#22) ·
CWE-77 Command Injection (#24).

---

## 2. What Hydra detects today (this review's lane)

Hydra's web heads (`hydra/attackers/`) are LLM-driven and share one shape: given
recon, the model proposes findings, each with a single-request `ProofCheck` the
verifier re-runs (`verify/verifier.py`). Three heads are deterministic (no model
call). Relevant to the classic classes:

| Head | Class it targets | How |
|------|------------------|-----|
| `auth` | Broken access control / authentication | LLM proposes, one request |
| `injection` | SQL & command injection | puts `'` in a query param, matches a SQL-error string |
| `data_exposure` | Sensitive data exposure | LLM flags readable config / verbose errors / PII in a sample |
| `secrets` | Exposed credentials to clients | LLM flags `sk_live_`, `AKIA`, … in sampled bodies |
| `business_logic` | Logic flaws | LLM proposes an abusive value on a state-changing route |
| `csrf` | CSRF | LLM flags a state-changing route taking no anti-CSRF token |
| `security_headers` | Missing hardening headers | **deterministic** CSP/HSTS/XFO/… baseline |

Three structural limits (from `PLAN.md` §13's honest review) shape everything
below and are the real story, more than any single missing head:

1. **Hydra never authenticates.** Heads see only the anonymous surface, so the
   whole authenticated API — where most classic *API* findings live — is invisible.
2. **A proof is one request.** `ProofCheck` holds a single call, so any class
   that needs an ordered sequence or two identities can't be *proven*.
3. **Reproduced ≠ vulnerable.** The verifier confirms the predicted response
   recurred, not that it demonstrates a *failure* — so a correct `401` refusal
   can be "verified" as a hole (this really happened on the practice run).

These are already named as gaps G1–G3 in `PLAN.md` §13; this review does **not**
re-propose them. It assumes they get fixed and asks, on top of that, *which
classic classes still have no head at all*.

---

## 3. Coverage map — classic classes

Legend: **✅ covered** (a head exists and can prove it) · **🟡 partial** (a head
exists but is shallow, or the class is only reachable once auth/multi-step land) ·
**❌ gap** (no head).

| Class (OWASP / CWE ref) | Status | In plain terms | Matters | Size to add |
|---|---|---|---|---|
| **SQL injection** (A05, API, CWE-89) | 🟡 partial | Only error-based: one `'`, match a DB-error string. Misses blind (boolean/time-based) SQLi entirely. | High — blind SQLi is the common real case | Medium |
| **OS/command injection** (A05, CWE-78 #2) | 🟡 partial | Folded into the `injection` head's prompt but no real technique: no OOB, no time-delay probe. | High — CWE-78 is #2 this year | Medium |
| **Cross-site scripting (XSS)** (A03-2021/A05, CWE-79 #1) | ❌ gap | Inject a script payload in a parameter and see it reflected unencoded in the response. | **Very high** — the #1 weakness and absent | Medium |
| **Path traversal / LFI** (A01, CWE-22 #7) | ❌ gap | `../../etc/passwd` style access to files outside the web root. | High | Small–Medium |
| **Server-side template injection (SSTI)** | ❌ gap | Template syntax (`{{7*7}}`) evaluated by the server. | Medium | Small–Medium |
| **XML external entity (XXE)** | ❌ gap | XML parser resolves attacker entities to read files / SSRF. | Medium | Medium |
| **SSRF** (A01-2025, API7, CWE-918) | ❌ gap | Make the server fetch an attacker URL (e.g. cloud metadata). Needs an out-of-band confirmation channel. | High — now part of A01 | Medium–Large |
| **Broken object-level authz / BOLA / IDOR** (API1, CWE-639) | 🟡 partial | Change an id to read another user's object. Needs **two identities** + control comparison. | **Very high** — #1 API risk | Medium (after G1+G2) |
| **Broken function-level authz / BFLA** (API5, CWE-862 #10) | 🟡 partial | A normal user reaching an admin-only function. Needs auth + a control request. | Very high | Medium (after G1+G2) |
| **Mass assignment / BOPLA** (API3) | 🟡 partial | POST an extra field (`"isAdmin":true`) the server blindly binds. Needs auth + state check. | High | Medium (after G1+G2) |
| **Broken authentication** (A07, API2, CWE-287 #14) | 🟡 partial | Weak login/token handling: no-rate-limit login, predictable reset, weak JWT. `auth` head can't log in or reason over tokens. | Very high | Medium |
| **JWT weaknesses** (part of API2) | ❌ gap | `alg:none`, weak secret, unverified signature — mostly **deterministic** on a captured token. | High, and cheap | Small (deterministic) |
| **CSRF** (CWE-352 #3) | 🟡 partial | Current head marks any token-less state-change as CSRF → **false positives** on bearer-token / JSON APIs, which aren't CSRF-able. | Medium — precision, not coverage | Small (fix) |
| **Security misconfiguration** (A02 #2, API8) | 🟡 partial | `security_headers` covers hardening headers well; misses dir listing, default creds, verbose errors, exposed admin/debug, dangerous HTTP methods (PUT/TRACE), CORS misconfig. | High — A02 is now #2 | Small each (mostly deterministic) |
| **CORS misconfiguration** | ❌ gap | Reflective/`*`-with-credentials ACAO lets any site read responses. **Deterministic**. | Medium | Small (deterministic) |
| **Sensitive data / info exposure** (A04, CWE-200 #21) | ✅ covered | `data_exposure` + `secrets` handle readable config, PII, leaked keys in sampled bodies. | — | — |
| **Missing/weak hardening headers** | ✅ covered | `security_headers`, deterministic, re-verifiable. | — | — |
| **Unrestricted file upload** (CWE-434 #15) | ❌ gap | Upload an executable/oversized/wrong-type file. | Medium | Medium |
| **Open redirect** | ❌ gap | `?next=//evil.com` redirects off-site; also a phishing/SSRF primitive. | Low–Medium | Small |
| **Rate limiting / resource consumption** (API4, API6) | ❌ gap | No throttle on login, OTP, costly flows → brute force / L7 DoS. | Medium (careful — must not become a DoS tool) | Medium |
| **Improper inventory / shadow & deprecated APIs** (API9) | 🟡 partial | Recon reads the OpenAPI doc; doesn't flag undocumented/`/v1`-vs-`/v2`/debug endpoints as a *finding*. | Medium | Small |
| **Unsafe consumption of third-party APIs** (API10) | ❌ gap | Trusting data from an upstream API. Hard to test dynamically from outside. | Low (for a DAST) | Large / out of scope |

---

## 4. The classic gaps, ranked (this review's recommendation)

Ordered by trust-and-coverage payoff, assuming `PLAN.md` §13's G1 (auth), G2
(multi-step/two-identity proofs) and G3 (reproduced ≠ vulnerable) land first —
they unblock half this table. Each item below is small enough to be one file in
`attackers/`, matching the project's "add a file = add a head" design.

**Tier 1 — cheap, deterministic, high value (do these even before auth lands):**

- **JWT weakness head** — on any JWT the tool sees, check `alg:none`, unsigned
  acceptance, and trivially weak HMAC secrets. Near-deterministic, no model cost,
  re-verifiable — the same pattern as `security_headers`. (API2, high value.)
- **CORS misconfiguration head** — deterministic: send an `Origin` and inspect
  `Access-Control-Allow-Origin`/`-Credentials` for reflect-with-credentials or
  `*`-with-credentials. (A02.)
- **Misconfiguration breadth** — extend the deterministic check family with
  directory listing, dangerous HTTP methods (`TRACE`/`PUT`/`DELETE` accepted),
  verbose stack-trace errors, and exposed `/.git`, `/.env`, Swagger/actuator
  endpoints. (A02 #2, API8, API9.) Each is a small lookup, not a model call.
- **Fix the CSRF false positive** — the current `csrf` head flags any token-less
  state-change, but a request authenticated by a **bearer token or custom
  header** (not a cookie) is not CSRF-able, per the OWASP CSRF cheat sheet. Gate
  the head on cookie-based auth before it reports. Pure precision win, tiny.
  ([cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html))

**Tier 2 — the highest-impact coverage, needs auth + multi-step (G1+G2):**

- **BOLA/IDOR head** (API1, #1 API risk) — as two identities: user B requests
  user A's object id; a finding requires the request to **succeed** where the
  control (anonymous or wrong-user) is refused. This control-comparison *is* the
  G3 fix applied to access control, and mirrors how Escape/BOLABuster do it.
  ([unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/automated-bola-detection-and-ai/))
- **BFLA head** (API5) — same shape, aimed at admin-only functions reached by a
  normal user.
- **Mass assignment / BOPLA head** (API3) — POST an unexpected privileged field
  and confirm it took effect on a follow-up read (needs value capture across two
  requests).
- **Broken-authentication depth** (A07, API2) — no-rate-limit login/OTP,
  predictable password-reset tokens, user enumeration. Overlaps the *modern/
  multi-step* review's turf; coordinate so the brute-force/flow-abuse angle isn't
  built twice.

**Tier 3 — classic injection breadth, needs a richer proof model:**

- **XSS head** (CWE-79 #1) — reflect a marked payload and confirm it comes back
  unencoded. The single most glaring absence relative to the CWE Top 25.
- **Blind SQLi + command injection by behaviour** — boolean (`1=1` vs `1=2`
  response differs) and time-based (a `SLEEP` that actually delays). Time-based
  is the near-false-positive-free signal the industry relies on; it fits Hydra's
  "proof must reproduce" model well.
  ([blog.qualys.com](https://blog.qualys.com/product-tech/2023/02/09/blind-sql-injection-content-based-time-based-approaches))
- **Path traversal, SSTI, XXE, open redirect, file upload** — one small head
  each; all are standard WSTG input-validation tests.

**Tier 4 — careful or out of scope for a DAST:**

- **SSRF** (A01/API7) needs an out-of-band confirmation channel (a callback
  listener). Buildable but larger, and the collaborator must itself stay inside
  the scope model.
- **Rate limiting / L7 flow abuse** (API4/API6) is real but risks turning Hydra
  into a DoS tool — it must be bounded hard and gated, and `CLAUDE.md`'s "scope
  is sacred" rule should explicitly cover volumetric tests.
- **Unsafe consumption of upstream APIs** (API10) and **supply chain** (A03) are
  barely testable from the outside — they belong to the *beyond-the-web-app*
  review, noted here only for completeness.

---

## 5. One-line takeaway

Hydra's classic-class **structure** is sound and its deterministic heads are
exactly right; the breadth gap is concentrated in (a) a handful of cheap
deterministic heads it could add today (JWT, CORS, misconfig breadth, the CSRF
fix) and (b) the access-control family (BOLA/BFLA/mass-assignment) plus injection
breadth (XSS, blind SQLi), which are only *provable* once authentication and
multi-step, two-identity proofs exist. Close those and Hydra covers the classic
OWASP and API Top 10 end to end — all still behind the scope gate, every finding
re-verifiable.
