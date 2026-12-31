# Coverage beyond the classic web app

> Research and planning only. Nothing here is built yet, and Hydra was not run against
> any target for it. Written 31 December 2026, against `main` at `ecea99c`.

<div dir="rtl">

## תקציר בעברית

- **מה בדקתי:** כל מה שמסביב לאתר עצמו: מה שרץ בדפדפן, סיסמאות ומפתחות שדלפו, הגדרות שרתים וענן, רכיבים שהגיעו מאחרים, אפליקציות אנדרואיד, וכמה טוב הכלי מגלה מה בכלל יש לבדוק.
- **המצב היום:** יש התחלה טובה בכל תחום, אבל היא צרה. בתיקיית קוד הכלי מחפש רק חמישה סוגי מפתחות. באפליקציית אנדרואיד הוא קורא רק את דף ההגדרות ולא את הקוד. רכיבים של אחרים והגדרות ענן לא נבדקים בכלל.
- **מה דחוף:** מצאתי שש תקלות קטנות בכלי הקיים שגורמות לו לפספס או להתריע לשווא. כדאי לתקן אותן לפני שמוסיפים משהו חדש.
- **הסדר המומלץ:** תיקון התקלות, חיפוש מפתחות רחב יותר, בדיקת רכיבים של אחרים, קבצים והגדרות שנחשפו, קוד של אפליקציות, מאגרי מידע פתוחים, ובסוף בדיקה בדפדפן אמיתי.
- **מה נשאר אסור:** הכלי לא ינסה מפתחות שמצא, ולא ייגע בכתובת שלא אישרת.

</div>

---

## 1. Scope of this document

In: browser-side issues, exposed secrets, cloud and infrastructure configuration,
dependencies and supply chain, source-code and APK findings, and discovery depth.

Out, because parallel work covers them: classic server-side web and API classes, and
modern, multi-step or business-logic attacks. Reflected and stored XSS and CORS sit on the
border; section 4.5 marks them so they are not planned twice.

**No scanner misses nothing.** The realistic goal is that every known class is either
checked, or listed as not checked. Section 6 proposes making the report say so.

Priority: **High** = common, serious, and provable; **Medium** = serious but rarer or
harder to prove; **Low** = hardening. Size: **S** = one module or less; **M** = a new
module plus a new proof type; **L** = a new subsystem or dependency.

---

## 2. What Hydra does today

| Area | Today | Where |
|---|---|---|
| Browser side | Checks that six headers exist on `/`. No JavaScript is executed. | `attackers/security_headers.py` |
| Secrets, web | The model reads 300-character snippets of up to 15 responses. | `recon/sample.py`, `attackers/secrets.py` |
| Secrets, source | Five patterns, current files only. | `attackers/source_secrets.py` |
| APK | Manifest and permissions only. App code and resources are not read. | `recon/apk.py`, `attackers/apk_exposure.py` |
| Dependencies | Nothing. | none |
| Cloud, containers, pipelines | Nothing. | none |
| Discovery | Five fixed paths, a 25-page crawl, and OpenAPI/Swagger documents. | `recon/surface.py`, `crawl.py`, `api_schema.py` |

---

## 3. Fix first: defects in the existing code

These came from reading the code. Those marked † were also reproduced by calling the
functions directly with made-up input and a fake network.

| # | Defect | Effect | Priority | Size |
|---|---|---|---|---|
| D1 † | **Masking misses common key types.** `redact()` knows six prefixes plus JSON fields with secret-like names. Google, OpenAI project, and Anthropic keys, and database URLs with passwords, pass through in plain text. | A real secret in a sampled response is sent to the model provider, against the promise in that module's docstring. | High | S |
| D2 † | **Two secrets of one type in one file become one finding.** The proof is only file + pattern, so `dedupe_by_check` treats them as repeats. | The second key is silently missing from the report. | High | S |
| D3 † | **A project stored under a folder named `build`, `dist` or `venv` is skipped entirely.** `_in_skip_dir` checks the full path, including parents of the target. | Zero files scanned, and the report looks clean. | High | S |
| D4 † | **Linked JavaScript is fetched and then discarded.** The crawler keeps only HTML, so scripts it finds never reach sampling. | The secrets head is told to look in JavaScript it usually never sees. The demo passes because its API document happens to list the script. | High | S |
| D5 | **Silent limits.** Source scans stop at 2,000 files and skip files over 1 MB without saying so. | "No findings" may mean "not looked at". | Medium | S |
| D6 † | **APK rules are wrong at the edges.** The normal launcher screen is reported as an unguarded export. Clear-text traffic is treated as off when unset, though Android disables it by default only for API 28 and higher ([Android][cleartext]). Any permission counts as a guard, even one every app is granted (read from the code, not reproduced). | One false alarm on almost every app, plus real misses. | Medium | S |

---

## 4. The gaps

### 4.1 Secrets and credentials

**Why it matters.** GitGuardian counted 28.65 million new hardcoded secrets in public GitHub
commits in 2025, up 34%; AI-service secrets rose 81%. Over 64% of secrets confirmed valid in
2022 still worked in January 2026 ([GitGuardian][gg]). Intruder found more than 42,000 tokens
in the JavaScript of about 5 million apps, which ordinary scans miss because they do not read
built bundles ([SecurityBrief][intruder]).

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| S1 | **Recognise far more key types**: GitHub, Google, OpenAI, Anthropic, npm, Telegram, Twilio, SendGrid, database URLs, JWTs, webhook URLs. One shared pattern list for source, web, APK and masking. | Partial (5) | High | S |
| S2 | **Unnamed secrets**: `password = "..."` and random-looking strings, with filters for placeholders and test data. | No | High | M |
| S3 | **Read whole JavaScript files** the site serves, not a 300-character snippet. | No | High | S |
| S4 | **Source maps**: files that turn shrunken JavaScript back into the original source. Often low severity alone, but the recovered source feeds S1–S3 and endpoint discovery. | No | Medium | S |
| S5 | **Git history**: a deleted key is still in old commits. Research on commits developers tried to erase found thousands of active secrets ([Truffle Security][oops]). Read the local `.git` only. | No (`.git` skipped) | High | M |
| S6 | **Keys whose power changed**: Google keys once considered safe to publish can reach Gemini if it is enabled on the same project. CloudSEK found 32 live keys in 22 popular Android apps ([CloudSEK][cloudsek]). Report as "check restrictions", not as a proven leak. | No | Medium | S |

**Proof:** store file, line and a one-way fingerprint of the value, never the value. This
also fixes D2. **Limit:** never test whether a key works. That means logging in to someone
else's service, outside the scope gate. The report should say "exposed, not tested".

### 4.2 Dependencies and supply chain

**Why it matters.** OWASP's 2025 Top 10 ranks supply-chain failures third, and half of its
community survey put them first ([OWASP A03][a03]). In May 2026 one npm campaign compromised over
300 packages ([TrustedSec][shai]). In March 2026 attackers moved nearly all version tags of the
Trivy security scanner's GitHub Action to malicious code ([Aqua][trivy]).

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| P1 | **Known-vulnerable packages**: read lockfiles and compare exact versions to the OSV database. Start with npm and Python. | No | High | M |
| P2 | **Known-malicious packages**: the same database lists these with `MAL-` identifiers ([OpenSSF][openssf]), so this comes almost free with P1. | No | High | S after P1 |
| P3 | **Loose installation**: no lockfile, open version ranges, packages fetched from a raw URL or branch. | No | Medium | S |
| P4 | **Names that do not exist**: AI assistants invent package names an attacker can register. A 2026 preprint found 53 such names still available ([Socket][slop]). Also covers private names missing from the public registry. | No | Medium | M |
| P5 | **Build pipelines**: outside code run with secrets, untrusted text placed in commands, excessive permissions, actions not pinned to an exact commit ([OWASP][gha]). | No | High | M |
| P6 | **Booby-trapped AI-assistant files**: a repository can carry settings (`.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json`) that run commands or redirect keys, or hidden characters in `AGENTS.md`. Real incidents and CVEs are listed by the [CSA][csa]. | No | Medium | M |
| P7 | **Old libraries in the browser**: identify the version of jQuery and similar files the site serves. | No | Medium | M |
| P8 | **Libraries inside an APK**: versions are often stripped, so expect partial results. | No | Medium | M |

**Scope:** prefer an OSV database downloaded in advance and queried offline, which sends no
project data out ([OSV-Scanner][osvoffline]). The download, and P4's registry lookup, are not
target traffic: they need a separate client limited to a fixed list of hosts, switched on by
the user. P4 also discloses package names, including private ones, so keep it off by default.

**Honesty:** a vulnerable version is not proof that the flaw is reachable. Label it "known
vulnerable version present", and keep it out of attack chains unless something else proves use.

**Close to home:** Hydra's own CI uses `actions/checkout@v5` and `setup-python@v6` by tag, sets
no `permissions:`, and `requirements.txt` has open ranges and no lockfile. It is a good first
test for P3 and P5.

### 4.3 Cloud, infrastructure and exposed files

**Why it matters.** UpGuard found 16,326 Supabase databases with publicly readable tables, over
half showing signs of personal data ([UpGuard][upguard]). A 2026 study found about 5 million
servers exposing Git data, with working credentials in about 250,000 configuration files
([Security Affairs][git]).

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| C1 | **Files that should not be public**: `.git/config`, `.env`, backups, database dumps, debug and metrics pages, server status pages. | Mostly no | High | S |
| C2 | **Open app databases**: find Supabase and Firebase details in JavaScript or an APK, and check whether tables, rules or storage are readable without login. | No | High | M |
| C3 | **Public storage buckets**: find bucket names in code and responses, and check for public listing. | No | Medium | M |
| C4 | **Risky container setup**: runs as root, full host access, database ports open to all, default passwords, secrets baked in. Dockerfile and Compose first. | No | High | M |
| C5 | **Risky cloud templates**: Terraform and Kubernetes files that open storage, networks or permissions. OWASP's 2025 Kubernetes list starts with insecure workload settings ([OWASP][k8s]). | No | Medium | L |
| C6 | **Weak encryption setup**: expired certificates, old protocol versions, no redirect to HTTPS. Not applicable to plain local targets. | No | Medium | S |
| C7 | **Forgotten addresses**: a subdomain still pointing at a deleted cloud resource can be claimed by a stranger ([AWS][aws]). | No | Medium | M |

**Proof for C1:** many sites answer "OK" to every path. Require text unique to that file
type **and** a random nonexistent path that does not return it.

**Scope:** C2, C3 and C7 live on *other hosts*. Hydra must refuse them unless the owner listed
each host in `targets.yaml`; otherwise it reports "found, not tested". A shared host needs care:
approving `storage.googleapis.com` would approve everyone's buckets, so the gate first needs
host **plus path prefix** rules. For C2, ask for one row and record column names only. For C7,
never claim the abandoned resource.

### 4.4 Android apps

**Why it matters.** OWASP's Mobile Top 10 leads with improper credential use and weak supply
chain ([OWASP][mobile]). Most items on Android's own risk list are in code or resources
([Android][androidrisks]), which Hydra does not open.

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| A1 | **Secrets in the app**: strings in code, resources, assets and bundled JavaScript, using the S1 list. | No | High | S after S1 |
| A2 | **Network rules file**: which sites may use unencrypted traffic, and whether user-installed certificates are trusted. | No | High | S |
| A3 | **Broken certificate checks**: code that accepts any certificate or host name. | No | High | M |
| A4 | **Unsafe embedded browser**: web pages able to call app code, open local files, or load an address supplied by another app. | No | High | M |
| A5 | **Links that open the app** without verified ownership, and overly broad file sharing. | No | Medium | S |
| A6 | **Weak encryption**: outdated algorithms, fixed keys, predictable random numbers. | No | Medium | M |
| A7 | **Unsafe storage and logs**: personal data in shared storage or system logs. Hard to prove without running the app. | No | Medium | M |
| A8 | **Signing and age**: debug certificate, old signature scheme, very old supported Android version. | No (versions read, unused) | Medium | S |
| A9 | **Server addresses in the app**: often reveals undocumented endpoints. Lists them; tests only approved hosts. | No | High | S |
| A10 | **Running the app** on an emulator to watch real behaviour. | No | Low for now | L |

Androguard, already a dependency, can read code and resources, so A1–A9 need no Android SDK. Code
matches show that a risky call *exists*, not that it is *reached*; severity must reflect that.
PLAN.md notes APK support has never been tried on a real compiled app. Do that before A3–A7.

### 4.5 Browser side

**Why it matters.** The current OWASP testing guide lists 20 browser-side topics
([OWASP WSTG][wstg]). Hydra has a dedicated check for one (framing), plus some header settings.

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| B1 | **Judge header quality, on more than `/`**: a content policy that allows everything passes today, and `frame-ancestors` is ignored when `X-Frame-Options` is missing. | Presence only | Medium | S |
| B2 | **Cookie flags**: login cookies readable by scripts or sent unencrypted. | No | High | S |
| B3 | **Other sites reading responses (CORS)**: reflecting any origin while allowing login cookies. *Border: agree on one owner.* | No | High | S |
| B4 | **Outside scripts without an integrity check**, and pages loading insecure content. | No | Medium | S |
| B5 | **Scripts injected through the page itself (DOM XSS)**: input from the address bar reaches a dangerous function. Needs a real browser. *Reflected and stored XSS belong to the web thread, but should reuse this browser as proof.* | No | High | L |
| B6 | **Messages between windows** accepted from any sender. | No | Medium | M after B5 |
| B7 | **Login tokens kept in browser storage**, and offline workers that cache private data. | No | Medium | S after B5 |
| B8 | **Client-side redirects, template injection, prototype pollution, DOM clobbering.** | No | Medium | M after B5 |
| B9 | **WebSockets** that accept connections from any site. | No | Medium | M |
| B10 | **Rare classes**: cross-site leaks, CSS injection, DNS rebinding, tab-nabbing. | No | Low | M |

**Scope is the hard part of B5.** A browser makes its own requests and does not pass through
`core/http_client.py`. Playwright can intercept a whole browser session, but service workers can
hide requests from it and should be blocked ([Playwright][pw]). Interception alone should not be the safety
boundary. Send all browser traffic, loopback included, through a small local proxy that applies
`check_url` to each connection. Before any browser head ships, tests must show that redirects,
WebSockets, workers and pop-ups to an unapproved host are blocked.

### 4.6 Discovery

Everything above depends on seeing the target. A missed page is a missed finding.

| # | Gap, in plain terms | Today | Priority | Size |
|---|---|---|---|---|
| R1 | **Endpoints hidden in JavaScript**: modern sites keep their routes there. | No | High | M |
| R2 | **Read the site's own maps**: `robots.txt` contents, `sitemap.xml`, `/.well-known/`. | Only whether `robots.txt` exists | High | S |
| R3 | **A real, bounded path list** chosen by detected technology, with a "fake OK" control. | 5 paths | High | S |
| R4 | **Better technology detection**: cookies, page markers, script names, error pages. | Two headers | Medium | S |
| R5 | **More API descriptions**: GraphQL, Postman collections, linked documentation pages. | OpenAPI only | Medium | M |
| R6 | **Crawl with a real browser** for pages built by JavaScript. | No | High | M after B5 |
| R7 | **Combine inputs**: give Hydra the app's source, APK and address together, so routes in code are tested live. | One kind per run | High | L |
| R8 | **Open services on the approved machine**: databases, caches, admin panels. Fixed short port list, approved hosts only. | No | Medium | M |
| R9 | **Related addresses**: list subdomains from public certificate records. This tells a third party which domain you look at, so it is opt-in. | No | Medium | M |
| R10 | **Say what was not covered**: limits reached, files skipped, hosts refused. | No | High | S |

**Scope:** R9 only produces a list for the owner. Discovered hosts are never added to
`targets.yaml` automatically.

---

## 5. Recommended order

| Step | Contents | Why here |
|---|---|---|
| 1. Repair | D1–D6, R10 | Small, and stops silent misses and a possible leak to the model provider. |
| 2. Secrets everywhere | S1–S4, A1, A9, R1 | One pattern list improves web, source and APK together. |
| 3. Dependencies | P1–P3 | Large blind spot with clear, repeatable answers. |
| 4. Files and settings | C1, C4, P5, R2–R4, B1–B4 | Mostly small rule-based checks. |
| 5. History and apps | S5, S6, A2–A6, A8, P6 | Real APK smoke test comes first. |
| 6. Open databases | Path-prefix scope rules, then C2, C3 | Must wait for the tighter scope gate. |
| 7. Real browser | Scope proxy, then B5–B9, R6 | Highest cost and highest safety risk. |
| 8. Wider view | R5, R7–R9, C5–C7, P4, P7, P8, A7, A10, B10 | Valuable, but builds on the rest. |

If only three things are built: **step 1, step 2 and step 3.**

This does not replace the login and false-positive work proposed in the open PLAN.md pull
request (#7). Steps 1–3 do not depend on it, so they can run beside it. Browser and
open-database checks benefit from login.

---

## 6. Rules for every addition

1. **Scope first.** No new traffic path without the gate and a test showing it refuses an
   unapproved host. Other hosts are reported, never contacted.
2. **Rules before the model.** Most checks here have one right answer, so follow the
   existing no-model heads. Use the model to explain and to link findings.
3. **New proof types stay small.** Expected: secret fingerprint, dependency version, APK
   code condition, browser event. Each needs its own re-check in `verify/verifier.py`.
4. **Reproduced is not the same as dangerous.** Each finding states which it has: *present*,
   *reachable*, or *shown to be exploitable*.
5. **Secrets never travel.** Mask in the report, the event stream and the prompt.
6. **Target files are hostile.** Never install packages, build, or run anything from a
   scanned project. Limit the size of unpacked archives and APKs.
7. **Measure both ways.** Every check ships with one planted example it must find and one
   clean example it must leave alone.
8. **A coverage page in the report.** List each class as checked, not applicable, or not checked.

**Deliberately not proposed:** trying found keys, claiming abandoned addresses, guessing
passwords, load attacks, internet-wide search, or scanning cloud accounts with the owner's
credentials.

---

## 7. Sources and limits

Web sources were read on 31 December 2026. Several figures come from security vendors measuring
their own data, so treat them as indications of scale. Priorities and sizes are this document's
judgment, not taken from a source.

[gg]: https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/
[intruder]: https://securitybrief.co.uk/story/intruder-uncovers-42-000-leaked-tokens-in-web-apps
[oops]: https://trufflesecurity.com/blog/guest-post-how-i-scanned-all-of-github-s-oops-commits-for-leaked-secrets
[cloudsek]: https://www.cloudsek.com/blog/hardcoded-google-api-keys-in-top-android-apps-now-expose-gemini-ai
[a03]: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/
[shai]: https://trustedsec.com/blog/shai-hulud-is-back
[trivy]: https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/
[openssf]: https://openssf.org/?p=11003
[slop]: https://socket.dev/blog/slopsquatting-targets-across-frontier-llms
[gha]: https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html
[csa]: https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/
[osvoffline]: https://google.github.io/osv-scanner/usage/offline-mode
[upguard]: https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps.md
[git]: https://securityaffairs.com/187674/security/nearly-5-million-web-servers-found-exposing-git-metadata-study-reveals-widespread-risk-of-code-and-credential-leaks.html
[k8s]: https://kubernetes-top10.owasp.org/
[aws]: https://aws.amazon.com/blogs/security/threat-tactic-spotlight-subdomain-takeover/
[mobile]: https://devguide.owasp.org/07-training-education/06-mobile-top-ten
[androidrisks]: https://developer.android.com/privacy-and-security/risks
[cleartext]: https://developer.android.com/privacy-and-security/risks/cleartext-communications
[wstg]: https://wstg.owasp.org/latest/
[pw]: https://playwright.dev/python/docs/network
