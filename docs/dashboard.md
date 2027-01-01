# Stage 10 — Local security dashboard

FastAPI serves the locally bundled HTML/CSS/JavaScript interface and authenticated
JSON routes from `src/eventscope_security/api/app.py`. The application factory accepts a
store and token explicitly; importing it starts no server or collectors.

## Start the dashboard

First import one or more synthetic fixtures as described in `detection_logic.md`,
using the same SQLite file for each import. Then, in PowerShell:

```powershell
$env:EVENTSCOPE_API_TOKEN = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))")
# Copy the generated token locally for the login form. Do not share it.
$env:EVENTSCOPE_API_TOKEN
.\.venv\Scripts\python.exe -m eventscope_security --serve --database data/demo.sqlite
```

Linux:

```bash
export EVENTSCOPE_API_TOKEN="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s\n' "$EVENTSCOPE_API_TOKEN"
.venv/bin/python -m eventscope_security --serve --database data/demo.sqlite
```

Open [the local dashboard](http://127.0.0.1:8765/) and enter that token. The
server requires at least 32 characters; use randomly generated tokens, not
memorable passwords or the public token used in tests. The token remains in the
page's memory, never a URL, cookie or local-storage setting. Refreshing the page
locks it. Close with Ctrl+C and clear the environment variable when finished.
`--port` changes the loopback port. Without `--database`, storage defaults to
`EVENTSCOPE_DATA_DIR/eventscope.sqlite`.

The public shell and static assets contain no evidence. Every `/api/` route
requires a bearer token. The command binds only to 127.0.0.1 and does not provide
a public hosting mode. No collector runs inside the web process. Treat this as a
single-user local workspace; analyst names in notes are self-reported, not
independently authenticated user identities. Remote/multiuser use needs TLS,
individual identity, authorisation, concurrency review and operational hardening.

## What works

The overview shows sign-ins per hour with failures highlighted, open alerts, alert
severity, hosts seen and the source addresses behind the alerts. The chart covers
the 24 hours up to the latest stored sign-in. All of it comes from stored data.
The three evidence selections are synthetic, real, and mixed; synthetic is the
initial view. Empty real storage displays zeros, not demonstration values.
Hosts are labelled observed rather than assumed to be actively monitored.

Events show UTC times, native sources and expandable JSON evidence. Windows,
Linux, authentication and network sections select matching events. Alert tables
support severity/status and shared table filters for OS, exact hostname, rule ID
and UTC dates. Metrics cover all stored dates in the selected evidence mode.
Tables paginate. Investigation dialogs show evidence, interpretation, possible
false positives, guidance, ATT&CK references and status history. Saving a new
status requires a named actor and a note, and writes to SQLite.

Detection rules shows the packaged catalogue. A custom replay
catalogue is stored with imported alerts; the rules view currently shows packaged
defaults rather than an editable active service configuration. Incident reports
lists immutable investigation snapshots with JSON/CSV/HTML export controls.
File integrity displays approved scopes and recorded comparisons. Settings shows
recorded collector health, stale checks and current host-policy scope. These
sections use authenticated stored data; the dashboard does not start collectors.

Chart.js 4.5.1 is bundled in `dashboard/static/` with its MIT licence. Browser
operation makes no chart-CDN requests. Native evidence is rendered through text
nodes rather than HTML injection. Content Security Policy, no-sniff, no-referrer,
no-store headers and a loopback host allowlist add browser protections.
Database access remains protected by filesystem permissions, not API tokens.

## Verification

`tests/integration/test_api.py` tests missing/wrong-token rejection, host
validation, actual stored totals, synthetic filtering, evidence retrieval,
status updates, pagination constraints and offset-aware date validation.
The Windows sandbox blocked asyncio's internal socketpair during the first API
test run. Allowing loopback sockets let all 91 tests pass locally.

Browser verification used a private synthetic database with 18 events, five
alerts and one observed host of each OS. The real-evidence selection showed zero
events/alerts. A group-change investigation was opened and saved as investigating,
and the table reflected the persisted update. Narrow and desktop layout
breakpoints were inspected.

That check describes an earlier development snapshot. The 1 January 2027 redesign
was checked in Chromium against a fresh demo database (27 events, nine alerts,
three saved incidents): every section, creating and updating a case, saving and
exporting a report, and a 390 px wide layout. The colours are shared CSS variables:

| Role | Colour |
| --- | --- |
| Background | `#0A111B` |
| Surface | `#101B2B` |
| Borders | `#304563` |
| Primary | `#43D6E9` |
| Text | `#E7EFFB` |
| Muted text | `#9BB2CC` |
| Highlight, failed sign-ins, high severity | `#FFAC63` |
| Critical and errors | `#FF7B72` |

Windows/Ubuntu CI runs on Python 3.12/3.13. Runtime tests and clean installation
checks do not certify native source acquisition. Linux native authentication
remains experimental and deferred beyond the Windows-first release. See the
current release checklist.

## Local access lifecycle

The bearer token stays in page memory; refresh clears it and Lock hides the
workspace and clears the page token. The server uses a single configured bearer
secret, not per-user sessions: Lock does not revoke a copied token, and there is
no idle expiry, server-side session registry, MFA or multiuser access control.
Rotate the token and restart the server to revoke access. API responses specify
`Cache-Control: no-store`; CSP and host checks restrict browser exposure.
Run only on loopback as the ordinary user. Do not expose this service remotely.
