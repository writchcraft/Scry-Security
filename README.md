# EventScope-Security | Investigating suspicious activity on Windows

I built EventScope in **Python** to help me answer a question that comes up when reviewing login activity. After several failed attempts, did anyone actually get in?

[Release candidate v1.0.0rc2](https://github.com/writchcraft/EventScope-Security/releases/tag/v1.0.0rc2) · [Open a case](#how-i-investigate-several-alerts-together) · [Review ATT&CK coverage](#what-do-the-rules-cover) · [Install](#install)

In one [sample log](sample_logs/linux/suspicious/brute_force.txt), five failed SSH logins are followed by a successful one. EventScope flags both the repeated failures and the successful login that followed. I'd check the account, source address and timing with the owner before deciding whether someone broke in.

![EventScope dashboard with 27 synthetic events, nine alerts and three saved incidents](screenshots/lab-overview.png)

*I used the [demo script](scripts/seed_demo.py) to load fictional activity. The nine alerts are leads to review. Several can come from the same sequence of events.*

[Try the demo](#try-a-synthetic-investigation) · [Read a sample investigation](incident_reports/) · [See what I tested](docs/release_checklist.md)

## How I investigate several alerts together

In the sample SSH log, five failed logins and a successful one trigger separate alerts. I built **Investigation Cases** so I can review those alerts together, record what I've checked and come back to the same evidence later.

![Synthetic SSH investigation with two linked alerts, an analyst note and a status change](screenshots/cases.png)

1. Choose **Synthetic lab data**, open **Investigation Cases** and select **New case**.
2. Give the case a title, select related alerts, then enter your name and an opening note. Select an alert in the saved case to review its underlying events.
3. Add a note when you move the case to investigating, resolved, false positive or closed. The activity log keeps the author label, timestamp and status of each update.
4. Select **Save incident snapshot** to preserve this revision in **Incident Reports**. You can export it as HTML, JSON or CSV. Subsequent case edits leave the snapshot unchanged.

For a quick walkthrough, select **Repeated authentication failures** and **Success after repeated failures** for the same `linux-lab` host. The two alerts share evidence. Open each one and compare the account and timestamps before writing a conclusion. In **ATT&CK Coverage**, you can see why the failed attempts map to T1110 while the successful sign-in alone doesn't establish credential theft.

I used [FastAPI and SQLAlchemy](src/eventscope_security/api/cases.py) to store cases in SQLite. Updating one leaves the original alert statuses alone. The API rejects outdated edits and keeps lab evidence separate from real activity.

The dashboard offers the latest 1,000 alerts in the selected evidence mode. Choose up to 100 when you open the case. That selection stays fixed. Analyst names are self-reported in this single-user tool. A closed case exports as resolved, with its original status in the report summary. The snapshot includes up to 16,000 characters of activity and rejects longer histories.

## What do the rules cover?

I added an **ATT&CK Coverage** view to see which behaviours my detection rules look for. MITRE ATT&CK gives common techniques an identifier so I can trace a rule back to the behaviour it describes.

![ATT&CK dashboard showing five techniques, ten mapped rules and fifteen rules to review](screenshots/coverage.png)

Select **T1110** to see the rules for repeated login attempts. Each card lists the required logs, threshold, possible false alarms and what I'd check next. Use the platform menu to narrow the list to Windows or Linux.

The dashboard reads the [rule catalogue](src/eventscope_security/rule_catalog/default.yaml) through the local API. Ten of the 25 rules map to five distinct techniques. **Review gaps** shows the other 15. I left some rules unmapped on purpose. A successful login after several failures, for instance, doesn't tell me whether the credentials were stolen.

The counts describe the rules in the catalogue. They don't measure the percentage of attacks EventScope can detect. The [release checklist](docs/release_checklist.md) separates synthetic tests from checks on a real Windows host.

## How I turned logs into alerts

1. **Python** reads Windows Event Log records and Linux log files. I gave them a [common format](docs/event_schema.md) and put the times in UTC so I could compare events from different sources.
2. I put the **25 detection rules** in [YAML](docs/detection_logic.md), a text format that lets me change a threshold without rewriting the Python code. The rules can look for patterns across events, including attempts against several accounts.
3. I used **SQLAlchemy** to save events, alerts and investigation history in a local **SQLite** database. EventScope remembers where it stopped reading logs so it can pick up after a restart.
4. **FastAPI** connects the database to a local web dashboard. I can filter by host or severity, review the original records, update an alert and export the investigation as HTML, CSV or JSON.

I also added [file monitoring](docs/file_integrity.md). EventScope calculates a SHA-256 fingerprint for each approved file and compares it with a saved copy of the fingerprint. This lets me spot changes without saving the file contents.

## What I tested

**Version 1.0.0rc2 is a release candidate.** I tested live collection on Windows 11, including successful sign-ins (4624), failed sign-ins (4625) and special privileges assigned at sign-in (4672). I also checked that restarting preserved the last collection position.

Automated tests cover examples that should and shouldn't trigger each rule. Native Windows 10 collection, remote login sequences with a real source IP and long-running operation still need testing. Linux collection is experimental. The [verification notes](docs/native_auth_verification.md) explain the difference between replaying samples and reading live logs.

## Install

From the repository root, Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m eventscope_security --check
```

Ubuntu/Debian, with Python 3.12+ and its matching venv package:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m eventscope_security --check
```

Add `[windows]` for the native Event Log adapter or `[packet-analysis]` for offline
Scapy analysis. Neither optional dependency is required for fixture-based learning.
See [installation](docs/installation.md), [Windows setup](docs/windows_setup.md)
and [Linux setup](docs/linux_setup.md) for source prerequisites and limitations.

## Try a synthetic investigation

```powershell
.\.venv\Scripts\python.exe scripts/seed_demo.py --database data/demo.sqlite
$env:EVENTSCOPE_API_TOKEN = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))")
$env:EVENTSCOPE_API_TOKEN
.\.venv\Scripts\python.exe -m eventscope_security --serve --database data/demo.sqlite
```

Open http://127.0.0.1:8765 and enter the generated token. Select **Synthetic lab
data**, investigate an alert, save its status and export a saved incident.
The seed script requires a new database/laboratory path and never overwrites a
previous demonstration. It creates disposable file-change evidence; it reads no
real authentication logs. Linux equivalents and a recruiter walkthrough are in
[the demonstration guide](docs/demonstration.md).

[Browse the three sample investigations](incident_reports/) or [see an exported HTML report](screenshots/incident-report-html.jpg).

## Architecture

```mermaid
flowchart LR
    W[Windows Event Log / XML] --> N[Validated UTC SecurityEvent]
    L[Linux auth / journal] --> N
    M[Connection metadata / PCAP / FIM] --> N
    N --> D[Shared YAML correlation + explicit host policy]
    D --> S[SQLite events, alerts and evidence]
    S --> A[Authenticated local FastAPI dashboard]
    S --> R[Saved incident snapshots / JSON, CSV, HTML]
```

## Configure and extend

| Guide | Purpose |
| --- | --- |
| [Monitoring](docs/monitoring.md) | Explicit TOML sources, one-shot/loop polling and checkpoints |
| [Detection logic](docs/detection_logic.md) | YAML rules, thresholds, false positives and ATT&CK references |
| [Host policy](docs/detection_policy.md) | Approved accounts, actors, networks and archived policy context |
| [Dashboard](docs/dashboard.md) | Token generation, loopback serving and investigation workflow |
| [Network analysis](docs/network_analysis.md) | Snapshot limitations and bounded offline PCAP analysis |
| [File integrity](docs/file_integrity.md) | Approved scopes, hashing and safe comparison failures |
| [Incident response](docs/incident_response.md) | Evidence versus interpretation and export behaviour |
| [Troubleshooting](docs/troubleshooting.md) | Permission, source, configuration and installation failures |

`.env.example` lists validated settings; `.env` files are not automatically loaded.
Collection is opt-in. `--check` reads configuration and host metadata without
starting a collector. The CLI's `--help` lists the implemented commands.

## Test and contribute

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=eventscope_security --cov-branch
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
```

Use `.venv/bin/python` on Linux. GitHub Actions defines Windows/Ubuntu runners
with Python 3.12/3.13, plus dependency auditing. See
[verification](docs/verification.md), [contributing](CONTRIBUTING.md)
and [security reporting](SECURITY.md).

## Security, limitations and roadmap

Monitor only authorised systems. Run with the least privileges needed by each
source. Raw event evidence can contain sensitive command lines and account data:
protect the database, tokens and exports, and never commit operational telemetry.
The API binds to loopback and requires a bearer token; it is not a multi-user
remote SIEM. See [the security model](docs/security_model.md).

I designed this for one person working locally. EventScope doesn't automatically block accounts or start a packet capture. It can review [saved network activity](docs/network_analysis.md). Logs can be incomplete if the operating system doesn't record an event or the collector lacks permission.

[Roadmap](docs/roadmap.md) · [Release checklist](docs/release_checklist.md) · [MIT licence](LICENSE). Chart.js retains its own MIT notice.
