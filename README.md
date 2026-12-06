# CTI Dashboard

A local Cyber Threat Intelligence (CTI) platform. It collects public threat feeds into a
local SQLite database, lets an analyst look up indicators of compromise (IOCs), reads
security news, and performs a **static** scan of uploaded files without ever running them.
An optional AI analyst explains results using only the records in the local database.

No Docker, no Elasticsearch and no database server are required. The app runs on a single
machine with Python 3.8 or newer.

---

## Table of contents

- [Features](#features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Using the dashboard](#using-the-dashboard)
- [File scanner (Sandbox page)](#file-scanner-sandbox-page)
- [AI analyst](#ai-analyst)
- [REST API](#rest-api)
- [Data sources](#data-sources)
- [Project structure](#project-structure)
- [Testing and evaluation](#testing-and-evaluation)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

---

## Features

| Area | What it does |
|---|---|
| **Overview** | Totals, threat types and top countries from the local database |
| **Threat feed** | Filterable list of collected indicators (IP, domain, URL, hash) |
| **IOC search** | Exact lookup of an IP, domain, URL or hash in the local database, with optional Hybrid Analysis lookup |
| **Security news** | Latest items from five security news feeds |
| **Sandbox** | Static file scan (hashes, real file type, entropy, indicators, behaviour rules) and Hybrid Analysis lookups |
| **AI analyst** | Explains indicators, summarises recent activity, answers questions, and explains file scan evidence (optional, uses Groq) |
| **Scheduled collection** | Feeds are collected automatically every hour; manual collection is also available |

---

## Architecture

```
  Public feeds ──► collectors/ ──► SQLite (cti_threats.db) ──► backend/app.py (Flask) ──► Browser dashboard
                                        ▲                             │
  Uploaded file ──► scanner/ (static) ──┘                             ├──► ai/  (optional Groq analyst)
                                                                      └──► Hybrid Analysis API (optional)
```

- **Backend:** Flask, serving HTML pages and a JSON API. Listens on `127.0.0.1` by default.
- **Storage:** SQLite, with `threats` and `ai_cache` tables. The file is created in the project folder on first run.
- **Scheduler:** APScheduler runs collection every hour.
- **Frontend:** plain HTML, CSS and JavaScript. No build step.

---

## Requirements

- Python **3.8 or newer** (from [python.org](https://www.python.org/downloads/) on Windows; make sure "Add Python to PATH" is ticked)
- Internet access for the threat feeds
- Optional: a [Groq](https://console.groq.com/keys) API key (AI analyst)
- Optional: a [Hybrid Analysis](https://www.hybrid-analysis.com/apikeys/info) API key (sandbox lookups)

Python packages (pinned in `requirements.txt`): Flask, flask-cors, requests, feedparser, APScheduler,
python-dotenv, groq, pefile.

---

## Quick start

```bash
# 1. Install the libraries (use the same Python for every command)
python -m pip install -r requirements.txt

# 2. Optional: create your configuration
cp .env.example .env          # Windows: copy .env.example .env

# 3. Run
python run.py
```

Open **http://127.0.0.1:5000** in your browser.

On Windows you can double-click `start.bat` from inside the project folder. It opens the
browser and starts the server.

On the first run the app collects threat data from the public feeds. This takes about
2–3 minutes, so early pages can look empty.

---

## Configuration

Copy `.env.example` to `.env` and edit it. Never commit `.env`; it is listed in `.gitignore`.

| Variable | Default | Purpose |
|---|---|---|
| `FLASK_PORT` | `5000` | Port the web server uses |
| `FLASK_HOST` | `127.0.0.1` | Set to `0.0.0.0` only if other devices on your network must reach the dashboard |
| `FLASK_DEBUG` | `False` | Keep `False` except while developing |
| `CORS_ORIGINS` | *(empty)* | Comma-separated origins allowed to call `/api/*` from a browser. Empty means none |
| `GROQ_API_KEY` | *(empty)* | Enables the AI analyst. Without it, every other feature works and the AI panels show "AI off" |
| `GROQ_MODEL` | `openai/gpt-oss-20b` | Groq model ID. Groq retires models over time; see [Groq deprecations](https://console.groq.com/docs/deprecations) |
| `GROQ_TIMEOUT` | `20` | Seconds to wait for the AI provider |
| `AI_ENABLED` | `true` | Set to `false` to switch the AI off without removing the key |
| `HYBRID_ANALYSIS_API_KEY` | *(empty)* | Enables hash lookups and URL submissions on the Sandbox page |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `ALIENVAULT_API_KEY` | *(empty)* | Reserved for enrichment; not used by the current code |

Restart `python run.py` after changing `.env`.

---

## Using the dashboard

| Page | URL | Notes |
|---|---|---|
| Overview | `/` | Totals, threat types and top countries |
| Threat feed | `/threats` | Filter by type, country, source or free text |
| IOC search | `/search` | Search an IP, domain, URL or hash. Use **Explain this indicator** for an AI summary of its records |
| Intel news | `/news` | Latest security news, refreshed with the feeds |
| Sandbox | `/sandbox` | File scan, hash lookup and URL detonation through Hybrid Analysis |

**Collect Now** (bottom of the sidebar) runs a collection immediately instead of waiting for the hourly job.

---

## File scanner (Sandbox page)

Upload one or two files (up to 32 MB each). The scan **never runs** the file and never saves it to disk.

What the scan reports:

1. **Hashes:** SHA-256, SHA-1 and MD5.
2. **Real type, from content:** the file's first bytes and commands decide the type, not its name.
   Recognised types include PE and ELF executables, PDF, Office (OLE), ZIP, RAR, PNG, JPEG, GIF, RTF,
   Windows shortcuts (`.lnk`), and text scripts: batch (`.bat`/`.cmd`), PowerShell (`.ps1`), VBScript (`.vbs`),
   Python (`.py`), shell (`.sh`) and registry files (`.reg`).
3. **Name vs. content:** shows both extensions and warns when they differ, for example a batch file named `.txt`.
4. **Entropy:** high values can mean packed or encrypted content.
5. **Indicators:** IPs, domains and URLs found in the readable text.
6. **Shortcut target:** for `.lnk` files, the target, arguments, working folder and the script or program it runs.
7. **Launched file:** if you upload a shortcut together with the file it launches, the scan reads that file too.
8. **Behaviour rules:** matches against `scanner/data/file_indicators.json` (for example `VirtualAllocEx` or `URLDownloadToFile`).
9. **Matches:** exact matches in the local threat database, and the Hybrid Analysis report by SHA-256 if a key is set.

**Reading the result.** A "no match" result is not proof that a file is safe. It only means
nothing known was found. Strings can include harmless names, so check every match before acting.

---

## AI analyst

The AI explains records and scan evidence. It **does not** decide whether an indicator is malicious;
the verdict comes from exact database matches and Hybrid Analysis.

- **Explain an indicator** (`/search`): summarises the stored records for one IOC.
- **Ask the AI** (`/search`): answers a question using only matching records and lists the record IDs it used.
- **File analysis** (`/sandbox`): explains what a scanned file most likely does, quoting the script lines or
  shortcut fields it relied on.

Guarantees built into the code:

- **No records, no model call.** If the database has nothing relevant, the model is not called.
- **ATT&CK IDs are allowlisted.** Only IDs in `ai/data/attack_techniques.json` survive.
  That file is a curated subset; replace it with the full ATT&CK export before formal use.
- **Citations are checked.** Only record IDs that were sent to the model can be cited.
- **Feed text is data.** Records and file contents are sent as JSON in the user message, never in the system prompt.
- **Output is plain text.** Model output is never rendered as HTML.
- **Caching.** Answers are cached for 6 hours in the `ai_cache` table, so repeat lookups cost no quota.
- **Rate limits.** 10 AI requests and 20 file scans per minute per client address.

**Privacy.** Records and questions are sent to Groq, a third party. Use the AI for public OSINT
indicators only. Do not send internal hostnames, logs, or customer data.

**Troubleshooting the AI:** run `python -m ai.check` from the project folder. It checks the key, the
package, the connection and the model, and prints the first step that fails. It never prints your key.

---

## REST API

All endpoints return JSON. The dashboard uses them, and they are also usable from scripts on the same machine.

| Method | Path | Body or query | Purpose |
|---|---|---|---|
| GET | `/api/health` | — | Service status and threat count |
| GET | `/api/stats` | — | Totals and breakdowns |
| GET | `/api/threats` | `type`, `country`, `source`, `q`, `size` | Threat list with filters |
| GET | `/api/search` | `q` | Exact IOC lookup |
| GET | `/api/news` | — | Latest news items |
| POST | `/api/collect` | — | Start a collection now (refused while one is running) |
| GET | `/api/collect/status` | — | Collection state |
| GET | `/api/sandbox/status` | — | Whether the Hybrid Analysis key is set |
| GET | `/api/sandbox/hash` | `hash` | Existing Hybrid Analysis report for a hash |
| POST | `/api/sandbox/submit` | `{"url": "..."}` | Submit a URL for a sandbox run |
| GET | `/api/sandbox/result/<job_id>` | — | Poll a submitted sandbox job |
| POST | `/api/scan/file` | multipart `file` (1–2 files) | Static file scan |
| GET | `/api/ai/status` | — | Whether the AI is on, and the model in use |
| POST | `/api/ai/explain` | `{"ioc": "..."}` | Explain one indicator |
| POST | `/api/ai/report` | `{"hours": 24}` | Summarise the last 1–168 hours |
| POST | `/api/ai/ask` | `{"question": "..."}` | Answer from matching records |

---

## Data sources

Threat indicators come from these public feeds, collected hourly:

| Type | Sources |
|---|---|
| IP addresses | Feodo Tracker (abuse.ch), URLhaus, blocklist.de, CINS Score |
| Domains and URLs | PhishTank, URLhaus (abuse.ch), OpenPhish |
| Malware samples and hashes | MalwareBazaar, ThreatFox (abuse.ch) |
| News | Krebs on Security, The Hacker News, BleepingComputer, SecurityWeek, SANS Internet Storm Center |
| Sandbox reports | Hybrid Analysis (optional, requires a key) |

Each feed's terms of use apply to the data you collect and redistribute. Check them before sharing results.

---

## Project structure

```
.
├── run.py                    # Launcher: checks Python and libraries, then starts the server
├── start.bat                 # Windows launcher (runs run.py from this folder)
├── requirements.txt          # Pinned Python dependencies
├── .env.example              # Configuration template (copy to .env)
├── backend/
│   └── app.py                # Flask routes, scheduler, API
├── collectors/               # One module per feed, plus orchestrator.py and the Hybrid Analysis client
├── database/
│   ├── sqlite_client.py      # SQLite storage and queries
│   └── elastic_client.py     # Compatibility shim that forwards to sqlite_client
├── scanner/
│   ├── file_scan.py          # Static file scan: type, entropy, indicators, behaviour rules
│   ├── lnk.py                # Windows shortcut reader
│   └── data/file_indicators.json   # Behaviour rules (editable)
├── ai/
│   ├── service.py            # Prompts, evidence building, output validation
│   ├── groq_client.py        # Groq API wrapper with retries and clear errors
│   ├── prompts.py            # Prompt templates
│   ├── attack.py             # ATT&CK allowlist handling
│   ├── cache.py              # AI answer cache
│   ├── ratelimit.py          # Per-client rate limiting
│   ├── check.py              # Step-by-step connection test (python -m ai.check)
│   └── data/attack_techniques.json
├── frontend/
│   ├── templates/            # HTML pages
│   └── static/               # CSS and JavaScript
├── tests/                    # Offline unit tests
└── eval/                     # AI evaluation harness and seed cases
```

---

## Testing and evaluation

Unit tests run offline, with no API key and no network access:

```bash
python -m unittest discover -s tests -v
```

The AI evaluation measures precision, recall and latency against hand-labelled cases. It needs a key:

```bash
python eval/ai_eval.py
```

The seed labels in `eval/seed_cases.json` were written for this project. Have a second analyst review
them before quoting the numbers in a report.

---

## Security

- The server listens on `127.0.0.1` by default. Only this computer can reach it.
- **`POST /api/collect` has no authentication.** Anyone who can reach the server can trigger a collection.
  Keep `FLASK_HOST` on `127.0.0.1`, or add authentication before exposing the dashboard.
- CORS is off unless you list trusted origins in `CORS_ORIGINS`.
- API keys live in `.env` only. They are never written into code, templates or the database.
- The file scanner never executes uploads and never writes them to disk. Uploads are held in memory.
- Only the SHA-256 hash of a file is sent to Hybrid Analysis. The file itself is not uploaded.
- Dashboard output is rendered as text, not HTML, to prevent injected markup from feed or file content.

To report a security issue, open a private advisory on the repository rather than a public issue.

---

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| `Missing libraries: ...` | Dependencies not installed for this Python | Run `python -m pip install -r requirements.txt` |
| Browser shows an error when `start.bat` opens it | The browser opened before the server was ready | Wait a few seconds and refresh |
| "AI off" in the AI panel | `GROQ_API_KEY` not set, or `AI_ENABLED=false` | Add the key to `.env` and restart |
| "Groq rejected the API key" | Key wrong, or has spaces or quotes | Copy the key again from the Groq console |
| "does not serve the model" | `GROQ_MODEL` retired | Set an active model from the Groq deprecations page |
| "Could not reach Groq" | Network, VPN or firewall | Check the connection; run `python -m ai.check` |
| Pages empty on first run | Collection still running | Wait 2–3 minutes, then refresh |
| `pip` and `python` point to different installs (Windows) | Several Python versions installed | Use `python -m pip ...` and `python -m ai.check` consistently |

---

## Limitations

- **Static analysis only.** Strings and imports cannot show what a file does at runtime. Only a sandbox run can show that.
- **Pattern-based detection.** Behaviour rules and type detection are heuristics. Obfuscated scripts can evade them.
- **Shortcut targets.** A shortcut's launched file is only read if you upload it with the shortcut, and only when the names match.
- **AI output.** Model explanations can be wrong or incomplete. They describe the evidence; they are not a verdict.
- **Feed coverage.** Results reflect only the public feeds listed above, which lag behind new threats.
- **Single-user design.** There are no accounts, roles or audit logs.

---

## Contributing

1. Fork the repository and create a feature branch.
2. Run the unit tests and make sure they pass: `python -m unittest discover -s tests -v`.
3. Keep changes focused, and add or update tests for behaviour you change.
4. Never commit `.env`, database files or sample malware.
5. Open a pull request that describes the change and how you tested it.

---

## License

No license has been chosen yet. Until one is added, all rights are reserved by the author.
