# CTI Dashboard — No Docker Version

## Requirements
- Python 3.8 or newer (download from python.org)
- No Docker, no Elasticsearch, no database server.
- Optional: a Groq API key for the AI analyst features.

## Setup (3 steps)

### Step 1 — Install libraries
```
pip install -r requirements.txt
```

### Step 2 — Configure (optional but recommended)
Copy `.env.example` to `.env` and fill in your own values. Never commit `.env`.

### Step 3 — Run
```
python run.py
```
Open http://localhost:5000

The app creates a local SQLite database file (`cti_threats.db`) in the project folder.
On first run it automatically collects threat data from the internet (about 2–3 minutes).

## Pages
- http://localhost:5000          — Main dashboard
- http://localhost:5000/threats  — Full threat feed
- http://localhost:5000/search   — IOC lookup with AI analyst panel
- http://localhost:5000/news     — Security news
- http://localhost:5000/sandbox  — Hybrid Analysis sandbox lookup

## How it works
Python (Flask) → SQLite database → HTML/JS dashboard.
Feeds are collected every hour. The only external service the core app uses is the public OSINT feeds. The AI analyst (below) is optional and calls Groq.

## Security defaults
- The server listens on `127.0.0.1` (this computer only). Set `FLASK_HOST=0.0.0.0` in `.env` only if other devices must reach it.
- CORS is off. Set `CORS_ORIGINS` to a comma-separated list only if another site must call `/api/*`.
- Put API keys in `.env`, not in code or `.env.example`.

## AI analyst (Groq)

The AI explains records the database already holds. It never decides whether an indicator is malicious; `/api/search` does that.

### Enable it
1. Create a key at https://console.groq.com/keys
2. In `.env`, set `GROQ_API_KEY=...`
3. Optional: set `GROQ_MODEL`. Groq retires model IDs over time; check https://console.groq.com/docs/deprecations and update this value rather than the code.

Without a key, the AI panel shows "AI off" and every other feature still works.

### Endpoints
| Method | Path | Body | Purpose |
|---|---|---|---|
| GET | `/api/ai/status` | — | Whether AI is on, and the model in use |
| POST | `/api/ai/explain` | `{"ioc": "..."}` | Explain one indicator from its stored records |
| POST | `/api/ai/report` | `{"hours": 24}` | Summarise the last 1–168 hours of records |
| POST | `/api/ai/ask` | `{"question": "..."}` | Answer a question using matching records only |

### Guarantees
- **No records, no model call.** If the database has nothing relevant, the model is not called.
- **Technique IDs are allowlisted.** Only IDs in `ai/data/attack_techniques.json` survive. The shipped file is a curated subset; replace it with the full ATT&CK export before final submission.
- **Citations are checked.** Only record IDs that were sent to the model can be cited.
- **Feed text is data.** Records are passed as JSON in the user message, never in the system prompt, and the prompt tells the model to ignore instructions inside them.
- **Results are cached** for 6 hours in the `ai_cache` table, so repeat lookups cost no quota.
- **Rate-limited** to 10 AI requests per minute per client.
- **Output is shown as plain text**, never as HTML.

### Privacy
Records and questions sent to the AI are sent to Groq, a third party. Use it for public OSINT indicators. Do not send internal hostnames, logs or customer data.

## Upload & scan a file (Sandbox page)

On `/sandbox`, drop a file into "Upload & Scan a File" and press SCAN FILE (max 32 MB).

What the scan does, without running the file:
1. Calculates SHA-256, SHA-1 and MD5.
2. Detects the real file type from its content, not its name, and warns if a file is disguised (for example an `.exe` renamed to `.pdf`).
3. Measures entropy. High values can mean packed or encrypted content.
4. Pulls IPs, domains and URLs out of the readable text.
5. Checks the threat database for exact matches, and checks Hybrid Analysis by SHA-256 if a key is set.

Limits you should know about:
- A "no match" result is not proof that a file is safe. It only means nothing known was found.
- Domains and URLs found in strings can be harmless (software vendors, update servers). Check matches before acting.
- The file is held in memory only and is never saved to disk or executed.
- Only the SHA-256 hash is sent to Hybrid Analysis. The file itself is not uploaded.

## Troubleshooting the AI

If the AI panel shows an error, run this from the project folder:

```
python -m ai.check
```

It checks, in order: that `GROQ_API_KEY` is set, that the `groq` package is installed, that Groq accepts the key and can be reached, and that the model answers. It prints the first step that fails and what to do about it. It never prints your key.

Common messages:
- "GROQ_API_KEY is empty" → add your key to `.env`.
- "groq package is missing" → run `pip install -r requirements.txt` in the project folder.
- "Groq rejected the API key" → the key is wrong or has extra spaces or quotes. Copy it again from console.groq.com.
- "does not serve the model" → set `GROQ_MODEL` to an active model (see the deprecations page above).
- "Could not reach Groq" → check your internet connection, VPN or firewall.

Restart `python run.py` after changing `.env`.

**"groq package is not installed" but pip says it is?** Windows often has more than one Python. `pip` and `python` can point at different installs. Use the same interpreter for everything:

```
python -m pip install -r requirements.txt
python -m ai.check
python run.py
```

`ai.check` prints the Python it is running under. If that path differs from the one `pip` used, fix your PATH or use `py -3.13`.

## Where the AI is and how to use it

- **Ask the AI** (top of `/search`): type a question and press ASK. It answers only from records in your database, and lists the record IDs it used. Example: "Which phishing domains target banks?"
- **Explain this indicator** (`/search`): search an IP, domain or hash first, then press the button in the AI Analyst panel.
- **File analysis** (`/sandbox`): upload a file and press SCAN FILE. The AI section explains the evidence the scanner found: file type, entropy, indicators, behaviour rules and matches. It cites the evidence it used.

The AI never changes the scanner's verdict. The verdict comes from exact database matches and Hybrid Analysis. The AI and the scanner can disagree, and the page shows both.

## What the file AI knows, and what it does not learn

- **It does not learn from your uploads.** The hosted model is not retrained on your files. Each analysis is independent.
- **Its knowledge comes from three places you control:**
  1. Behaviour rules in `scanner/data/file_indicators.json`. Add rules there, for example a new API name and what it does.
  2. Exact matches in your threat database.
  3. The ATT&CK technique list in `ai/data/attack_techniques.json`.
- **Behaviour risk** is shown separately from the verdict. "Elevated" means three or more distinct malware-style rules matched. Benign software can match them too.
- **Real malware detection by learning** needs a labelled dataset of malicious and benign files, plus a trained classifier. That is a separate phase and is not built.
- **Static limits.** Strings and imports cannot show what a file does at runtime. Only a sandbox run can show that.

## Tests and evaluation
```
python -m unittest discover -s tests -v   # offline, no key needed
python eval/ai_eval.py                    # needs GROQ_API_KEY; measures precision, recall and latency
```
