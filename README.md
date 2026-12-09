# Multi-Agent DAST System — Vigolium backend

Same multi-agent architecture as the OWASP ZAP version you already
have, with the scanning backend swapped for
[Vigolium](https://github.com/vigolium/vigolium).

## What changed vs. the ZAP-backed project

| | ZAP version | This version |
|---|---|---|
| Backend | long-lived ZAP daemon + `python-owasp-zap-v2.4` client | `j3ssie/vigolium:latest` Docker image, one `docker run --rm` per MCP tool call |
| Discovery | ZAP spider | Vigolium `scan --only discover,spidering` |
| Active scan | ZAP `ascan` | Vigolium `scan --strategy balanced\|deep\|whitebox` (251 modules) |
| Findings | ZAP alerts (`risk`, no confidence axis) | Vigolium findings (`severity` **and** `confidence`: certain/firm/tentative) |
| Agentic mode | none | optional: `agent autopilot` — LLM plans + runs + triages the whole scan itself, routed through your existing local Ollama (`llama3.1`) |
| Auth | ZAP replacer rule | Vigolium inline `--auth` session, set via `set_auth_session` |

`docker_agent.py`, `payload_agent.py`, `source_code_agent.py`,
`idor_ssrf_agent.py`, `report_agent.py`, and all three non-ZAP MCP
servers (`docker`, `static_analysis`, `auth`) are unchanged — they
never talked to ZAP in the first place.

## One bug fix along the way

In the uploaded ZAP project, `agents/csrf_agent.py` was byte-for-byte
identical to `agents/security_headers_agent.py` (its docstring even
says `agents/security_headers_agent.py`) — it was never actually
checking for CSRF. This version's `csrf_agent.py` is a real,
independent agent that filters on CSRF-specific finding tags.

## Setup

```bash
docker pull j3ssie/vigolium:latest
pip install -r requirements.txt
```

Vigolium's data/findings persist across separate tool calls via two
directories mounted into every `docker run` (defaults under your home
dir, override with env vars):

```
VIGOLIUM_DATA_DIR    (default ~/.vigolium_data)    -> /root/.vigolium
VIGOLIUM_OUTPUT_DIR  (default ~/.vigolium_output)  -> /output
```

Ollama, for the agentic modes, is reached the same way the rest of
this project reaches it:

```
OLLAMA_BASE_URL  (default http://host.docker.internal:11434/v1)
OLLAMA_MODEL     (default llama3.1)
```

## Running the UI — full steps

The UI lives in `ui/` (FastAPI backend + HTML/CSS/JS, same style as
your ZAP project's UI). It gives you two scan entry points:

- **Direct URL** — paste a full target URL, Vigolium discovers
  endpoints and scans it end to end.
- **Source Code** — paste the *entire* source of a single-file app
  (e.g. a Flask `app.py` or an Express `app.js`) directly into a text
  box. The backend writes it to a temp folder, auto-generates a
  minimal `Dockerfile` for the language you pick, builds + runs it via
  `docker_agent`, and scans the resulting live URL — same pipeline as
  the URL mode.

There's also an **Advanced** section on the New Scan page for
supplying your own payloads (one per line) to be tried alongside
Vigolium's own module set, and a **Payloads** table on the Results
page listing every payload used — both the ones `payload_agent`
generated from detected sinks and any you added yourself.

### 1. Prerequisites

```bash
# Docker Desktop must be running
docker pull j3ssie/vigolium:latest

# Ollama running locally with the model this project uses
ollama pull llama3.1
ollama serve            # skip if it's already running as a service
```

### 2. Install Python dependencies

From the `dast_system_vigolium/` folder:

```bash
cd dast_system_vigolium
pip install -r requirements.txt
```

### 3. (If scanning a URL) have a target running

Either your own app, or a deliberately vulnerable one to try things
out on:

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop
```

If it's on the same machine, use `http://host.docker.internal:3000`
as the target URL in the UI (the MCP server translates
`localhost`/`127.0.0.1` for you too, but `host.docker.internal` is the
most reliable one across Docker Desktop setups on Windows/Mac).

### 4. Start the UI server

```bash
uvicorn ui.api:app --reload --port 8000
```

### 5. Open the UI

Go to `http://localhost:8000` in your browser.

- Click **Direct URL**, paste the target URL, pick a strategy
  (`lite`/`balanced`/`deep`), and click **Start Scan** — or
- Click **Source Code**, pick the language, paste the complete source,
  set the container port, and click **Start Scan**.

You'll see a live agent feed (each agent completing, each finding as
it's discovered), then get dropped into the **Results** view with a
severity breakdown, a filterable findings table (click **Detail** on
any row for evidence + the exact payload used), and the **Payloads**
table underneath it. **History** lists every scan run in that session.

### 6. Shut down

`Ctrl+C` the `uvicorn` process. Vigolium's scan/output data persists
in `VIGOLIUM_DATA_DIR`/`VIGOLIUM_OUTPUT_DIR` between runs unless you
delete those folders.

## Running headless (no UI)

```bash
python main.py
```

Edit the `url_scan_state` / `source_scan_state` dict in `main.py` for
your target.



## Deterministic scan vs. agentic autopilot

The default graph (`orchestrator/graph.py`) mirrors the ZAP project:
`recon_agent` runs Vigolium's deterministic `scan` once, then
`xss_agent` / `sqli_agent` / `csrf_agent` / `idor_ssrf_agent` /
`security_headers_agent` all read back findings from that one scan in
parallel — fast, free to re-run, reproducible.

`agents/autopilot_agent.py` is an alternative, not wired in by
default: it hands the whole target to Vigolium's `agent autopilot`
mode, which is LLM-driven — it plans its own attack surface, decides
what to run, and triages results itself. Slower and costs LLM tokens
per run, but can catch logic flaws a fixed module list won't. Swap it
in by replacing the five-way fan-out in `graph.py` with a single edge
`auth_agent -> autopilot_agent -> report_agent`.

## Notes / things to harden before production use

- `get_findings` in `vigolium_mcp_server.py` maps Vigolium's JSONL
  export fields defensively (`.get` with fallbacks) since exact export
  keys can shift between Vigolium versions — if a scan runs but no
  findings show up downstream, check the raw JSONL in
  `VIGOLIUM_OUTPUT_DIR` against the field names in `_normalize_finding`.
- `run_autopilot`'s timeout is generous (2 hours) since agentic runs
  are unbounded by default — Vigolium supports token/tool-call/
  wall-clock budget caps (`--max-cost`, iteration limits); worth adding
  flags for those before running this unattended.
- Vigolium's own docs flag agent mode as **unsandboxed** (full shell/
  file/network access for the LLM) — this project already runs it
  inside its own container via `docker run`, which is the mitigation
  Vigolium's maintainers recommend, but don't point `--source` at
  anything you don't trust.
- `ui/api.py`'s `materialize_source()` auto-generates a Dockerfile for
  pasted source using simple import/require scanning to guess pip/npm
  packages — it works for single-file Flask/Express-style toy or
  intentionally-vulnerable apps, but a real multi-file project with
  its own dependencies, env vars, or non-standard entrypoint needs a
  real Dockerfile. For those, run `main.py`'s `source_path` mode
  pointed at the actual repo instead of pasting into the UI.
- `set_auth_session` appends to a flat file but nothing currently
  passes `--auth-file` back into `discover_endpoints` / `run_active_scan`
  / `run_autopilot` — wire that up if you need auth_agent's session to
  actually reach the scan calls.
