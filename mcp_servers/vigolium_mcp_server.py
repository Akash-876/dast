import json
import os
import subprocess
import time
import uuid
from mcp.server.fastmcp import FastMCP

IMAGE = os.environ.get("VIGOLIUM_IMAGE", "j3ssie/vigolium:latest")

DATA_DIR = os.environ.get("VIGOLIUM_DATA_DIR", os.path.expanduser("~/.vigolium_data"))
OUTPUT_DIR = os.environ.get("VIGOLIUM_OUTPUT_DIR", os.path.expanduser("~/.vigolium_output"))

# Project-local, version-controlled wordlists (wordlists/fuzz/*.txt) --
# separate from DATA_DIR, which is a machine-local cache dir outside the
# repo. Mounted read-only into every vigolium container at /wordlists so
# --fuzz-wordlist can reference e.g. /wordlists/common.txt. Edit the .txt
# files directly; no rebuild/restart needed, they're read fresh on every
# container run.
WORDLISTS_DIR = os.environ.get(
    "VIGOLIUM_WORDLISTS_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wordlists", "fuzz"),
)
os.makedirs(WORDLISTS_DIR, exist_ok=True)

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://host.docker.internal:11434/v1")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.1")

AUTH_FILE = os.path.join(DATA_DIR, "auth_session.txt")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

mcp = FastMCP("vigolium-dast-server")


_SESSION_OUTPUT_FILES: list[str] = []


def fix_target(url: str) -> str:
    """
    Translate localhost/127.0.0.1 -> host.docker.internal so Vigolium,
    running in its own container, can reach a target app on the host
    (e.g. a Windows machine running Docker Desktop).
    """
    return (url
        .replace("://localhost", "://host.docker.internal")
        .replace("://127.0.0.1", "://host.docker.internal"))


def _run_vigolium(args: list[str], timeout: int = 1800) -> subprocess.CompletedProcess:
    """
    Run `docker run --rm --name <unique> -v DATA_DIR:/root/.vigolium
    -v OUTPUT_DIR:/output IMAGE <args>` and return the completed process.
    Mounts are the same on every call so state accumulates in
    DATA_DIR/OUTPUT_DIR across separate tool invocations.

    The container is given an explicit --name so that if the client-side
    `subprocess.run` timeout fires, we can `docker kill` the *actual*
    container on the daemon side. Without this, subprocess.run(timeout=...)
    only SIGKILLs the local `docker` CLI process on timeout -- the
    container itself is not attached to that signal and keeps running
    orphaned on the daemon until it finishes (or forever, for an
    autopilot run). That's why a container can appear to vanish ("no
    container running") well after the tool call already gave up: it was
    still alive server-side and either finished + self-removed (--rm) or
    is still running under a name nothing is tracking anymore.
    """
    container_name = f"vigolium-{uuid.uuid4().hex[:12]}"
    cmd = [
        "docker", "run", "--rm", "--name", container_name,
        "-v", f"{DATA_DIR}:/root/.vigolium",
        "-v", f"{OUTPUT_DIR}:/output",
        "-v", f"{WORDLISTS_DIR}:/wordlists:ro",
        IMAGE,
        *args,
    ]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        # Kill the real container on the daemon, not just the local CLI.
        subprocess.run(["docker", "kill", container_name], capture_output=True, timeout=30)
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=30)
        raise


def _read_jsonl(filename: str) -> list[dict]:
    """Read a JSONL file Vigolium wrote into OUTPUT_DIR (via -o /output/<filename>)."""
    path = os.path.join(OUTPUT_DIR, filename)
    if not os.path.exists(path):
        return []
    records = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _normalize_finding(rec: dict, fallback_url: str = "") -> dict:
    """
    Map Vigolium's finding schema onto the same field names the ZAP
    server's get_alerts() used, so downstream fuzz agents barely change.

    IMPORTANT: every line in the JSONL export is an envelope of the form
    {"type": "scan"|"http_record"|"finding", "data": {...}}. Only "finding"
    envelopes are real vulnerability findings -- "scan" lines are per-run
    summary/progress objects and "http_record" lines are raw traffic.
    Feeding those straight through this function silently produced
    empty/garbage pseudo-findings, which is the bug that caused the
    dashboard to always show 0 despite real findings existing in the file.

    Returns {} (falsy) for anything that isn't a real finding envelope,
    so callers can filter with `if f`.
    """
    if rec.get("type") != "finding":
        return {}
    data = rec.get("data") or {}
    if not data:
        return {}

    extracted = data.get("extracted_results")
    if isinstance(extracted, list):
        evidence = extracted[0] if extracted else ""
    else:
        evidence = extracted or ""

    return {
        "name":        data.get("module_name") or data.get("module_id", ""),
        "risk":        (data.get("severity") or "info").lower(),
        "confidence":  (data.get("confidence") or "").lower(),
        "url":         data.get("url") or fallback_url,
        "param":       data.get("param") or data.get("parameter"),
        "evidence":    evidence,
        "solution":    data.get("solution") or data.get("remediation", ""),
        "description": data.get("description", ""),
        "cweid":       data.get("cwe", ""),
        "tags":        data.get("tags", []),
        "module_id":   data.get("module_id", ""),
        "hostname":    data.get("hostname", ""),
        "scan_uuid":   data.get("scan_uuid", ""),
    }


@mcp.tool()
def discover_endpoints(target_url: str) -> dict:
    """
    Run Vigolium's discovery + spidering phases only (content discovery
    and browser-based SPA spider), to enumerate endpoints without
    firing any active/fuzzing modules yet.
    """
    target_url = fix_target(target_url)
    out_name = f"discover_{uuid.uuid4().hex[:8]}.jsonl"
    _SESSION_OUTPUT_FILES.append(out_name)
    try:
        proc = _run_vigolium([
            "scan", "-t", target_url,
            "--only", "discover,spidering",
            "-c", "3", "--max-per-host", "3", "--timeout", "20s",
            "--format", "jsonl", "-o", f"/output/{out_name}",
        ], timeout=3600)
    except subprocess.TimeoutExpired:
        # Discovery on a large site can outrun the timeout. Vigolium writes
        # JSONL incrementally, so whatever it found before being killed is
        # still on disk -- read it instead of throwing the whole run away.
        records = _read_jsonl(out_name)
        discovered = sorted({r.get("url") for r in records if r.get("url")})
        return {
            "discovered_urls": discovered,
            "raw_record_count": len(records),
            "warning": f"discovery timed out after 3600s on '{target_url}'; "
                       f"returning {len(discovered)} URLs found before the timeout.",
        }

    if proc.returncode != 0:
        return {"error": f"vigolium discover failed on '{target_url}': {proc.stderr.strip()[-500:]}"}

    records = _read_jsonl(out_name)
    discovered = sorted({r.get("url") for r in records if r.get("url")})
    return {"discovered_urls": discovered, "raw_record_count": len(records)}


@mcp.tool()
def run_active_scan(
    target_url: str,
    strategy: str = "deep",
    modules: str = "all",
    reuse_discovery: bool = False,
    fuzz_wordlist: str = "",
) -> dict:
    """
    Run Vigolium's native scan against a target.

    reuse_discovery: set True if discover_endpoints() was already called
    for this target_url in this session. Vigolium persists its site map
    into DATA_DIR (mounted at /root/.vigolium in every container), so
    when True this runs `--only audit` and reuses that map instead of
    re-running discovery + spidering from scratch. Skipping this on a
    large site means discovery (often the slowest phase) runs twice —
    once in discover_endpoints, once again here.

    strategy: lite | balanced | deep | whitebox
              NOTE: balanced/lite disable parameter/directory fuzzing
              entirely (Vigolium prints "Fuzzing: disabled" for those).
              Use "deep" (default here) for real coverage, or pass
              fuzz_wordlist explicitly to force it on any strategy.
    modules: comma-separated module list, or 'all'
    fuzz_wordlist: path INSIDE THE CONTAINER to a wordlist file for
              directory/parameter fuzzing. The project's wordlists/fuzz/
              folder (WORDLISTS_DIR) is mounted read-only at /wordlists
              in every container, so edit wordlists/fuzz/common.txt in
              the repo and reference it here as "/wordlists/common.txt".
    """
    target_url = fix_target(target_url)
    out_name = f"scan_{uuid.uuid4().hex[:8]}.jsonl"
    _SESSION_OUTPUT_FILES.append(out_name)

    args = [
        "scan", "-t", target_url,
        "--strategy", strategy,
        "-m", modules,
        "-c", "3", "--max-per-host", "3", "--timeout", "20s",
        "--format", "jsonl", "-o", f"/output/{out_name}",
    ]
    if reuse_discovery:
        args += ["--only", "audit"]
    if fuzz_wordlist:
        args += ["--fuzz-wordlist", fuzz_wordlist]

    try:
        proc = _run_vigolium(args, timeout=3600)
    except subprocess.TimeoutExpired:
        records = _read_jsonl(out_name)
        return {
            "status": "partial",
            "output_file": out_name,
            "target_url": target_url,
            "warning": f"active scan timed out after 3600s on '{target_url}'; "
                       f"{len(records)} raw records were written before the timeout "
                       f"and are still available via get_findings.",
        }

    if proc.returncode != 0:
        return {"error": f"vigolium scan failed on '{target_url}': {proc.stderr.strip()[-500:]}"}

    return {"status": "complete", "output_file": out_name, "target_url": target_url}


@mcp.tool()
def run_autopilot(target_url: str, focus: str = "", source_path: str = "") -> dict:
    """
    Run Vigolium's agentic autopilot mode: an LLM-driven agent that
    discovers endpoints, plans an attack surface, runs scans, and
    triages findings autonomously. Routed through local Ollama.

    focus: optional free-text hint, e.g. "auth bypass", "IDOR"
    source_path: optional path (inside the container's mount) to app
                 source, for combined static+dynamic analysis
    """
    target_url = fix_target(target_url)
    out_name = f"autopilot_{uuid.uuid4().hex[:8]}.jsonl"
    _SESSION_OUTPUT_FILES.append(out_name)

    args = [
        "agent", "autopilot", target_url,
        "--provider", "openai-compatible",
        "--base-url", OLLAMA_BASE_URL,
        "--model", OLLAMA_MODEL,
        "--format", "jsonl", "-o", f"/output/{out_name}",
    ]
    if focus:
        args += ["--focus", focus]
    if source_path:
        args += ["--source", source_path]

    proc = _run_vigolium(args, timeout=7200)
    if proc.returncode != 0:
        return {"error": f"vigolium agent autopilot failed on '{target_url}': {proc.stderr.strip()[-500:]}"}

    records = _read_jsonl(out_name)
    return {
        "status": "complete",
        "output_file": out_name,
        "finding_count": len(records),
    }


@mcp.tool()
def get_findings(base_url: str, risk: str = "", output_file: str = "") -> list[dict]:
    """
    Retrieve normalized findings for a target.
    base_url: root URL prefix, e.g. http://localhost:4280
    risk: optional filter — critical|high|medium|low|info (empty = all)
    output_file: which JSONL file to read; if empty, reads every
                 .jsonl file currently in OUTPUT_DIR (covers scans run
                 by earlier tool calls in the same session).
    """
    base_url = fix_target(base_url)

    if output_file:
        raw = _read_jsonl(output_file)
    elif _SESSION_OUTPUT_FILES:
        raw = []
        for fname in _SESSION_OUTPUT_FILES:
            raw.extend(_read_jsonl(fname))
    else:
        raw = []
        for fname in os.listdir(OUTPUT_DIR):
            if fname.endswith(".jsonl"):
                raw.extend(_read_jsonl(fname))

    from urllib.parse import urlsplit

    def _origin(u: str) -> str:
        try:
            parts = urlsplit(u)
            return f"{parts.scheme}://{parts.netloc}"
        except Exception:
            return u

    base_origin = _origin(base_url)

    findings = [_normalize_finding(r, fallback_url=base_url) for r in raw]
    findings = [f for f in findings if f]
    findings = [
        f for f in findings
        if not base_origin or f["url"] == "" or _origin(f["url"]) == base_origin
    ]

    if risk:
        findings = [f for f in findings if f["risk"] == risk.lower()]

    return findings


@mcp.tool()
def get_all_findings(base_url: str) -> dict:
    """Get ALL findings for a target grouped by severity — use this for the report agent."""
    findings = get_findings(base_url)
    from collections import Counter
    counts = Counter(f["risk"] for f in findings)
    return {"total": len(findings), "by_severity": dict(counts), "findings": findings}


@mcp.tool()
def set_auth_session(header_name: str, header_value: str, session_name: str = "default") -> dict:
    """
    Configure an inline auth session Vigolium will send on subsequent
    scans via --auth. Stored as `name:Header:value` in DATA_DIR so it
    survives across separate docker run calls; callers should pass
    --auth-file-backed sessions by re-reading AUTH_FILE in future scans.
    """
    line = f"{session_name}:{header_name}:{header_value}\n"
    with open(AUTH_FILE, "a") as f:
        f.write(line)
    return {"status": "auth session configured", "session_name": session_name}


if __name__ == "__main__":
    mcp.run(transport="stdio")