from __future__ import annotations

import asyncio
import json
import re
import shutil
import sys
import tempfile
import uuid
from contextlib import AsyncExitStack
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

app = FastAPI(title="Web DAST UI — Vigolium")


app.mount(
    "/static",
    StaticFiles(directory=Path(__file__).parent / "static"),
    name="static",
)


scans: dict[str, dict] = {}
_logged_findings: dict[str, set] = {}
_temp_source_dirs: dict[str, Path] = {}

# Only one scan runs at a time -- Vigolium spawns real, CPU-heavy docker
# containers per scan, and running two simultaneously starves both of
# CPU (observed: second scan appears to silently hang while the first
# is still mid-DynamicAssessment).
_scan_lock = asyncio.Lock()

SERVER_SCRIPTS = {
    "vigolium": "mcp_servers/vigolium_mcp_server.py",
    "docker":   "mcp_servers/docker_mcp_server.py",
    "static":   "mcp_servers/static_analysis_mcp_server.py",
    "auth":     "mcp_servers/auth_mcp_server.py",
}


class ScanRequest(BaseModel):
    input_mode:      str = "url"
    raw_url:         str | None = None
    source_code:     str | None = None
    language:        str | None = "python"
    container_port:  int | None = None
    scan_mode:       str = "online"
    strategy:        str = "balanced"
    auth_type:       str = "none"
    username:        str | None = None
    password:        str | None = None
    custom_payloads: list[str] = []


PY_IMPORT_TO_PACKAGE = {
    "flask": "flask", "django": "django", "fastapi": "fastapi",
    "requests": "requests", "sqlalchemy": "sqlalchemy", "jinja2": "jinja2",
    "psycopg2": "psycopg2-binary", "pymysql": "pymysql", "yaml": "pyyaml",
}
NODE_REQUIRE_TO_PACKAGE = {
    "express": "express", "body-parser": "body-parser", "cors": "cors",
    "mongoose": "mongoose", "axios": "axios", "cookie-parser": "cookie-parser",
}


def _detect_python_packages(code: str) -> list[str]:
    found = set()
    for name, pkg in PY_IMPORT_TO_PACKAGE.items():
        if re.search(rf"\b(import|from)\s+{name}\b", code, re.IGNORECASE):
            found.add(pkg)
    return sorted(found) or ["flask"]


def _detect_node_packages(code: str) -> list[str]:
    found = set()
    for name, pkg in NODE_REQUIRE_TO_PACKAGE.items():
        if re.search(rf"require\(['\"]{re.escape(name)}['\"]\)", code):
            found.add(pkg)
    return sorted(found) or ["express"]


def materialize_source(code: str, language: str, container_port: int | None, scan_id: str) -> tuple[Path, int]:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"dast_src_{scan_id}_"))

    if language == "node":
        port = container_port or 3000
        packages = _detect_node_packages(code)
        (tmp_dir / "app.js").write_text(code, encoding="utf-8")
        (tmp_dir / "package.json").write_text(json.dumps({
            "name": "dast-target", "version": "1.0.0", "main": "app.js",
            "dependencies": {p: "*" for p in packages},
        }, indent=2), encoding="utf-8")
        dockerfile = f"""FROM node:20-slim
WORKDIR /app
COPY package.json .
RUN npm install --omit=dev || npm install
COPY app.js .
EXPOSE {port}
CMD ["node", "app.js"]
"""
    else:
        port = container_port or 5000
        packages = _detect_python_packages(code)
        (tmp_dir / "app.py").write_text(code, encoding="utf-8")
        (tmp_dir / "requirements.txt").write_text("\n".join(packages) + "\n", encoding="utf-8")

        run_cmd = (
            'python app.py' if 'app.run(' in code or '.run(' in code
            else f'flask --app app run --host 0.0.0.0 --port {port}'
        )
        if run_cmd.startswith('python'):
            cmd_json = json.dumps(run_cmd.split())
        else:
            cmd_json = json.dumps(["sh", "-c", run_cmd])
        dockerfile = f"""FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV FLASK_RUN_PORT={port}
EXPOSE {port}
CMD {cmd_json}
"""

    (tmp_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    return tmp_dir, port


async def connect_mcp_servers(stack: AsyncExitStack, scan_id: str | None = None) -> dict:
    clients = {}
    for name, script in SERVER_SCRIPTS.items():
        if scan_id:
            push_log(scan_id, "system", f"Connecting to '{name}' MCP server ({script})…")
        try:
            params = StdioServerParameters(command="python", args=[script])
            read, write = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(ClientSession(read, write))
            await asyncio.wait_for(session.initialize(), timeout=30)
        except asyncio.TimeoutError:
            raise RuntimeError(
                f"'{name}' MCP server ({script}) did not respond within 30s. "
                f"Run `python {script}` by hand in a separate terminal to see "
                f"the actual startup error (missing dependency, import failure, etc.)."
            )
        clients[name] = session
        if scan_id:
            push_log(scan_id, "system", f"'{name}' MCP server connected.")
    return clients


def push_log(scan_id: str, agent: str, message: str, level: str = "info") -> None:
    if scan_id not in scans:
        return
    scans[scan_id]["logs"].append({
        "agent":   agent,
        "message": message,
        "level":   level,
    })


@app.get("/", response_class=HTMLResponse)
async def index():
    html_path = Path(__file__).parent / "templates" / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.post("/api/scan")
async def start_scan(req: ScanRequest):
    """Start a new scan. Returns a scan_id immediately; stream logs via SSE."""
    if _scan_lock.locked():
        raise HTTPException(
            status_code=409,
            detail="A scan is already running. Please wait for it to finish before starting another."
        )

    if req.input_mode == "url" and not req.raw_url:
        raise HTTPException(status_code=400, detail="raw_url is required for input_mode=url")
    if req.input_mode == "source_code" and not (req.source_code and req.source_code.strip()):
        raise HTTPException(status_code=400, detail="source_code is required for input_mode=source_code")

    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        "status": "running",
        "logs":   [],
        "report": None,
        "request": req.model_dump(exclude={"source_code"}),
    }

    source_path = None
    if req.input_mode == "source_code":
        tmp_dir, port = materialize_source(req.source_code, req.language or "python", req.container_port, scan_id)
        _temp_source_dirs[scan_id] = tmp_dir
        source_path = str(tmp_dir)
        push_log(scan_id, "system", f"Materialized pasted source into {tmp_dir} (port {port}).")

    custom_payload_entries = [
        {"type": "generated_payload", "vuln_class": "custom", "payload": p, "source": "user"}
        for p in (req.custom_payloads or [])
    ]

    initial_state = {
        "input_mode":  req.input_mode,
        "raw_url":     req.raw_url,
        "source_path": source_path,
        "scan_mode":   req.scan_mode,
        "strategy":    req.strategy,
        "auth_type":   req.auth_type,
        "target_url":  req.raw_url if req.input_mode == "url" else None,
        "endpoints":   [],
        "payloads":    custom_payload_entries,
        "findings":    [],
        "completed_agents": [],
        "errors":      [],
        "docker_image_id": None,
        "live_url":    None,
        "auth_token":  None,
        "report":      None,
    }

    asyncio.create_task(_run_scan(scan_id, initial_state))
    return {"scan_id": scan_id}


@app.get("/api/scan/{scan_id}/stream")
async def stream_logs(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="scan not found")

    async def generate() -> AsyncGenerator[str, None]:
        sent = 0
        while True:
            logs = scans[scan_id]["logs"]
            while sent < len(logs):
                entry = logs[sent]
                yield f"data: {json.dumps(entry)}\n\n"
                sent += 1

            if scans[scan_id]["status"] in ("done", "error"):
                yield f"data: {json.dumps({'agent': 'system', 'message': '__done__', 'level': 'info'})}\n\n"
                break

            await asyncio.sleep(0.3)

    return StreamingResponse(generate(), media_type="text/event-stream")


@app.get("/api/scan/{scan_id}/report")
async def get_report(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="scan not found")
    scan = scans[scan_id]
    return {
        "status":  scan["status"],
        "report":  scan["report"],
        "errors":  scan["report"].get("errors", []) if scan["report"] else [],
    }


@app.get("/api/scans")
async def list_scans():
    return [
        {
            "scan_id": sid,
            "status":  s["status"],
            "target":  s["request"].get("raw_url") or "pasted source",
        }
        for sid, s in scans.items()
    ]


async def _run_scan(scan_id: str, initial_state: dict) -> None:
    push_log(scan_id, "system", "Initialising MCP servers…")

    if _scan_lock.locked():
        push_log(scan_id, "system", "Waiting for the current scan to finish before starting…", "info")

    async with _scan_lock:
        try:
            await asyncio.wait_for(_run_scan_inner(scan_id, initial_state), timeout=5400)  # 90 min

        except asyncio.TimeoutError:
            scans[scan_id]["status"] = "error"
            scans[scan_id]["report"] = {"error": "Scan exceeded the 90-minute safety ceiling and was aborted."}
            push_log(scan_id, "system", "Aborted: exceeded the 90-minute safety ceiling.", "error")
        except Exception as exc:
            scans[scan_id]["status"] = "error"
            scans[scan_id]["report"] = {"error": str(exc)}
            push_log(scan_id, "system", f"Fatal error: {exc}", "error")

        finally:
            tmp_dir = _temp_source_dirs.pop(scan_id, None)
            if tmp_dir and tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)


async def _run_scan_inner(scan_id: str, initial_state: dict) -> None:
    async with AsyncExitStack() as stack:
        mcp_clients = await connect_mcp_servers(stack, scan_id)
        push_log(scan_id, "system", "MCP servers connected. Starting scan pipeline…")

        from orchestrator.graph import build_graph
        graph = build_graph(mcp_clients)
        push_log(scan_id, "system", "Graph built. Running agents…")

        final_state = initial_state
        seen_agents = set()

        async for state in graph.astream(initial_state, stream_mode="values"):
            final_state = state

            for agent in state.get("completed_agents", []):
                if agent not in seen_agents:
                    seen_agents.add(agent)
                    push_log(scan_id, agent, f"✔ {agent} completed", "info")

            for finding in state.get("findings", []):
                fid = finding.get("id", "")
                if fid not in _logged_findings.get(scan_id, set()):
                    _logged_findings.setdefault(scan_id, set()).add(fid)
                    push_log(
                        scan_id,
                        finding.get("source_agent", "agent"),
                        f"🔍 [{finding.get('severity','?').upper()}] "
                        f"{finding.get('vuln_class','?')} on {finding.get('endpoint','?')}",
                        finding.get("severity", "info"),
                    )

        report = final_state.get("report") or {}
        report["payloads"] = final_state.get("payloads", [])

        total = len(final_state.get("findings", []))
        scans[scan_id]["report"] = report
        scans[scan_id]["status"] = "done"
        push_log(scan_id, "system", f"Scan complete — {total} findings. Report ready.", "info")