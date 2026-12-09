import os
import re
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("static-analysis-dast-server")


ROUTE_PATTERNS = {
    "flask": re.compile(r"@app\.route\(['\"](?P<path>[^'\"]+)['\"].*methods=\[(?P<methods>[^\]]*)\]"),
    "express": re.compile(r"app\.(get|post|put|delete|patch)\(['\"](?P<path>[^'\"]+)['\"]"),
    "django": re.compile(r"path\(['\"](?P<path>[^'\"]+)['\"]"),
}

SINK_PATTERNS = {
    "sql": re.compile(r"(execute|query)\s*\(.*[\"'].*%s|f\".*SELECT|\.format\(.*SELECT", re.IGNORECASE),
    "command": re.compile(r"os\.system\(|subprocess\.(call|run|Popen)\(|exec\(", re.IGNORECASE),
    "xss": re.compile(r"render_template_string\(|innerHTML\s*=|dangerouslySetInnerHTML", re.IGNORECASE),
    "deserialization": re.compile(r"pickle\.loads\(|yaml\.load\((?!.*Loader=yaml\.SafeLoader)", re.IGNORECASE),
}


@mcp.tool()
def scan_endpoints(source_path: str) -> list[dict]:
    """Walk source tree and extract candidate API endpoints (framework-agnostic heuristic scan)."""
    endpoints = []
    for root, _, files in os.walk(source_path):
        for fname in files:
            if not fname.endswith((".py", ".js", ".ts")):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            for framework, pattern in ROUTE_PATTERNS.items():
                for m in pattern.finditer(text):
                    line_no = text[: m.start()].count("\n") + 1
                    endpoints.append({
                        "framework": framework,
                        "path": m.group("path"),
                        "source_file": fpath,
                        "source_line": line_no,
                    })
    return endpoints


@mcp.tool()
def find_sinks(source_path: str) -> list[dict]:
    """Scan source for dangerous sink patterns (SQL, command injection, XSS, unsafe deserialization)."""
    sinks = []
    for root, _, files in os.walk(source_path):
        for fname in files:
            if not fname.endswith((".py", ".js", ".ts")):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                for vuln_class, pattern in SINK_PATTERNS.items():
                    if pattern.search(line):
                        sinks.append({
                            "vuln_class": vuln_class,
                            "source_file": fpath,
                            "source_line": i,
                            "snippet": line.strip(),
                        })
    return sinks


@mcp.tool()
def map_endpoint_to_sink(endpoint_path: str, sinks: list[dict]) -> list[dict]:
    """
    Given an endpoint and the sinks found in the same file, return the
    sinks most likely reachable from that endpoint's handler (same-file
    heuristic — swap for real call-graph tracing later).
    """
    return sinks


if __name__ == "__main__":
    mcp.run(transport="stdio")
