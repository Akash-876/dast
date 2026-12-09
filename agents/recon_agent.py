from orchestrator.state import DASTState, Endpoint
from agents.mcp_utils import unwrap


# wordlists/fuzz/common.txt in the project root is mounted read-only at
# /wordlists inside every Vigolium container (see
# vigolium_mcp_server.WORDLISTS_DIR). Edit that file directly to change
# what gets fuzzed -- no restart needed.
DEFAULT_FUZZ_WORDLIST = "/wordlists/common.txt"


class ReconAgent:
    name = "recon_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")
        if not target:
            return {"errors": [f"{self.name}: no target_url available"]}

        
        strategy = state.get("strategy") or "deep"
        errors: list[str] = []

        try:
            discover_result = unwrap(await self.mcp.call_tool("discover_endpoints", {"target_url": target}))
        except RuntimeError as exc:
            errors.append(f"{self.name} (discover): {exc}")
            discover_result = {}
        if isinstance(discover_result, dict) and discover_result.get("error"):
            errors.append(f"{self.name} (discover): {discover_result['error']}")
        if isinstance(discover_result, dict) and discover_result.get("warning"):
            errors.append(f"{self.name} (discover): {discover_result['warning']}")

        discovered = discover_result.get("discovered_urls", []) if isinstance(discover_result, dict) else []
        endpoints: list[Endpoint] = [
            {
                "url":           url,
                "method":        "GET",
                "params":        [],
                "source_file":   None,
                "source_line":   None,
                "requires_auth": False,
            }
            for url in discovered
        ]

       
        try:
            scan_result = unwrap(await self.mcp.call_tool(
                "run_active_scan",
                {
                    "target_url": target,
                    "strategy": strategy,
                    "reuse_discovery": bool(discovered),
                    "fuzz_wordlist": DEFAULT_FUZZ_WORDLIST,
                },
            ))
        except RuntimeError as exc:
            errors.append(f"{self.name} (scan): {exc}")
            scan_result = {}
        if isinstance(scan_result, dict) and scan_result.get("error"):
            errors.append(f"{self.name} (scan): {scan_result['error']}")
        if isinstance(scan_result, dict) and scan_result.get("warning"):
            errors.append(f"{self.name} (scan): {scan_result['warning']}")

        return {
            "target_url":       target,
            "endpoints":        endpoints,
            "completed_agents": [self.name],
            "errors":           errors,
        }


def build(mcp_client) -> ReconAgent:
    return ReconAgent(mcp_client)