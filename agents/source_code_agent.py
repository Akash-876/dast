from orchestrator.state import DASTState, Endpoint
from agents.mcp_utils import unwrap


class SourceCodeAgent:
    name = "source_code_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        source_path = state.get("source_path")
        if not source_path:
            return {"errors": [f"{self.name}: no source_path provided"]}

        endpoints_raw = unwrap(await self.mcp.call_tool("scan_endpoints", {"source_path": source_path}))
        sinks = unwrap(await self.mcp.call_tool("find_sinks", {"source_path": source_path}))

        endpoints: list[Endpoint] = [
            {
                "url": e["path"],
                "method": "UNKNOWN",
                "params": [],
                "source_file": e["source_file"],
                "source_line": e["source_line"],
                "requires_auth": False,
            }
            for e in endpoints_raw
        ]

        return {
            "endpoints": endpoints,
            "payloads": [{"type": "sink_candidates", "sinks": sinks}],
            "completed_agents": [self.name],
        }


def build(mcp_client) -> SourceCodeAgent:
    return SourceCodeAgent(mcp_client)
