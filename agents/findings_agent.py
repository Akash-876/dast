from orchestrator.state import DASTState
from agents.mcp_utils import unwrap


class FindingsAgent:
    """
    Calls vigolium's get_findings ONCE and caches the raw result
    in state. All fuzzer agents read from this cache instead of each
    independently re-triggering a full vigolium query.
    """

    name = "findings_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")
        if not target:
            return {"errors": [f"{self.name}: no target_url"], "completed_agents": [self.name]}

        findings_raw = unwrap(await self.mcp.call_tool("get_findings", {"base_url": target}))
        if not isinstance(findings_raw, list):
            findings_raw = []

        cache = dict(state.get("response_cache") or {})
        cache["get_findings"] = findings_raw

        return {
            "response_cache": cache,
            "completed_agents": [self.name],
        }


def build(mcp_client) -> FindingsAgent:
    return FindingsAgent(mcp_client)