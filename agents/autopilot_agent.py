import uuid
from orchestrator.state import DASTState, Finding
from agents.mcp_utils import unwrap


class AutopilotAgent:
    name = "autopilot_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")
        if not target:
            return {"errors": [f"{self.name}: no target_url"], "completed_agents": [self.name]}

        result = unwrap(await self.mcp.call_tool("run_autopilot", {
            "target_url": target,
            "source_path": state.get("source_path") or "",
        }))
        if isinstance(result, dict) and result.get("error"):
            return {"errors": [f"{self.name}: {result['error']}"], "completed_agents": [self.name]}

        findings_raw = unwrap(await self.mcp.call_tool("get_findings", {
            "base_url": target,
            "output_file": result.get("output_file", "") if isinstance(result, dict) else "",
        }))
        if not isinstance(findings_raw, list):
            findings_raw = []

        findings: list[Finding] = [
            {
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   f.get("module_id") or f.get("name", "unknown"),
                "endpoint":     f.get("url", target),
                "parameter":    f.get("param"),
                "payload":      None,
                "severity":     f.get("risk", "info").lower(),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", ""),
                "confirmed":    f.get("confidence") == "certain",
            }
            for f in findings_raw
        ]

        return {"findings": findings, "completed_agents": [self.name]}


def build(mcp_client) -> AutopilotAgent:
    return AutopilotAgent(mcp_client)
