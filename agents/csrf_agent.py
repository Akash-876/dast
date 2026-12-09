import uuid
from orchestrator.state import DASTState, Finding
from agents.finding_classifier import classify, default_severity


class CSRFAgent:
    name = "csrf_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client  # fallback only

    async def run(self, state: DASTState) -> dict:
        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")
        if not target:
            return {"errors": [f"{self.name}: no target_url"], "completed_agents": [self.name]}

        cache = state.get("response_cache") or {}
        findings_raw = cache.get("get_findings")

        if findings_raw is None:
            from agents.mcp_utils import unwrap
            findings_raw = unwrap(await self.mcp.call_tool("get_findings", {"base_url": target}))

        if not isinstance(findings_raw, list):
            findings_raw = []

        findings: list[Finding] = []
        for f in findings_raw:
            if classify(f) != "CSRF":
                continue
            findings.append({
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   "CSRF",
                "endpoint":     f.get("url", target),
                "parameter":    f.get("param"),
                "payload":      None,
                "severity":     f.get("risk") or default_severity("CSRF"),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", f.get("description", "")),
                "confirmed":    f.get("confidence") == "certain",
            })

        return {"findings": findings, "completed_agents": [self.name]}


def build(mcp_client) -> CSRFAgent:
    return CSRFAgent(mcp_client)