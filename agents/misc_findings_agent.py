import uuid
from orchestrator.state import DASTState, Finding
from agents.finding_classifier import classify, default_severity

CAPTURED_CLASSES = {"Other"}


class MiscFindingsAgent:
    name = "misc_findings_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client  # fallback only

    async def run(self, state: DASTState) -> dict:
        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")

        cache = state.get("response_cache") or {}
        findings_raw = cache.get("get_findings")

        if findings_raw is None:
            from agents.mcp_utils import unwrap
            if target:
                findings_raw = unwrap(await self.mcp.call_tool("get_findings", {"base_url": target}))
            else:
                findings_raw = []

        if not isinstance(findings_raw, list):
            findings_raw = []

        findings: list[Finding] = []
        for f in findings_raw:
            vuln_class = classify(f)
            if vuln_class not in CAPTURED_CLASSES:
                continue
            findings.append({
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   f.get("name") or "Uncategorized",
                "endpoint":     f.get("url", target),
                "parameter":    f.get("param"),
                "payload":      None,
                "severity":     f.get("risk") or default_severity(vuln_class),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", f.get("description", "")),
                "confirmed":    f.get("confidence") == "certain",
            })

        return {"findings": findings, "completed_agents": [self.name]}


def build(mcp_client) -> MiscFindingsAgent:
    return MiscFindingsAgent(mcp_client)