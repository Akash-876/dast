import uuid
from orchestrator.state import DASTState, Finding
from agents.finding_classifier import classify, default_severity

CAPTURED_CLASSES = {"Security Misconfiguration", "Info Disclosure"}


class SecurityHeadersAgent:
    name = "security_headers_agent"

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
            vuln_class = classify(f)
            if vuln_class not in CAPTURED_CLASSES:
                continue
            findings.append({
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   vuln_class,
                "endpoint":     f.get("url", target),
                "parameter":    None,
                "payload":      None,
                "severity":     f.get("risk") or default_severity(vuln_class),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", f.get("description", f.get("name", ""))),
                "confirmed":    f.get("confidence") == "certain",
            })

        return {"findings": findings, "completed_agents": [self.name]}


def build(mcp_client) -> SecurityHeadersAgent:
    return SecurityHeadersAgent(mcp_client)