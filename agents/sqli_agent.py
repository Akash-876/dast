import uuid
from orchestrator.state import DASTState, Finding
from agents.finding_classifier import classify, default_severity
from agents.payload_loader import load_payloads


class SQLiAgent:
    name = "sqli_agent"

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

        # Reloaded from wordlists/payloads/sqli.txt on every run -- edit
        # that file to change payloads, no restart needed.
        generic_payloads = load_payloads("sqli")

        source_payloads = [
            p["payload"] for p in state.get("payloads", [])
            if p.get("vuln_class") in ("sql", "custom")
        ]
        payloads = generic_payloads + source_payloads

        findings: list[Finding] = []
        for f in findings_raw:
            if classify(f) != "SQLi":
                continue
            findings.append({
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   "SQLi",
                "endpoint":     f.get("url", target),
                "parameter":    f.get("param"),
                "payload":      payloads[0] if payloads else None,
                "severity":     f.get("risk") or default_severity("SQLi"),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", ""),
                "confirmed":    f.get("confidence") == "certain",
            })

        return {"findings": findings, "completed_agents": [self.name]}


def build(mcp_client) -> SQLiAgent:
    return SQLiAgent(mcp_client)
