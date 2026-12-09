import uuid
from orchestrator.state import DASTState, Finding
from agents.finding_classifier import classify, default_severity

SSRF_PARAM_HINTS = {"url", "uri", "callback", "webhook", "host", "target", "redirect"}
ID_PARAM_HINTS = {"id", "user_id", "account_id", "order_id", "uid"}


class IDORSSRFAgent:
    name = "idor_ssrf_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        findings: list[Finding] = []
        seen: set[tuple] = set()  # (endpoint, vuln_class, parameter) -> already added

        def _add(finding: Finding) -> None:
            key = (finding["endpoint"], finding["vuln_class"], finding.get("parameter"))
            if key in seen:
                return
            seen.add(key)
            findings.append(finding)

        # --- Heuristic pass over discovered endpoints (unconfirmed) ---
        for endpoint in state.get("endpoints", []):
            params = {p.lower() for p in endpoint.get("params", [])}

            if params & SSRF_PARAM_HINTS:
                _add(self._make_heuristic_finding(endpoint, "SSRF", params & SSRF_PARAM_HINTS))

            if endpoint.get("requires_auth") and (params & ID_PARAM_HINTS):
                _add(self._make_heuristic_finding(endpoint, "IDOR", params & ID_PARAM_HINTS))

        # --- Real Vigolium-confirmed findings from the shared cache ---
        cache = state.get("response_cache") or {}
        findings_raw = cache.get("get_findings") or []

        target = state.get("target_url") or state.get("raw_url") or state.get("live_url")

        for f in findings_raw:
            vuln_class = classify(f)
            if vuln_class not in ("IDOR", "SSRF"):
                continue
            _add({
                "id":           str(uuid.uuid4()),
                "source_agent": self.name,
                "vuln_class":   vuln_class,
                "endpoint":     f.get("url", target),
                "parameter":    f.get("param"),
                "payload":      None,
                "severity":     f.get("risk") or default_severity(vuln_class),
                "confidence":   f.get("confidence") or None,
                "evidence":     f.get("evidence", ""),
                "confirmed":    f.get("confidence") == "certain",
            })

        return {"findings": findings, "completed_agents": [self.name]}

    def _make_heuristic_finding(self, endpoint, vuln_class, matched_params) -> Finding:
        return {
            "id": str(uuid.uuid4()),
            "source_agent": self.name,
            "vuln_class": vuln_class,
            "endpoint": endpoint["url"],
            "parameter": next(iter(matched_params)),
            "payload": None,
            "severity": "medium",
            "evidence": f"suspicious param name(s): {', '.join(matched_params)} — needs manual confirmation",
            "confirmed": False,
        }


def build(mcp_client) -> IDORSSRFAgent:
    return IDORSSRFAgent(mcp_client)