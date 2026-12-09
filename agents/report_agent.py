from collections import Counter
from orchestrator.state import DASTState


class ReportAgent:
    name = "report_agent"

    async def run(self, state: DASTState) -> dict:
        findings = state.get("findings", [])
        severity_counts = Counter(f["severity"] for f in findings)
        vuln_class_counts = Counter(f["vuln_class"] for f in findings)

        report = {
            "target": state.get("target_url"),
            "input_mode": state.get("input_mode"),
            "total_findings": len(findings),
            "by_severity": dict(severity_counts),
            "by_vuln_class": dict(vuln_class_counts),
            "findings": findings,
            "agents_run": state.get("completed_agents", []),
            "errors": state.get("errors", []),
        }

        return {"report": report, "completed_agents": [self.name]}


def build() -> ReportAgent:
    return ReportAgent()
