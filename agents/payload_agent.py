from orchestrator.state import DASTState
from agents.payload_loader import load_all_payload_templates


class PayloadAgent:
    name = "payload_agent"

    def __init__(self, mcp_client=None):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        # Reload from wordlists/payloads/*.txt on every run so edits to
        # those files take effect on the next scan without a restart.
        payload_templates = load_all_payload_templates()

        sink_batches = [
            p["sinks"] for p in state.get("payloads", [])
            if p.get("type") == "sink_candidates"
        ]
        sinks = [s for batch in sink_batches for s in batch]

        generated = []
        for sink in sinks:
            vuln_class = sink["vuln_class"]
            templates = payload_templates.get(vuln_class, [])
            for template in templates:
                generated.append({
                    "type": "generated_payload",
                    "vuln_class": vuln_class,
                    "payload": template,
                    "target_file": sink["source_file"],
                    "target_line": sink["source_line"],
                })

        return {
            "payloads": generated,
            "completed_agents": [self.name],
        }


def build(mcp_client=None) -> PayloadAgent:
    return PayloadAgent(mcp_client)
