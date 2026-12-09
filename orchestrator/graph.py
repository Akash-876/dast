from langgraph.graph import StateGraph, END
from orchestrator.state import DASTState

from agents.recon_agent import build as build_recon
from agents.source_code_agent import build as build_source
from agents.docker_agent import build as build_docker
from agents.payload_agent import build as build_payload
from agents.auth_agent import build as build_auth
from agents.findings_agent import build as build_findings
from agents.xss_agent import build as build_xss
from agents.sqli_agent import build as build_sqli
from agents.csrf_agent import build as build_csrf
from agents.idor_ssrf_agent import build as build_idor_ssrf
from agents.security_headers_agent import build as build_headers
from agents.misc_findings_agent import build as build_misc
from agents.report_agent import build as build_report


FUZZER_NODES = [
    "xss_agent",
    "sqli_agent",
    "csrf_agent",
    "idor_ssrf_agent",
    "security_headers_agent",
    "misc_findings_agent",
]


def route_entry(state: DASTState) -> str:
    if state.get("input_mode") == "source_code":
        return "source_code_agent"
    return "recon_agent"


def build_graph(mcp_clients: dict):

    graph = StateGraph(DASTState)

    agents = {
        "recon_agent": build_recon(mcp_clients["vigolium"]),
        "source_code_agent": build_source(mcp_clients["static"]),
        "docker_agent": build_docker(mcp_clients["docker"]),
        "payload_agent": build_payload(),
        "auth_agent": build_auth(mcp_clients["auth"], mcp_clients["vigolium"]),

        "findings_agent": build_findings(mcp_clients["vigolium"]),

        "xss_agent": build_xss(mcp_clients["vigolium"]),
        "sqli_agent": build_sqli(mcp_clients["vigolium"]),
        "csrf_agent": build_csrf(mcp_clients["vigolium"]),
        "idor_ssrf_agent": build_idor_ssrf(mcp_clients["vigolium"]),
        "security_headers_agent": build_headers(mcp_clients["vigolium"]),
        "misc_findings_agent": build_misc(mcp_clients["vigolium"]),

        "report_agent": build_report(),
    }

    for name, agent in agents.items():
        graph.add_node(name, agent.run)

    graph.set_conditional_entry_point(
        route_entry,
        {
            "recon_agent": "recon_agent",
            "source_code_agent": "source_code_agent",
        },
    )

    graph.add_edge("source_code_agent", "docker_agent")
    graph.add_edge("docker_agent", "payload_agent")
    graph.add_edge("payload_agent", "recon_agent")

    graph.add_edge("recon_agent", "auth_agent")
    graph.add_edge("auth_agent", "findings_agent")

    for node in FUZZER_NODES:
        graph.add_edge("findings_agent", node)
        graph.add_edge(node, "report_agent")

    graph.add_edge("report_agent", END)

    return graph.compile()


async def run_dast_scan(mcp_clients: dict, initial_state: DASTState) -> dict:

    app = build_graph(mcp_clients)
    final_state = await app.ainvoke(initial_state)

    print("=" * 60)
    print("[DAST DEBUG] SCAN DIAGNOSTICS")
    print("=" * 60)
    print("ENDPOINTS FOUND:", len(final_state.get("endpoints", [])))
    print("FAILED AGENTS:", final_state.get("failed_agents"))
    print("COMPLETED AGENTS:", final_state.get("completed_agents"))
    print("ERRORS:", final_state.get("errors"))
    print("STRATEGY:", final_state.get("strategy"))
    print("FINDINGS COUNT:", len(final_state.get("findings", [])))
    print("RAW FINDINGS CACHED:", len((final_state.get("response_cache") or {}).get("get_findings", [])))
    print("=" * 60)

    return final_state.get("report", {})