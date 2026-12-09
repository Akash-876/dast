from orchestrator.state import DASTState
from agents.mcp_utils import unwrap


class DockerAgent:
    name = "docker_agent"

    def __init__(self, mcp_client):
        self.mcp = mcp_client

    async def run(self, state: DASTState) -> dict:
        source_path = state.get("source_path")
        if not source_path:
            return {"errors": [f"{self.name}: no source_path provided"]}

        build_result = unwrap(await self.mcp.call_tool(
            "build_image", {"source_path": source_path, "image_tag": "dast-target:latest"}
        ))
        run_result = unwrap(await self.mcp.call_tool(
            "run_container", {"image_tag": build_result["tag"]}
        ))

        return {
            "docker_image_id": build_result["image_id"],
            "live_url": run_result["live_url"],
            "target_url": run_result["live_url"],
            "completed_agents": [self.name],
        }


def build(mcp_client) -> DockerAgent:
    return DockerAgent(mcp_client)
