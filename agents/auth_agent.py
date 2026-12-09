from orchestrator.state import DASTState
from agents.mcp_utils import unwrap


class AuthAgent:
    name = "auth_agent"

    def __init__(self, mcp_client, vigolium_client=None):
        self.mcp = mcp_client
        self.vigolium = vigolium_client

    async def run(self, state: DASTState) -> dict:
        auth_type = state.get("auth_type", "none")
        target = state.get("target_url")

        if auth_type == "none" or not target:
            return {"completed_agents": [self.name]}

        if auth_type == "bearer":
            result = unwrap(await self.mcp.call_tool("login_oauth_token", {
                "token_url": f"{target}/oauth/token",
                "client_id": "CHANGE_ME",
                "client_secret": "CHANGE_ME",
            }))
            token = result.get("access_token")
            if token and self.vigolium:
                await self.vigolium.call_tool("set_auth_session", {
                    "header_name": "Authorization",
                    "header_value": f"Bearer {token}",
                })
            return {
                "auth_token": token,
                "completed_agents": [self.name],
            }

        if auth_type == "session":
            result = unwrap(await self.mcp.call_tool("login_form", {
                "login_url": f"{target}/login",
                "payload_field_map": {"username": "CHANGE_ME", "password": "CHANGE_ME"},
            }))
            cookies = result.get("cookies")
            if cookies and self.vigolium:
                await self.vigolium.call_tool("set_auth_session", {
                    "header_name": "Cookie",
                    "header_value": "; ".join(f"{k}={v}" for k, v in cookies.items()),
                })
            return {
                "auth_token": str(cookies),
                "completed_agents": [self.name],
            }

        return {"errors": [f"{self.name}: unsupported auth_type {auth_type}"]}


def build(mcp_client, vigolium_client=None) -> AuthAgent:
    return AuthAgent(mcp_client, vigolium_client)
