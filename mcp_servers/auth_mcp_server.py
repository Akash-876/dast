import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("auth-dast-server")


@mcp.tool()
def login_basic(login_url: str, username: str, password: str) -> dict:
    """Authenticate via HTTP Basic auth and confirm a 2xx response."""
    resp = httpx.get(login_url, auth=(username, password))
    return {"status_code": resp.status_code, "authenticated": resp.status_code < 300}


@mcp.tool()
def login_form(login_url: str, payload_field_map: dict) -> dict:
    """
    Authenticate against a form-based login endpoint.
    payload_field_map example: {"username": "admin", "password": "pass123"}
    Returns session cookies to reuse on subsequent scan requests.
    """
    with httpx.Client() as client:
        resp = client.post(login_url, data=payload_field_map)
        cookies = dict(client.cookies)
    return {"status_code": resp.status_code, "cookies": cookies}


@mcp.tool()
def login_oauth_token(token_url: str, client_id: str, client_secret: str, grant_type: str = "client_credentials") -> dict:
    """Fetch a bearer token via OAuth2 client-credentials (or similar) grant."""
    resp = httpx.post(token_url, data={
        "grant_type": grant_type,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    data = resp.json() if resp.status_code == 200 else {}
    return {"status_code": resp.status_code, "access_token": data.get("access_token")}


@mcp.tool()
def validate_token(target_url: str, token: str) -> dict:
    """Sanity-check a bearer token still works before a long scan run."""
    resp = httpx.get(target_url, headers={"Authorization": f"Bearer {token}"})
    return {"status_code": resp.status_code, "valid": resp.status_code < 401}


if __name__ == "__main__":
    mcp.run(transport="stdio")
