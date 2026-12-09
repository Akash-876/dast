"""
main.py

Agentic AI DAST Entry Point
"""

import asyncio
import logging
import os
import time
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from orchestrator.graph import run_dast_scan

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("DAST")


SERVER_SCRIPTS = {
    "vigolium": "mcp_servers/vigolium_mcp_server.py",
    "docker": "mcp_servers/docker_mcp_server.py",
    "static": "mcp_servers/static_analysis_mcp_server.py",
    "auth": "mcp_servers/auth_mcp_server.py",
}


async def connect_server(
    stack: AsyncExitStack,
    name: str,
    script: str,
):
    """
    Connect to a single MCP server.
    """

    logger.info(f"Starting MCP server: {name}")

    params = StdioServerParameters(
        command="python",
        args=[script],
    )

    read, write = await stack.enter_async_context(
        stdio_client(params)
    )

    session = await stack.enter_async_context(
        ClientSession(read, write)
    )

    await session.initialize()

    logger.info(f"{name} MCP connected.")

    return name, session


async def connect_all(stack: AsyncExitStack):

    tasks = [
        connect_server(stack, name, script)
        for name, script in SERVER_SCRIPTS.items()
    ]

    results = await asyncio.gather(*tasks)

    return dict(results)


async def build_scan_state():

    return {
        "input_mode": "url",

        "raw_url": os.getenv(
            "TARGET_URL",
            "http://host.docker.internal:3000",
        ),

        "source_path": None,

        "scan_mode": "online",

        "strategy": os.getenv(
            "SCAN_STRATEGY",
            "balanced",
        ),

        "auth_type": "none",

        # -------- Agent State ---------

        "planner": True,

        "findings": [],

        "endpoints": [],

        "technologies": [],

        "payloads": [],

        "risk_score": 0,

        "progress": 0,

        "metadata": {},
    }


async def main():

    logger.info("Starting Agentic DAST...")

    start = time.perf_counter()

    async with AsyncExitStack() as stack:

        try:

            logger.info("Connecting MCP Servers...")

            mcp_clients = await connect_all(stack)

            logger.info(
                f"Connected {len(mcp_clients)} MCP servers."
            )

            scan_state = await build_scan_state()

            logger.info(
                f"Target: {scan_state['raw_url']}"
            )

            logger.info("Starting Scan...")

            report = await asyncio.wait_for(
                run_dast_scan(
                    mcp_clients,
                    scan_state,
                ),
                timeout=3600,
            )

            elapsed = time.perf_counter() - start

            logger.info(
                f"Scan Completed in {elapsed:.2f}s"
            )

            print("\n================ REPORT ================\n")

            print(report)

            print("\n========================================\n")

        except asyncio.TimeoutError:

            logger.error(
                "Scan timed out after 1 hour."
            )

        except KeyboardInterrupt:

            logger.warning(
                "Scan cancelled by user."
            )

        except Exception as e:

            logger.exception(
                f"Unexpected error: {e}"
            )


if __name__ == "__main__":

    asyncio.run(main())