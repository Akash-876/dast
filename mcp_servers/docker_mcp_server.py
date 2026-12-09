import json
import os
import socket
import threading
import docker
from mcp.server.fastmcp import FastMCP

client = docker.from_env()
mcp = FastMCP("docker-dast-server")

_REGISTRY_PATH = os.path.join(os.path.expanduser("~"), ".dast_docker_registry.json")
_REGISTRY_LOCK = threading.Lock()


def _load_registry() -> dict:
    if not os.path.exists(_REGISTRY_PATH):
        return {}
    try:
        with open(_REGISTRY_PATH, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save_registry(registry: dict) -> None:
    with open(_REGISTRY_PATH, "w") as f:
        json.dump(registry, f)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


@mcp.tool()
def build_image(source_path: str, image_tag: str = "dast-target:latest") -> dict:
    """
    Build a docker image from a source directory.
    Expects a Dockerfile at the root of source_path. If missing, attempts
    to auto-detect the stack (node/python/etc.) — left as a TODO hook for
    a stack-detection helper.
    """
    image, build_logs = client.images.build(path=source_path, tag=image_tag, rm=True)
    return {"image_id": image.id, "tag": image_tag}


@mcp.tool()
def run_container(image_tag: str, internal_port: int = 8080) -> dict:
    """
    Run the built image and return the live URL it's exposed on.
    Starts the container's reference count at 0 -- each agent that will
    use this container must call acquire_container(container_id) before
    scanning it, so teardown waits for every user to finish.
    """
    host_port = _find_free_port()
    container = client.containers.run(
        image_tag,
        detach=True,
        ports={f"{internal_port}/tcp": host_port},
        remove=False,
    )
    live_url = f"http://127.0.0.1:{host_port}"

    with _REGISTRY_LOCK:
        registry = _load_registry()
        registry[container.id] = {"refcount": 0, "live_url": live_url}
        _save_registry(registry)

    return {"container_id": container.id, "live_url": live_url}


@mcp.tool()
def acquire_container(container_id: str) -> dict:
    """
    Claim usage of a shared target container before scanning it. Call this
    once per agent (vigolium, static_analysis, auth, ...) right before that
    agent begins work against the container's live_url. Must be paired with
    a later stop_container() call from the SAME agent when it's done.
    """
    with _REGISTRY_LOCK:
        registry = _load_registry()
        entry = registry.setdefault(container_id, {"refcount": 0, "live_url": ""})
        entry["refcount"] += 1
        _save_registry(registry)
        return {"status": "acquired", "container_id": container_id, "refcount": entry["refcount"]}


@mcp.tool()
def stop_container(container_id: str, force: bool = False) -> dict:
    """
    Release this agent's claim on a running target container. The
    container is only actually stopped and removed once every agent that
    called acquire_container() for it has also called stop_container()
    (refcount reaches 0) -- this prevents a fast agent from killing the
    target while a slower agent (e.g. a full Vigolium scan) is still
    mid-run against it.

    Pass force=True to skip reference counting and stop immediately
    regardless of other claims -- use only for manual/emergency cleanup.
    """
    with _REGISTRY_LOCK:
        registry = _load_registry()
        entry = registry.get(container_id, {"refcount": 0, "live_url": ""})

        if not force:
            entry["refcount"] = max(0, entry.get("refcount", 1) - 1)
            registry[container_id] = entry
            _save_registry(registry)
            if entry["refcount"] > 0:
                return {
                    "status": "still_in_use",
                    "container_id": container_id,
                    "refcount": entry["refcount"],
                }

        # refcount is 0 (or force=True): safe to actually tear it down.
        registry.pop(container_id, None)
        _save_registry(registry)

    try:
        container = client.containers.get(container_id)
        container.stop()
        container.remove()
    except docker.errors.NotFound:
        return {"status": "already_removed", "container_id": container_id}

    return {"status": "stopped", "container_id": container_id}


@mcp.tool()
def container_logs(container_id: str, tail: int = 200) -> dict:
    """Fetch recent logs from a running target container (useful for debugging crashes during fuzzing)."""
    container = client.containers.get(container_id)
    logs = container.logs(tail=tail).decode(errors="replace")
    return {"logs": logs}


if __name__ == "__main__":
    mcp.run(transport="stdio")