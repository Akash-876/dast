import json


def unwrap(call_tool_result):
    """
    Convert an MCP CallToolResult into the plain dict/list the tool
    function actually returned. Tools that return a dict get serialized
    as-is; tools that return a bare list/str/int get wrapped by the SDK
    as {"result": <value>} in structuredContent (top-level structured
    output must be a JSON object per the MCP spec). Either way, callers
    of this function get back the tool's actual return value.
    """
    if call_tool_result is None:
        return {}

    if getattr(call_tool_result, "isError", False):
        error_text = "".join(
            block.text for block in call_tool_result.content if hasattr(block, "text")
        )
        raise RuntimeError(f"MCP tool call failed: {error_text}")

    structured = getattr(call_tool_result, "structuredContent", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured

    content = call_tool_result.content
    if not content:
        return {}

    first = content[0]
    if hasattr(first, "text"):
        try:
            return json.loads(first.text)
        except (json.JSONDecodeError, TypeError):
            return first.text  

    return content
