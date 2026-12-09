"""
Loads editable payload cheat sheets from wordlists/payloads/*.txt so
payload_agent.py, xss_agent.py, sqli_agent.py etc. don't hardcode
payload lists in Python. Edit the .txt files directly -- no restart
needed, they're re-read on every scan.

File format: one payload per line. Blank lines and lines starting with
# are ignored. Leading/trailing whitespace is stripped, but internal
whitespace in a payload is preserved as-is.
"""

import os

# wordlists/ lives at the project root, one level up from agents/
WORDLISTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wordlists")
PAYLOADS_DIR = os.path.join(WORDLISTS_DIR, "payloads")

# Fallback payloads used only if a .txt file is missing or empty --
# keeps agents working even on a fresh checkout before anyone has
# touched the wordlists folder.
_FALLBACKS = {
    "xss": [
        "<script>alert(1)</script>",
        "\"><svg onload=alert(1)>",
    ],
    "sqli": [
        "' OR '1'='1",
        "' UNION SELECT NULL--",
    ],
    "sql": [  # payload_agent.py's PAYLOAD_TEMPLATES historically used "sql" as the key
        "' OR '1'='1",
        "'; DROP TABLE users; --",
        "' UNION SELECT NULL--",
    ],
    "command": [
        "; id",
        "| whoami",
        "$(id)",
    ],
    "ssrf": [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
    ],
    "deserialization": [
        "__reduce__ gadget chain (see payload_agent notes)",
    ],
}

_FILENAME_BY_CLASS = {
    "xss": "xss.txt",
    "sqli": "sqli.txt",
    "sql": "sqli.txt",  # payload_agent.py's legacy key -> same file as sqli
    "command": "command.txt",
    "ssrf": "ssrf.txt",
    "deserialization": "deserialization.txt",
}


def _read_lines(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    lines = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.rstrip("\n").rstrip("\r")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            lines.append(line)
    return lines


def load_payloads(vuln_class: str) -> list[str]:
    """
    Return the payload list for a given vuln_class (e.g. "xss", "sqli",
    "sql", "command", "ssrf", "deserialization"), reading fresh from
    wordlists/payloads/<class>.txt every call. Falls back to a small
    built-in list if the file is missing or empty, so a fresh checkout
    still works before anyone edits the wordlists.
    """
    filename = _FILENAME_BY_CLASS.get(vuln_class)
    if not filename:
        return []

    path = os.path.join(PAYLOADS_DIR, filename)
    payloads = _read_lines(path)

    if not payloads:
        payloads = _FALLBACKS.get(vuln_class, [])

    return payloads


def load_all_payload_templates() -> dict[str, list[str]]:
    """
    Return a dict shaped like payload_agent.py's old PAYLOAD_TEMPLATES:
    {"sql": [...], "command": [...], "xss": [...], "deserialization": [...]}
    """
    return {
        "sql":             load_payloads("sql"),
        "command":         load_payloads("command"),
        "xss":             load_payloads("xss"),
        "deserialization": load_payloads("deserialization"),
    }
