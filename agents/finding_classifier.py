"""
Shared classifier for Vigolium findings, keyed primarily off the real
module_id values Vigolium emits (confirmed from actual scan output),
with a keyword fallback for vuln classes we haven't seen concrete
module_ids for yet (XSS, SQLi, CSRF — Vigolium's naming for these
wasn't confirmed in observed output, so keyword matching stays as a
safety net for those specifically).

Every finding gets classified into exactly one vuln_class. Nothing is
silently dropped: unmatched findings fall through to "Other" instead
of vanishing.
"""

# Confirmed directly from real Vigolium scan output.
MODULE_ID_TO_CLASS = {
    "security-headers-missing":     "Security Misconfiguration",
    "permissions-policy-detect":    "Security Misconfiguration",
    "cross-origin-isolation-audit": "Security Misconfiguration",
    "waf-block-detected":           "Other",

    "software-version-header":      "Info Disclosure",
    "django-debug-exposure":        "Info Disclosure",
    "secret-detect":                "Info Disclosure",

    "idor-params-detect":           "IDOR",
    "idor-guid":                    "IDOR",
    "idor-detection":               "IDOR",
}

# Fallback keyword matching for classes without a confirmed module_id
# mapping yet. Checked against module_id + tags + name if the module_id
# isn't in the exact map above.
KEYWORD_FALLBACK = {
    "XSS":  ["xss", "cross-site-scripting", "reflected-xss", "stored-xss", "dom-xss"],
    "SQLi": ["sqli", "sql-injection", "nosqli", "nosql-injection", "boolean-blind", "error-based"],
    "CSRF": ["csrf", "cross-site-request-forgery", "samesite", "anti-csrf"],
    "SSRF": ["ssrf", "server-side-request-forgery"],
}

DEFAULT_SEVERITY = {
    "XSS":  "medium",
    "SQLi": "high",
    "CSRF": "medium",
    "IDOR": "medium",
    "SSRF": "high",
    "Security Misconfiguration": "low",
    "Info Disclosure":           "medium",
    "Other":                     "info",
}


def classify(finding: dict) -> str:
    """Return the vuln_class for a normalized Vigolium finding dict."""
    module_id = (finding.get("module_id") or "").lower()

    if module_id in MODULE_ID_TO_CLASS:
        return MODULE_ID_TO_CLASS[module_id]

    haystack = " ".join([
        module_id,
        " ".join(finding.get("tags", []) or []),
        (finding.get("name") or "").lower(),
    ])

    for vuln_class, keywords in KEYWORD_FALLBACK.items():
        if any(kw in haystack for kw in keywords):
            return vuln_class

    return "Other"


def default_severity(vuln_class: str) -> str:
    return DEFAULT_SEVERITY.get(vuln_class, "info")