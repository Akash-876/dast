from typing import TypedDict, Literal, Optional
from typing_extensions import Annotated
import operator




class Finding(TypedDict):
    """A vulnerability discovered by any security agent."""

    id: str

    source_agent: str

    vuln_class: str

    endpoint: str

    parameter: Optional[str]

    payload: Optional[str]

    severity: Literal[
        "info",
        "low",
        "medium",
        "high",
        "critical",
    ]

    confidence: Optional[
        Literal[
            "certain",
            "firm",
            "tentative",
        ]
    ]

    evidence: str

    confirmed: bool

    cvss_score: Optional[float]

    cwe_id: Optional[str]

    owasp_category: Optional[str]

    remediation: Optional[str]



class Endpoint(TypedDict):

    url: str

    method: str

    params: list[str]

    source_file: Optional[str]

    source_line: Optional[int]

    requires_auth: bool

    discovered_by: Optional[str]

    technology: Optional[str]



class Technology(TypedDict):

    name: str

    version: Optional[str]

    confidence: float




class APIEndpoint(TypedDict):

    path: str

    method: str

    authenticated: bool



class Payload(TypedDict):

    agent: str

    payload: str

    payload_type: str

    technology: Optional[str]



class DASTState(TypedDict):


    input_mode: Literal[
        "url",
        "source_code",
    ]

    raw_url: Optional[str]

    source_path: Optional[str]

    scan_mode: Literal[
        "offline",
        "online",
    ]

    strategy: Optional[
        Literal[
            "lite",
            "balanced",
            "deep",
            "whitebox",
        ]
    ]



    docker_image_id: Optional[str]

    live_url: Optional[str]

    target_url: Optional[str]



    endpoints: Annotated[
        list[Endpoint],
        operator.add,
    ]

    api_endpoints: Annotated[
        list[APIEndpoint],
        operator.add,
    ]

    technologies: Annotated[
        list[Technology],
        operator.add,
    ]

    payloads: Annotated[
        list[Payload],
        operator.add,
    ]



    auth_token: Optional[str]

    auth_type: Optional[
        Literal[
            "none",
            "basic",
            "bearer",
            "oauth",
            "session",
        ]
    ]

    cookies: Optional[dict]

    headers: Optional[dict]

    jwt_data: Optional[dict]



    findings: Annotated[
        list[Finding],
        operator.add,
    ]

    verified_findings: Annotated[
        list[Finding],
        operator.add,
    ]



    completed_agents: Annotated[
        list[str],
        operator.add,
    ]

    running_agents: Annotated[
        list[str],
        operator.add,
    ]

    failed_agents: Annotated[
        list[str],
        operator.add,
    ]

    errors: Annotated[
        list[str],
        operator.add,
    ]



    scan_progress: int

    current_stage: Optional[str]

    current_agent: Optional[str]

    scan_start_time: Optional[str]

    scan_end_time: Optional[str]



    visited_urls: Annotated[
        list[str],
        operator.add,
    ]

    endpoint_cache: Optional[dict]

    payload_cache: Optional[dict]

    response_cache: Optional[dict]



    requests_sent: int

    vulnerabilities_found: int

    risk_score: float


    metadata: Optional[dict]

    logs: Annotated[
        list[str],
        operator.add,
    ]

    report: Optional[dict]