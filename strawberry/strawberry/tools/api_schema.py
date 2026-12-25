"""strawberry.tools.api_schema — OpenAPI/Swagger & GraphQL introspection exposure auditor."""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, utc_now

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs")
GRAPHQL_PATHS = ("/graphql", "/api/graphql")


def run_api_schema_audit(target: str, timeout: float = 10.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    parsed = urllib.parse.urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    t0 = time.monotonic()

    exposed_specs: List[str] = []
    graphql_introspection: List[str] = []
    findings: List[Finding] = []

    for path in SPEC_PATHS:
        res = requester(origin + path, timeout=timeout, max_bytes=32768)
        if res["status"] == 200 and ('"openapi"' in res["body"] or '"swagger"' in res["body"]):
            exposed_specs.append(path)
            findings.append(
                Finding(
                    severity="medium",
                    tool="graphql-openapi",
                    title=f"Public OpenAPI/Swagger schema exposed at `{path}`",
                    detail=f"`{origin}{path}` publicly serves an API schema document.",
                    patch="Gate Swagger/OpenAPI endpoints behind authentication or disable them in production builds.",
                )
            )

    introspection_body = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")
    for path in GRAPHQL_PATHS:
        res = requester(
            origin + path,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=introspection_body,
            timeout=timeout,
            max_bytes=16384,
        )
        if res["status"] == 200 and "__schema" in res["body"] and "queryType" in res["body"]:
            graphql_introspection.append(path)
            findings.append(
                Finding(
                    severity="medium",
                    tool="graphql-openapi",
                    title=f"GraphQL introspection enabled at `{path}`",
                    detail=f"`POST {origin}{path}` answered `__schema` introspection query.",
                    patch="Disable GraphQL introspection in production (e.g., `introspection: false` in Apollo Server).",
                )
            )

    return {
        "tool": "strawberry.graphql-openapi",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": origin,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "exposed_openapi_specs": exposed_specs,
        "graphql_introspection_enabled": graphql_introspection,
        "findings": [f.to_dict() for f in findings],
    }


def render_api_schema_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY API SCHEMA AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"OpenAPI Specs Exposed: {len(report['exposed_openapi_specs'])} | GraphQL Introspection: {len(report['graphql_introspection_enabled'])}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ No exposed OpenAPI specs or open GraphQL introspection endpoints detected.")
    return "\n".join(lines) + "\n"
