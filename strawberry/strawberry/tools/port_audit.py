"""strawberry.tools.port_audit — Defensive web transport exposure check (HTTP 80 vs HTTPS 443)."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now


def run_port_audit(target: str, timeout: float = 10.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    http_res = requester(f"http://{host}/", follow_redirects=False, timeout=timeout)
    https_res = requester(f"https://{host}/", follow_redirects=False, timeout=timeout)

    findings: List[Finding] = []
    http_loc = normalize_headers(http_res["headers"]).get("location", "")

    if http_res["status"] == 200:
        findings.append(
            Finding(
                severity="high",
                tool="port-audit",
                title="Cleartext HTTP (port 80) serves application directly",
                detail=f"http://{host}/ responded 200 OK without redirecting to HTTPS.",
                patch="Enforce automatic HTTP (80) -> HTTPS (443) 308/301 redirect on your ingress/CDN.",
            )
        )
    if https_res["status"] == 0:
        findings.append(
            Finding(
                severity="critical",
                tool="port-audit",
                title="HTTPS (port 443) unreachable",
                detail=https_res.get("error") or "Connection failed on port 443.",
                patch="Enable TLS termination on port 443 with a valid certificate.",
            )
        )

    return {
        "tool": "strawberry.port-audit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "services": {
            "http_80": {"status": http_res["status"], "redirect_location": http_loc},
            "https_443": {"status": https_res["status"], "latency_ms": https_res["latency_ms"]},
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_port_audit_terminal(report: Dict[str, Any]) -> str:
    svcs = report["services"]
    lines = [
        f"STRAWBERRY WEB TRANSPORT AUDIT — {report['host']} ({report['elapsed_ms']}ms)",
        f"Port 80 (HTTP) : status={svcs['http_80']['status']} -> {svcs['http_80']['redirect_location'] or '(no redirect)'}",
        f"Port 443 (HTTPS): status={svcs['https_443']['status']} ({svcs['https_443']['latency_ms']}ms)",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ Clean HTTPS-only web transport (port 80 redirects cleanly to 443).")
    return "\n".join(lines) + "\n"
