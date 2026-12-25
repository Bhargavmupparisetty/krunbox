"""strawberry.tools.rate_limit — Single-request rate-limit header & HTTP method hygiene auditor."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now

RATE_LIMIT_HEADERS = (
    "ratelimit-limit",
    "ratelimit-remaining",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "retry-after",
)


def run_rate_limit_audit(target: str, timeout: float = 12.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    # Strictly benign: 1 GET + 1 OPTIONS check (zero flooding or brute-force!)
    get_res = requester(url, method="GET", timeout=timeout)
    get_hdrs = normalize_headers(get_res["headers"])
    opt_res = requester(url, method="OPTIONS", timeout=timeout)
    opt_hdrs = normalize_headers(opt_res["headers"])

    findings: List[Finding] = []
    rl_found = {k: get_hdrs[k] for k in RATE_LIMIT_HEADERS if k in get_hdrs}
    allow_hdr = opt_hdrs.get("allow", "") or get_hdrs.get("allow", "")
    advertised_methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]

    if not rl_found:
        findings.append(
            Finding(
                severity="info",
                tool="rate-limit",
                title="No standard RateLimit response headers advertised",
                detail=f"{url} did not return `RateLimit-*` or `X-RateLimit-*` headers.",
                patch="Configure edge/API rate limiting (e.g., Vercel Firewall, Cloudflare, or Express rate-limit) on API/auth endpoints.",
            )
        )

    risky_methods = [m for m in advertised_methods if m in ("TRACE", "TRACK", "DELETE", "PUT")]
    if "TRACE" in risky_methods or "TRACK" in risky_methods:
        findings.append(
            Finding(
                severity="medium",
                tool="rate-limit",
                title="HTTP TRACE/TRACK method advertised in Allow header",
                detail=f"`OPTIONS {url}` advertised `{allow_hdr}`.",
                patch="Disable HTTP `TRACE` and `TRACK` methods at the web server / reverse proxy.",
            )
        )

    return {
        "tool": "strawberry.rate-limit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "rate_limit_headers": rl_found,
        "options_status": opt_res["status"],
        "advertised_methods": advertised_methods,
        "findings": [f.to_dict() for f in findings],
    }


def render_rate_limit_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY RATE-LIMIT & METHODS AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"RateLimit Headers: {len(report['rate_limit_headers'])} | OPTIONS Status: {report['options_status']} | Allow: {', '.join(report['advertised_methods']) or '(not advertised)'}",
    ]
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    return "\n".join(lines) + "\n"
