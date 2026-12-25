"""strawberry.tools.headers_cors — Deep HTTP security headers, CSP directives & CORS auditor."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now

REQUIRED_HEADERS = {
    "content-security-policy": (
        "high",
        "Add a strict `Content-Security-Policy` header (e.g. `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`).",
    ),
    "strict-transport-security": (
        "high",
        "Add `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
    ),
    "x-frame-options": (
        "medium",
        "Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) alongside CSP `frame-ancestors` to prevent clickjacking.",
    ),
    "x-content-type-options": (
        "medium",
        "Add `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing.",
    ),
    "referrer-policy": (
        "low",
        "Add `Referrer-Policy: strict-origin-when-cross-origin` to limit cross-origin URL leakage.",
    ),
    "permissions-policy": (
        "low",
        "Add `Permissions-Policy: camera=(), microphone=(), geolocation=()` to restrict unused browser APIs.",
    ),
}


def run_headers_cors_audit(target: str, timeout: float = 12.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    base_res = requester(url, timeout=timeout)
    hdrs = normalize_headers(base_res["headers"])
    findings: List[Finding] = []

    present: Dict[str, str] = {}
    missing: List[str] = []

    for hname, (sev, patch) in REQUIRED_HEADERS.items():
        val = hdrs.get(hname, "").strip()
        if val:
            present[hname] = val
        else:
            missing.append(hname)
            findings.append(
                Finding(
                    severity=sev,
                    tool="headers-cors",
                    title=f"Missing `{hname}` header",
                    detail=f"{url} did not return `{hname}`.",
                    patch=patch,
                )
            )

    # Analyze CSP directives if present
    csp = present.get("content-security-policy", "")
    if csp:
        lower_csp = csp.lower()
        if "'unsafe-inline'" in lower_csp or "'unsafe-eval'" in lower_csp:
            findings.append(
                Finding(
                    severity="medium",
                    tool="headers-cors",
                    title="Permissive CSP directives (`unsafe-inline` / `unsafe-eval`)",
                    detail=f"CSP allows unsafe script execution: {csp[:160]}",
                    patch="Replace `'unsafe-inline'`/`'unsafe-eval'` with nonces or SHA-256 hashes.",
                )
            )

    # Benign CORS origin reflection check using a synthetic untrusted origin
    probe_origin = "https://untrusted-origin.invalid"
    cors_res = requester(url, headers={"Origin": probe_origin}, timeout=timeout)
    cors_hdrs = normalize_headers(cors_res["headers"])
    acao = cors_hdrs.get("access-control-allow-origin", "")
    acac = cors_hdrs.get("access-control-allow-credentials", "").lower()

    if acao == probe_origin:
        sev = "critical" if acac == "true" else "high"
        findings.append(
            Finding(
                severity=sev,
                tool="headers-cors",
                title="CORS reflects arbitrary Origin header",
                detail=f"Server echoed `Access-Control-Allow-Origin: {acao}` (Allow-Credentials={acac or 'false'}).",
                patch="Validate `Origin` against an explicit allowlist of trusted origins; never reflect arbitrary origins.",
            )
        )
    elif acao == "*" and acac == "true":
        findings.append(
            Finding(
                severity="high",
                tool="headers-cors",
                title="Wildcard CORS combined with Allow-Credentials",
                detail="Server returned `Access-Control-Allow-Origin: *` with `Allow-Credentials: true`.",
                patch="Specify explicit allowed origins instead of `*` when credentials are enabled.",
            )
        )

    return {
        "tool": "strawberry.headers-cors",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "status": base_res["status"],
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "score": f"{len(present)}/{len(REQUIRED_HEADERS)}",
        "present_headers": present,
        "missing_headers": missing,
        "cors": {
            "probed_origin": probe_origin,
            "allow_origin": acao,
            "allow_credentials": acac,
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_headers_cors_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY HEADERS & CORS AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Security Headers Score: {report['score']} | CORS ACAO: {report['cors']['allow_origin'] or '(none)'}",
    ]
    if report["present_headers"]:
        lines.append("Present: " + ", ".join(report["present_headers"].keys()))
    if report["missing_headers"]:
        lines.append("Missing: " + ", ".join(report["missing_headers"]))
    if report["findings"]:
        lines.append("")
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    return "\n".join(lines) + "\n"
