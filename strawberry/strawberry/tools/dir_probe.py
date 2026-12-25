"""strawberry.tools.dir_probe — Defensive misconfiguration & sensitive-file exposure auditor."""

from __future__ import annotations

import time
import urllib.parse
from typing import Any, Dict, List, Tuple

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now

# Curated defensive check paths: (path, severity_if_exposed, kind, patch)
CHECK_PATHS: List[Tuple[str, str, str, str]] = [
    ("/.env", "critical", "secret_file", "Block dotfile access at your web server/CDN and rotate any exposed secrets."),
    ("/.git/HEAD", "critical", "git_repo", "Deny access to `/.git` in web server rules so repository metadata is never public."),
    ("/.git/config", "critical", "git_repo", "Deny access to `/.git` in web server rules."),
    ("/swagger.json", "medium", "api_docs", "Restrict OpenAPI/Swagger documentation to authenticated or internal networks in production."),
    ("/openapi.json", "medium", "api_docs", "Restrict OpenAPI/Swagger documentation in production if unintended."),
    ("/graphql", "info", "api_endpoint", "Ensure GraphQL introspection is disabled and auth is enforced in production."),
    ("/server-status", "high", "debug_status", "Disable Apache/Nginx status pages on public interfaces."),
    ("/debug", "high", "debug_status", "Disable debug endpoints before deploying to production."),
    ("/robots.txt", "info", "metadata", "Review `/robots.txt` to ensure no sensitive internal URLs are listed."),
    ("/sitemap.xml", "info", "metadata", "Verify `/sitemap.xml` only lists intended public pages."),
    ("/.well-known/security.txt", "info", "security_contact", "Publish `/.well-known/security.txt` (RFC 9116) so researchers can report issues responsibly."),
]


def _looks_like_real_exposure(path: str, status: int, headers: Dict[str, str], body: str) -> bool:
    if status != 200:
        return False
    ctype = normalize_headers(headers).get("content-type", "").lower()
    # Guard against SPA catch-all returning index.html with 200 OK for every unknown path
    is_html_fallback = "text/html" in ctype and ("<html" in body.lower() or "<!doctype html" in body.lower())
    if path == "/.git/HEAD":
        return "ref: refs/" in body
    if path == "/.git/config":
        return "[core]" in body
    if path == "/.env":
        return (not is_html_fallback) and ("=" in body) and len(body.strip()) > 0
    if path in ("/swagger.json", "/openapi.json"):
        return ("openapi" in body or "swagger" in body) and "{" in body
    if path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
        return not is_html_fallback and len(body.strip()) > 0
    return not is_html_fallback


def run_dir_probe(target: str, timeout: float = 10.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    parsed = urllib.parse.urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    t0 = time.monotonic()

    checked = []
    findings: List[Finding] = []
    has_security_txt = False

    for path, sev, kind, patch in CHECK_PATHS:
        full_url = origin + path
        res = requester(full_url, timeout=timeout, max_bytes=16384)
        exposed = _looks_like_real_exposure(path, res["status"], res["headers"], res["body"])
        checked.append({"path": path, "status": res["status"], "exposed": exposed, "kind": kind})

        if path == "/.well-known/security.txt":
            has_security_txt = exposed
            continue

        if exposed and sev in ("critical", "high", "medium"):
            findings.append(
                Finding(
                    severity=sev,
                    tool="dir-probe",
                    title=f"Exposed `{path}` ({kind})",
                    detail=f"`{full_url}` returned HTTP 200 with verifiable {kind} content.",
                    patch=patch,
                )
            )

    if not has_security_txt:
        findings.append(
            Finding(
                severity="low",
                tool="dir-probe",
                title="Missing `/.well-known/security.txt` (RFC 9116)",
                detail=f"{origin}/.well-known/security.txt was not found.",
                patch="Add `/.well-known/security.txt` with Contact and Expires fields for responsible disclosure.",
            )
        )

    return {
        "tool": "strawberry.dir-probe",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": origin,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "paths_checked": len(checked),
        "results": checked,
        "findings": [f.to_dict() for f in findings],
    }


def render_dir_probe_terminal(report: Dict[str, Any]) -> str:
    exposed = [r["path"] for r in report["results"] if r["exposed"]]
    lines = [
        f"STRAWBERRY EXPOSURE PROBE — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Checked: {report['paths_checked']} paths | Found: {', '.join(exposed) if exposed else '(none)'}",
    ]
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    return "\n".join(lines) + "\n"
