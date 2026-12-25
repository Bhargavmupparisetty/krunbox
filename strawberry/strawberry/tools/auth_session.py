"""strawberry.tools.auth_session — Defensive cookie, cache-control, CSRF form & JWT hygiene auditor."""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any, Dict, List, Optional

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now


def inspect_jwt_hygiene(token: str) -> List[Finding]:
    """Passively decode a user-supplied JWT header/payload to flag configuration weaknesses."""
    findings: List[Finding] = []
    parts = token.strip().split(".")
    if len(parts) != 3:
        findings.append(
            Finding(
                severity="info",
                tool="auth-session",
                title="Invalid JWT format supplied",
                detail="Token does not have 3 dot-separated segments.",
                patch="Ensure JWTs follow RFC 7519 (`header.payload.signature`).",
            )
        )
        return findings

    def _b64(seg: str) -> Dict[str, Any]:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8", errors="replace"))

    try:
        header = _b64(parts[0])
        payload = _b64(parts[1])
    except Exception:
        return findings

    alg = str(header.get("alg", "")).lower()
    if alg in ("", "none"):
        findings.append(
            Finding(
                severity="critical",
                tool="auth-session",
                title="JWT uses `alg: none` (unsigned token)",
                detail="JWT header specifies unsigned algorithm.",
                patch="Reject `alg: none` on the server and pin an explicit strong algorithm (e.g. `ES256` or `RS256`).",
            )
        )
    if "exp" not in payload:
        findings.append(
            Finding(
                severity="high",
                tool="auth-session",
                title="JWT missing expiration (`exp`) claim",
                detail="Token has no `exp` claim and could remain valid indefinitely.",
                patch="Always issue short-lived JWTs with an `exp` claim and validate `exp` server-side.",
            )
        )
    return findings


def run_auth_session_audit(
    target: str, jwt_token: Optional[str] = None, timeout: float = 12.0, requester=http_request
) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    res = requester(url, timeout=timeout)
    hdrs = normalize_headers(res["headers"])
    findings: List[Finding] = []

    # 1. Inspect Set-Cookie flags
    cookies_checked = []
    for raw_cookie in res.get("set_cookies", []):
        parts = [p.strip() for p in raw_cookie.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "unknown"
        attrs_lower = {p.lower().split("=", 1)[0]: p for p in parts[1:]}
        has_httponly = "httponly" in attrs_lower
        has_secure = "secure" in attrs_lower
        samesite = attrs_lower.get("samesite", "").split("=", 1)[-1] if "samesite" in attrs_lower else ""
        cookies_checked.append(
            {"name": name, "httpOnly": has_httponly, "secure": has_secure, "sameSite": samesite or "unset"}
        )
        missing = []
        if not has_httponly:
            missing.append("HttpOnly")
        if not has_secure:
            missing.append("Secure")
        if not samesite or samesite.lower() == "none":
            missing.append("SameSite=Lax/Strict")
        if missing:
            findings.append(
                Finding(
                    severity="high" if not has_httponly or not has_secure else "medium",
                    tool="auth-session",
                    title=f"Cookie `{name}` missing security flags ({', '.join(missing)})",
                    detail=f"Set-Cookie on {url} lacks {', '.join(missing)}.",
                    patch="Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on all session/auth cookies.",
                )
            )

    # 2. Check state-changing POST forms for CSRF token inputs
    body = res.get("body", "")
    post_forms = re.findall(r"<form\b[^>]*method\s*=\s*['\"]?post['\"]?[^>]*>.*?</form>", body, re.I | re.S)
    forms_missing_csrf = 0
    for form in post_forms:
        if not re.search(r"(csrf|xsrf|_token|authenticity_token)", form, re.I):
            forms_missing_csrf += 1
    if forms_missing_csrf > 0:
        findings.append(
            Finding(
                severity="high",
                tool="auth-session",
                title=f"{forms_missing_csrf} POST form(s) without visible CSRF token field",
                detail=f"Detected {forms_missing_csrf} HTML POST form(s) lacking a CSRF token input.",
                patch="Include per-session anti-CSRF tokens in POST forms and enforce `SameSite=Lax/Strict` cookies.",
            )
        )

    # 3. Check Cache-Control on authenticated/cookie-bearing responses
    cache_ctrl = hdrs.get("cache-control", "")
    if cookies_checked and "no-store" not in cache_ctrl.lower():
        findings.append(
            Finding(
                severity="medium",
                tool="auth-session",
                title="Cookie-setting response missing `Cache-Control: no-store`",
                detail=f"Cache-Control is `{cache_ctrl or '(unset)'}` while Set-Cookie is present.",
                patch="Set `Cache-Control: no-store` on authenticated and session-establishing endpoints.",
            )
        )

    if jwt_token:
        findings.extend(inspect_jwt_hygiene(jwt_token))

    return {
        "tool": "strawberry.auth-session",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "cookies_checked": cookies_checked,
        "post_forms_found": len(post_forms),
        "cache_control": cache_ctrl,
        "findings": [f.to_dict() for f in findings],
    }


def render_auth_session_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY AUTH & SESSION AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Set-Cookie Headers: {len(report['cookies_checked'])} | POST Forms: {report['post_forms_found']} | Cache-Control: {report['cache_control'] or '(unset)'}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ No session/cookie/CSRF hygiene issues detected on target page.")
    return "\n".join(lines) + "\n"
