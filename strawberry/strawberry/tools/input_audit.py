"""strawberry.tools.input_audit — Benign input-surface, form validation & canary reflection auditor.

Performs purely defensive checks: audits HTML form/input validation attributes and tests
whether a harmless alphanumeric canary string is reflected in query parameters without
emitting any offensive exploit payloads.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now


class FormInputInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict[str, Any]] = []
        self._cur: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {
                "action": amap.get("action", ""),
                "method": amap.get("method", "GET").upper(),
                "inputs": [],
            }
            self.forms.append(self._cur)
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            self._cur["inputs"].append(
                {
                    "tag": tag,
                    "type": amap.get("type", "text").lower(),
                    "name": amap.get("name", ""),
                    "maxlength": amap.get("maxlength", ""),
                    "autocomplete": amap.get("autocomplete", ""),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._cur = None


def run_input_audit(target: str, timeout: float = 12.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    base = requester(url, timeout=timeout)
    parser = FormInputInspector()
    parser.feed(base.get("body", ""))
    findings: List[Finding] = []

    unbounded_inputs = 0
    for form in parser.forms:
        if form["action"].lower().startswith("http://"):
            findings.append(
                Finding(
                    severity="high",
                    tool="input-audit",
                    title="Form submits over cleartext HTTP",
                    detail=f"Form action `{form['action']}` uses insecure `http://`.",
                    patch="Change the form `action` to an `https://` or relative URL.",
                )
            )
        for inp in form["inputs"]:
            if inp["type"] in ("text", "search", "email", "url") and not inp["maxlength"]:
                unbounded_inputs += 1
            if inp["type"] == "password" and inp["autocomplete"].lower() not in ("off", "new-password", "current-password"):
                findings.append(
                    Finding(
                        severity="low",
                        tool="input-audit",
                        title="Password input lacks explicit autocomplete attribute",
                        detail=f"Password field `{inp['name'] or '(unnamed)'}` has unset autocomplete.",
                        patch="Set `autocomplete=\"current-password\"` or `\"new-password\"` appropriately.",
                    )
                )

    if unbounded_inputs > 0:
        findings.append(
            Finding(
                severity="info",
                tool="input-audit",
                title=f"{unbounded_inputs} text input(s) without client-side maxlength",
                detail="Unbounded form inputs rely solely on server-side length validation.",
                patch="Enforce strict length & schema validation server-side and add `maxlength` on UI fields.",
            )
        )

    # Benign alphanumeric canary reflection check (strictly non-malicious)
    canary = "stbrrycanary7391"
    sep = "&" if "?" in url else "?"
    probe_url = f"{url}{sep}q={urllib.parse.quote(canary)}"
    probe_res = requester(probe_url, timeout=timeout)
    reflected = canary in probe_res.get("body", "")
    hdrs = normalize_headers(probe_res["headers"])
    if reflected and "content-security-policy" not in hdrs:
        findings.append(
            Finding(
                severity="medium",
                tool="input-audit",
                title="Query parameter reflected without CSP protection",
                detail=f"Benign canary parameter `?q={canary}` appeared in HTML response without a CSP header.",
                patch="Contextually HTML-encode all reflected parameters and deploy a strict `Content-Security-Policy`.",
            )
        )

    # Check for verbose server stack traces / debug markers in error responses
    err_body = probe_res.get("body", "")
    if re.search(r"(Traceback \(most recent call last\)|SQLSTATE\[|SyntaxError:|NullPointerException)", err_body):
        findings.append(
            Finding(
                severity="high",
                tool="input-audit",
                title="Verbose stack trace or backend error exposed",
                detail=f"Response from {probe_url} contains backend exception/traceback text.",
                patch="Disable debug error pages in production and return generic JSON/HTML error messages.",
            )
        )

    return {
        "tool": "strawberry.input-audit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "forms_found": len(parser.forms),
        "canary_reflected": reflected,
        "findings": [f.to_dict() for f in findings],
    }


def render_input_audit_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY INPUT & VALIDATION AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"HTML Forms: {report['forms_found']} | Benign Canary Reflected: {report['canary_reflected']}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ No form/input reflection issues detected.")
    return "\n".join(lines) + "\n"
