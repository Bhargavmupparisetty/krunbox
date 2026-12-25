"""strawberry.tools.secrets_scan — Client-side HTML/JS bundle secret & source-map exposure scanner."""

from __future__ import annotations

import re
import time
import urllib.parse
from typing import Any, Dict, List, Tuple

from strawberry.tools.common import Finding, extract_host_and_url, http_request, utc_now

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key ID", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Secret Key", "critical", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("GitHub Personal Access Token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("Google API Key", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Private Key PEM Block", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded Bearer/API Secret", "high", re.compile(r"""(?:api_secret|client_secret|db_password|private_key)\s*[:=]\s*['"][A-Za-z0-9_\-/+=]{12,}['"]""", re.I)),
]


def scan_text_for_secrets(source_label: str, text: str) -> List[Finding]:
    findings: List[Finding] = []
    for label, sev, pattern in SECRET_PATTERNS:
        m = pattern.search(text)
        if m:
            redacted = m.group(0)[:6] + "..." + m.group(0)[-3:]
            findings.append(
                Finding(
                    severity=sev,
                    tool="secrets-scan",
                    title=f"Potential {label} exposed in {source_label}",
                    detail=f"Matched pattern ({redacted}) inside public client asset `{source_label}`.",
                    patch="Rotate the exposed credential immediately and move secrets strictly to server-side environment variables.",
                )
            )
    return findings


def run_secrets_scan(target: str, max_scripts: int = 12, timeout: float = 12.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    res = requester(url, timeout=timeout)
    html = res.get("body", "")
    findings: List[Finding] = []
    findings.extend(scan_text_for_secrets(url, html))

    script_srcs = re.findall(r"""<script\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]""", html, re.I)
    scanned_assets = [url]
    source_maps_exposed = []

    for src in script_srcs[:max_scripts]:
        asset_url = urllib.parse.urljoin(res["final_url"], src)
        if urllib.parse.urlsplit(asset_url).hostname != host:
            continue
        asset_res = requester(asset_url, timeout=timeout)
        scanned_assets.append(asset_url)
        js = asset_res.get("body", "")
        findings.extend(scan_text_for_secrets(asset_url, js))
        if "//# sourceMappingURL=" in js:
            source_maps_exposed.append(asset_url)

    if source_maps_exposed:
        findings.append(
            Finding(
                severity="low",
                tool="secrets-scan",
                title=f"Production JS source maps referenced ({len(source_maps_exposed)} file(s))",
                detail="JS bundles contain `sourceMappingURL` directives which may expose original source code.",
                patch="Disable public `.map` deployment in production builds or upload source maps privately to your error tracker.",
            )
        )

    return {
        "tool": "strawberry.secrets-scan",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "assets_scanned": len(scanned_assets),
        "source_maps_referenced": source_maps_exposed,
        "findings": [f.to_dict() for f in findings],
    }


def render_secrets_scan_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY SECRETS SCANNER — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Assets Scanned: {report['assets_scanned']} | Source Maps Referenced: {len(report['source_maps_referenced'])} | Findings: {len(report['findings'])}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ Zero exposed secrets detected in public HTML/JS assets.")
    return "\n".join(lines) + "\n"
