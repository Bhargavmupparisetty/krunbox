"""strawberry.tools.tech_fingerprint — Server banner, framework disclosure & CDN/WAF auditor."""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-runtime", "x-generator")


def run_tech_fingerprint(target: str, timeout: float = 12.0, requester=http_request) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()

    res = requester(url, timeout=timeout)
    hdrs = normalize_headers(res["headers"])
    body = res.get("body", "")

    detected: Dict[str, str] = {}
    findings: List[Finding] = []

    for h in DISCLOSURE_HEADERS:
        if h in hdrs and hdrs[h].strip():
            detected[h] = hdrs[h].strip()
            if re.search(r"\d+\.\d+", hdrs[h]):
                findings.append(
                    Finding(
                        severity="low",
                        tool="tech-fingerprint",
                        title=f"Version number disclosed in `{h}` header",
                        detail=f"`{h}: {hdrs[h]}` reveals exact software version.",
                        patch=f"Strip or generalize the `{h}` response header in your web server/framework config.",
                    )
                )

    if "x-powered-by" in detected:
        findings.append(
            Finding(
                severity="low",
                tool="tech-fingerprint",
                title=f"Framework disclosed via `X-Powered-By: {detected['x-powered-by']}`",
                detail="Revealing backend frameworks helps attackers target framework-specific CVEs.",
                patch="Disable `X-Powered-By` (e.g., `poweredByHeader: false` in `next.config.js` or `app.disable('x-powered-by')` in Express).",
            )
        )

    # Detect CDN/platform hints
    cdn_hints = []
    if "x-vercel-id" in hdrs or hdrs.get("server", "").lower() == "vercel":
        cdn_hints.append("Vercel Edge")
    if "cf-ray" in hdrs:
        cdn_hints.append("Cloudflare")
    if "x-amz-cf-id" in hdrs:
        cdn_hints.append("AWS CloudFront")
    if "x-served-by" in hdrs and "cache" in hdrs["x-served-by"].lower():
        cdn_hints.append("Fastly")

    gen = re.search(r"""<meta\b[^>]*name\s*=\s*['"]generator['"][^>]*content\s*=\s*['"]([^'"]+)['"]""", body, re.I)
    meta_generator = gen.group(1).strip() if gen else ""
    if meta_generator:
        findings.append(
            Finding(
                severity="low",
                tool="tech-fingerprint",
                title=f"HTML meta generator discloses `{meta_generator}`",
                detail="Generator meta tag exposes CMS/SSG name and version.",
                patch="Remove the `<meta name=\"generator\">` tag from production templates.",
            )
        )

    return {
        "tool": "strawberry.tech-fingerprint",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "disclosed_headers": detected,
        "cdn_platform": cdn_hints,
        "meta_generator": meta_generator,
        "findings": [f.to_dict() for f in findings],
    }


def render_tech_fingerprint_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY TECH FINGERPRINT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"CDN/Platform: {', '.join(report['cdn_platform']) or '(unknown)'} | Banners: {report['disclosed_headers'] or '(minimal)'}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ No verbose version/framework disclosure headers found.")
    return "\n".join(lines) + "\n"
