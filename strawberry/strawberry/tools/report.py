"""strawberry.tools.report — Severity-ranked AppSec remediation report & patch snippet generator."""

from __future__ import annotations

import glob
import json
import os
from typing import Any, Dict, List

from strawberry.tools.common import sort_findings, utc_now


def aggregate_reports(report_dir: str) -> Dict[str, Any]:
    """Load all `strawberry` tool JSON reports in `report_dir` and rank all findings."""
    all_findings: List[Dict[str, str]] = []
    tools_loaded: List[str] = []
    target_url = ""

    for path in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
        if os.path.basename(path) in ("security_report.json", "report.json"):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        tool_name = str(data.get("tool", os.path.basename(path)))
        tools_loaded.append(tool_name)
        if not target_url and data.get("target_url"):
            target_url = str(data["target_url"])
        for f in data.get("findings") or []:
            if isinstance(f, dict) and "title" in f:
                all_findings.append(f)

    # Deduplicate identical (tool, title) findings
    seen = set()
    deduped = []
    for f in sort_findings(all_findings):
        key = (f.get("tool", ""), f.get("title", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in deduped:
        sev = f.get("severity", "info").lower()
        if sev in counts:
            counts[sev] += 1

    return {
        "tool": "strawberry.report",
        "version": "0.1.0",
        "generated_at_utc": utc_now(),
        "target_url": target_url,
        "tools_aggregated": tools_loaded,
        "severity_counts": counts,
        "total_findings": len(deduped),
        "findings": deduped,
    }


def render_security_report_markdown(report: Dict[str, Any]) -> str:
    c = report["severity_counts"]
    out = [
        f"# Strawberry Security & Patch Report: `{report['target_url'] or 'Application'}`",
        "",
        f"- **Generated (UTC):** {report['generated_at_utc']}",
        f"- **Tools Aggregated:** `{len(report['tools_aggregated'])}` ({', '.join(report['tools_aggregated'])})",
        f"- **Scoreboard:** Critical=`{c['critical']}` | High=`{c['high']}` | Medium=`{c['medium']}` | Low=`{c['low']}` | Info=`{c['info']}`",
        "",
        "## Prioritized Remediation Queue",
        "",
        "| Severity | Tool | Finding | Recommended Patch |",
        "| :---: | :--- | :--- | :--- |",
    ]
    for f in report["findings"]:
        title = f["title"].replace("|", "\\|")
        patch = f["patch"].replace("|", "\\|")
        out.append(f"| **{f['severity'].upper()}** | `{f['tool']}` | {title} | {patch} |")

    # Add ready-to-apply Vercel/Nginx security headers patch snippet if header findings exist
    if any(f.get("tool") == "headers-cors" for f in report["findings"]):
        out.extend(
            [
                "",
                "## Copy-Paste Security Headers Patch (`vercel.json`)",
                "",
                "```json",
                json.dumps(
                    {
                        "headers": [
                            {
                                "source": "/(.*)",
                                "headers": [
                                    {
                                        "key": "Content-Security-Policy",
                                        "value": "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
                                    },
                                    {"key": "X-Frame-Options", "value": "DENY"},
                                    {"key": "X-Content-Type-Options", "value": "nosniff"},
                                    {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
                                    {"key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()"},
                                ],
                            }
                        ]
                    },
                    indent=2,
                ),
                "```",
            ]
        )

    out.append("")
    return "\n".join(out)


def render_security_report_terminal(report: Dict[str, Any]) -> str:
    c = report["severity_counts"]
    lines = [
        f"STRAWBERRY CONSOLIDATED SECURITY REPORT — {report['target_url'] or '(workspace)'}",
        f"Tools: {len(report['tools_aggregated'])} | CRITICAL={c['critical']}  HIGH={c['high']}  MEDIUM={c['medium']}  LOW={c['low']}  INFO={c['info']}",
        "",
    ]
    for f in report["findings"][:15]:
        lines.append(f"  [{f['severity'].upper():<8}] ({f['tool']}) {f['title']}")
        lines.append(f"             ↳ Patch: {f['patch']}")
    return "\n".join(lines) + "\n"
