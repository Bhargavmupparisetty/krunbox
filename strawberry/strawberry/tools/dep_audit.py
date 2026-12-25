"""strawberry.tools.dep_audit — Static dependency hygiene & frontend library version auditor."""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional

from strawberry.tools.common import Finding, extract_host_and_url, http_request, utc_now

KNOWN_LEGACY_JS = [
    (re.compile(r"jquery[-/.]?(1\.|2\.|3\.[0-4]\.)", re.I), "Legacy jQuery (< 3.5.0)", "high", "Upgrade jQuery to >= 3.7.1 to remediate known DOM XSS CVEs."),
    (re.compile(r"lodash[-/.]?([0-3]\.|4\.17\.(?:[0-9]|1[0-9]|20)\b)", re.I), "Legacy Lodash (< 4.17.21)", "high", "Upgrade Lodash to >= 4.17.21 to fix prototype pollution CVEs."),
    (re.compile(r"angular(?:\.min)?\.js|angularjs/1\.", re.I), "End-of-Life AngularJS 1.x", "high", "Migrate off EOL AngularJS 1.x."),
    (re.compile(r"bootstrap[-/.]?[23]\.", re.I), "Legacy Bootstrap 2.x/3.x", "medium", "Upgrade Bootstrap to 5.x for active security maintenance."),
]


def run_dep_audit(
    target: Optional[str] = None,
    workspace_dir: str = ".",
    timeout: float = 12.0,
    requester=http_request,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    findings: List[Finding] = []
    manifests_inspected: List[str] = []
    dependencies_counted = 0

    # 1. Inspect local workspace manifests if present
    pkg_json = os.path.join(workspace_dir, "package.json")
    if os.path.isfile(pkg_json):
        manifests_inspected.append("package.json")
        try:
            with open(pkg_json, encoding="utf-8") as f:
                data = json.load(f)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            dependencies_counted += len(deps)
            unpinned = [k for k, v in deps.items() if str(v).strip() in ("*", "latest", "")]
            if unpinned:
                findings.append(
                    Finding(
                        severity="medium",
                        tool="dep-audit",
                        title=f"Unpinned npm dependencies ({len(unpinned)})",
                        detail=f"Wildcard/latest versions in package.json: {', '.join(unpinned[:8])}",
                        patch="Pin explicit semver ranges and commit `package-lock.json` or `pnpm-lock.yaml`.",
                    )
                )
        except Exception:
            pass

    req_txt = os.path.join(workspace_dir, "requirements.txt")
    if os.path.isfile(req_txt):
        manifests_inspected.append("requirements.txt")
        with open(req_txt, encoding="utf-8") as f:
            raw_lines = f.read().splitlines()
        lines = [l.strip() for l in raw_lines if l.strip() and not l.strip().startswith("#")]
        dependencies_counted += len(lines)
        unpinned = [l for l in lines if "==" not in l]
        if unpinned:
            findings.append(
                Finding(
                    severity="low",
                    tool="dep-audit",
                    title=f"Unpinned Python requirements ({len(unpinned)}/{len(lines)})",
                    detail=f"Entries without `==`: {', '.join(unpinned[:6])}",
                    patch="Pin exact versions (`pkg==x.y.z`) and generate hashes for reproducible builds.",
                )
            )

    # 2. Inspect target webpage for external CDN scripts without Subresource Integrity (SRI) or legacy libs
    sri_missing = 0
    target_url = ""
    if target:
        _, target_url = extract_host_and_url(target)
        res = requester(target_url, timeout=timeout)
        html = res.get("body", "")
        for pat, name, sev, patch in KNOWN_LEGACY_JS:
            if pat.search(html):
                findings.append(
                    Finding(
                        severity=sev,
                        tool="dep-audit",
                        title=f"Detected {name} on {target_url}",
                        detail=f"Page references legacy frontend library matching `{name}`.",
                        patch=patch,
                    )
                )
        for tag in re.findall(r"<script\b[^>]+src\s*=\s*['\"]https?://[^'\"]+['\"][^>]*>", html, re.I):
            if "integrity=" not in tag.lower():
                sri_missing += 1
        if sri_missing > 0:
            findings.append(
                Finding(
                    severity="medium",
                    tool="dep-audit",
                    title=f"{sri_missing} external script(s) missing Subresource Integrity (SRI)",
                    detail=f"Third-party `<script src='https://...'>` tags on {target_url} lack `integrity=` attributes.",
                    patch="Add `integrity=\"sha384-...\" crossorigin=\"anonymous\"` to all third-party CDN scripts or self-host them.",
                )
            )

    return {
        "tool": "strawberry.dep-audit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target_url or workspace_dir,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "manifests_inspected": manifests_inspected,
        "dependencies_counted": dependencies_counted,
        "external_scripts_missing_sri": sri_missing,
        "findings": [f.to_dict() for f in findings],
    }


def render_dep_audit_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY DEPENDENCY AUDIT — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Manifests: {', '.join(report['manifests_inspected']) or '(none)'} | Deps: {report['dependencies_counted']} | Scripts missing SRI: {report['external_scripts_missing_sri']}",
    ]
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
    else:
        lines.append("  ✓ No vulnerable legacy JS libraries or unpinned manifest issues found.")
    return "\n".join(lines) + "\n"
