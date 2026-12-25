"""strawberry.tools.osv_scan — Live CVE & Dependency Vulnerability Scanner via OSV.dev.

Parses pinned packages from workspace lockfiles/manifests (`package-lock.json`, `package.json`,
`Cargo.lock`, `requirements.txt`, `go.mod`) and queries Google's official OSV.dev batch API
(`https://api.osv.dev/v1/querybatch`) to report published CVEs/GHSAs and exact fixed versions.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from strawberry.tools.common import Finding, http_request, utc_now

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", ".next", "vendor"}


def _clean_npm_version(spec: str) -> Optional[str]:
    m = re.search(r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", str(spec))
    return m.group(1) if m else None


def discover_packages(workspace_dir: str) -> Tuple[List[Dict[str, str]], List[str]]:
    """Walk `workspace_dir` and extract unique (ecosystem, name, version, source) dependencies."""
    packages: List[Dict[str, str]] = []
    manifests: List[str] = []
    seen = set()

    def _add(eco: str, name: str, version: str, source: str) -> None:
        name = name.strip()
        version = version.strip()
        if not name or not version:
            return
        key = (eco, name, version)
        if key not in seen:
            seen.add(key)
            packages.append({"ecosystem": eco, "name": name, "version": version, "source": source})

    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        rel_root = os.path.relpath(root, workspace_dir)
        has_pkg_lock = "package-lock.json" in files

        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel_path = fname if rel_root == "." else os.path.join(rel_root, fname)

            if fname == "package-lock.json":
                manifests.append(rel_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        data = json.load(f)
                    # npm lockfile v2/v3
                    for pkg_path, meta in (data.get("packages") or {}).items():
                        if not pkg_path or not isinstance(meta, dict):
                            continue
                        ver = meta.get("version")
                        name = meta.get("name") or pkg_path.split("node_modules/")[-1]
                        if ver and name:
                            _add("npm", name, str(ver), rel_path)
                    # npm lockfile v1 fallback
                    for name, meta in (data.get("dependencies") or {}).items():
                        if isinstance(meta, dict) and meta.get("version"):
                            _add("npm", name, str(meta["version"]), rel_path)
                except Exception:
                    pass

            elif fname == "package.json" and not has_pkg_lock:
                manifests.append(rel_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        data = json.load(f)
                    deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
                    for name, spec in deps.items():
                        ver = _clean_npm_version(spec)
                        if ver:
                            _add("npm", name, ver, rel_path)
                except Exception:
                    pass

            elif fname == "Cargo.lock":
                manifests.append(rel_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        text = f.read()
                    for block in text.split("[[package]]")[1:]:
                        nm = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
                        vm = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
                        src = re.search(r'^source\s*=\s*"registry\+', block, re.M)
                        # Only check registry crates (skip local workspace crates)
                        if nm and vm and src:
                            _add("crates.io", nm.group(1), vm.group(1), rel_path)
                except Exception:
                    pass

            elif fname == "requirements.txt":
                manifests.append(rel_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        for line in f:
                            line = line.split("#", 1)[0].strip()
                            m = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)", line)
                            if m:
                                _add("PyPI", m.group(1), m.group(2), rel_path)
                except Exception:
                    pass

            elif fname == "go.mod":
                manifests.append(rel_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        for line in f:
                            line = line.split("//", 1)[0].strip()
                            m = re.match(r"^(?:require\s+)?([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)", line)
                            if m:
                                _add("Go", m.group(1), m.group(2), rel_path)
                except Exception:
                    pass

    return packages, manifests


def _classify_osv_severity(vuln: Dict[str, Any]) -> str:
    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if db_sev in ("critical", "high", "medium", "low"):
        return db_sev
    if db_sev == "moderate":
        return "medium"
    for s in vuln.get("severity") or []:
        score_str = str(s.get("score", ""))
        if "/AV:N/AC:L/" in score_str and ("/C:H/" in score_str or "/I:H/" in score_str):
            return "high"
    return "high"


def _extract_fixed_version(vuln: Dict[str, Any], pkg_name: str) -> Optional[str]:
    for aff in vuln.get("affected") or []:
        if (aff.get("package") or {}).get("name", "").lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    return str(ev["fixed"])
    return None


def run_osv_scan(
    workspace_dir: str = ".",
    max_detail_lookups: int = 25,
    timeout: float = 15.0,
    requester=http_request,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    packages, manifests = discover_packages(workspace_dir)
    findings: List[Finding] = []
    vulnerabilities: List[Dict[str, Any]] = []
    api_errors: List[str] = []

    if packages:
        # Query OSV.dev batch API in chunks of 100
        matched_pairs: List[Tuple[Dict[str, str], str]] = []
        for i in range(0, len(packages), 100):
            chunk = packages[i : i + 100]
            payload = {
                "queries": [
                    {
                        "version": p["version"],
                        "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                    }
                    for p in chunk
                ]
            }
            res = requester(
                OSV_BATCH_URL,
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps(payload).encode("utf-8"),
                timeout=timeout,
                max_bytes=2 * 1024 * 1024,
            )
            if not res["ok"] or not res["body"]:
                api_errors.append(res.get("error") or f"HTTP {res['status']}")
                continue
            try:
                data = json.loads(res["body"])
                results = data.get("results") or []
                for pkg, entry in zip(chunk, results):
                    for v in entry.get("vulns") or []:
                        vid = str(v.get("id", ""))
                        if vid:
                            matched_pairs.append((pkg, vid))
            except Exception as e:
                api_errors.append(str(e))

        # Fetch rich details for unique matched vulnerability IDs (capped for speed)
        vuln_cache: Dict[str, Dict[str, Any]] = {}
        unique_ids = list(dict.fromkeys(vid for _, vid in matched_pairs))
        for vid in unique_ids[:max_detail_lookups]:
            vres = requester(OSV_VULN_URL + vid, timeout=timeout, max_bytes=262144)
            if vres["ok"] and vres["body"]:
                try:
                    vuln_cache[vid] = json.loads(vres["body"])
                except Exception:
                    pass

        seen_findings = set()
        for pkg, vid in matched_pairs:
            fkey = (pkg["ecosystem"], pkg["name"], pkg["version"], vid)
            if fkey in seen_findings:
                continue
            seen_findings.add(fkey)

            detail = vuln_cache.get(vid, {})
            aliases = detail.get("aliases") or []
            cve_alias = next((a for a in aliases if str(a).startswith("CVE-")), None)
            sev = _classify_osv_severity(detail) if detail else "high"
            summary = str(detail.get("summary") or "Known vulnerability reported in OSV database.")
            fixed = _extract_fixed_version(detail, pkg["name"]) if detail else None

            patch_msg = (
                f"Upgrade `{pkg['name']}` ({pkg['ecosystem']}) from `{pkg['version']}` to `>= {fixed}` in `{pkg['source']}`."
                if fixed
                else f"Upgrade or replace vulnerable `{pkg['name']}@{pkg['version']}` ({pkg['ecosystem']}) in `{pkg['source']}`."
            )

            vuln_rec = {
                "id": vid,
                "cve": cve_alias,
                "severity": sev,
                "ecosystem": pkg["ecosystem"],
                "package": pkg["name"],
                "version": pkg["version"],
                "fixed_version": fixed,
                "source": pkg["source"],
                "summary": summary,
            }
            vulnerabilities.append(vuln_rec)
            id_label = f"{vid}/{cve_alias}" if cve_alias else vid
            findings.append(
                Finding(
                    severity=sev,
                    tool="osv-scan",
                    title=f"{pkg['name']}@{pkg['version']} ({pkg['ecosystem']}) — {id_label}",
                    detail=summary[:200],
                    patch=patch_msg,
                )
            )

    return {
        "tool": "strawberry.osv-scan",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": os.path.abspath(workspace_dir),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "manifests_scanned": manifests,
        "packages_scanned": len(packages),
        "vulnerabilities_found": len(vulnerabilities),
        "api_errors": api_errors,
        "vulnerabilities": vulnerabilities,
        "findings": [f.to_dict() for f in findings],
    }


def render_osv_scan_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY OSV CVE SCANNER — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Manifests: {', '.join(report['manifests_scanned']) or '(none)'} | Packages Queried: {report['packages_scanned']} | CVEs Found: {report['vulnerabilities_found']}",
    ]
    if report["api_errors"]:
        lines.append(f"  [WARN] OSV API errors: {'; '.join(report['api_errors'])}")
    if report["findings"]:
        lines.append("")
        for f in report["findings"][:20]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
            lines.append(f"         ↳ {f['patch']}")
    elif report["packages_scanned"] == 0:
        lines.append("  ○ No supported lockfiles/manifests found (package-lock.json, Cargo.lock, requirements.txt, go.mod).")
    else:
        lines.append("  ✓ Zero known OSV vulnerabilities across all scanned dependencies.")
    return "\n".join(lines) + "\n"
