"""strawberry.tools.pro_code — Defensive wrappers for Trivy, Gitleaks, Semgrep, Checkov,
Syft+Grype (SBOM), Hadolint, and Ecosystem Linters (Bandit / cargo-audit / npm audit).

All tools are installed inside the `krunbox` `appsec-pro` snapshot and emit normalized
`Finding` objects, JSON+Markdown artifacts, and live dashboard updates.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from strawberry.tools.common import Finding, sort_findings, utc_now

SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", ".next"}


def _default_runner(cmd: List[str], cwd: Optional[str] = None, timeout: float = 120.0) -> Tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _norm_sev(raw: str) -> str:
    s = (raw or "medium").strip().lower()
    if s in ("critical", "crit"):
        return "critical"
    if s in ("high", "error"):
        return "high"
    if s in ("medium", "moderate", "warning", "warn"):
        return "medium"
    if s in ("low", "style"):
        return "low"
    return "info"


def _missing_tool_report(tool: str, binary: str, target: str) -> Dict[str, Any]:
    finding = Finding(
        severity="info",
        tool=tool,
        title=f"`{binary}` is not installed in this VM snapshot",
        detail=f"Binary `{binary}` was not found in PATH.",
        patch="Launch krunbox with `--snapshot appsec-pro` where the full defensive AppSec suite is pre-installed.",
    )
    return {
        "tool": f"strawberry.{tool}",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "elapsed_ms": 0,
        "available": False,
        "findings": [finding.to_dict()],
    }


# ---------------------------------------------------------------------------
# 1. Trivy (SCA + IaC Misconfiguration + Secrets)
# ---------------------------------------------------------------------------


def parse_trivy_json(raw_json: str) -> List[Dict[str, str]]:
    findings: List[Finding] = []
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    for res in data.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "VULN")
            pkg = v.get("PkgName", "pkg")
            ver = v.get("InstalledVersion", "")
            fixed = v.get("FixedVersion", "")
            findings.append(
                Finding(
                    severity=_norm_sev(v.get("Severity", "medium")),
                    tool="trivy",
                    title=f"{vid} in {pkg}@{ver} ({target})",
                    detail=str(v.get("Title") or v.get("Description") or "")[:180],
                    patch=f"Upgrade `{pkg}` to `>= {fixed}`." if fixed else f"Review advisory `{vid}` and update or replace `{pkg}`.",
                )
            )
        for m in res.get("Misconfigurations") or []:
            if str(m.get("Status", "FAIL")).upper() == "PASS":
                continue
            findings.append(
                Finding(
                    severity=_norm_sev(m.get("Severity", "medium")),
                    tool="trivy",
                    title=f"[{m.get('ID', 'MISCFG')}] {m.get('Title', 'Misconfiguration')} ({target})",
                    detail=str(m.get("Message") or m.get("Description") or "")[:180],
                    patch=str(m.get("Resolution") or "Harden configuration according to Trivy policy."),
                )
            )
        for s in res.get("Secrets") or []:
            findings.append(
                Finding(
                    severity=_norm_sev(s.get("Severity", "critical")),
                    tool="trivy",
                    title=f"Secret ({s.get('RuleID', 'secret')}) in {target}:{s.get('StartLine', 0)}",
                    detail=str(s.get("Title") or "Potential hardcoded credential detected."),
                    patch="Revoke/rotate the exposed secret immediately and move it to environment variables or a secret manager.",
                )
            )
    return sort_findings([f.to_dict() for f in findings])


def run_trivy(workspace_dir: str = ".", timeout: float = 180.0, runner: Callable = _default_runner) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and not shutil.which("trivy"):
        return _missing_tool_report("trivy", "trivy", target)
    t0 = time.monotonic()
    cmd = ["trivy", "fs", "--format", "json", "--scanners", "vuln,misconfig,secret", "--quiet"]
    if os.path.isdir("/root/.cache/trivy/db"):
        cmd.append("--skip-db-update")
    cmd.append(target)
    rc, stdout, stderr = runner(cmd, timeout=timeout)
    findings = []
    err = None
    try:
        findings = parse_trivy_json(stdout)
    except Exception as e:
        err = f"parse error: {e} (rc={rc}, stderr={stderr[:200]})"
    return {
        "tool": "strawberry.trivy",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "exit_code": rc,
        "error": err,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 2. Gitleaks (Full Git History & Directory Secret Scanner)
# ---------------------------------------------------------------------------


def parse_gitleaks_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    items = json.loads(raw_json)
    if not isinstance(items, list):
        return []
    findings: List[Finding] = []
    for item in items:
        rule = item.get("RuleID", "secret")
        file_p = item.get("File", "?")
        line = item.get("StartLine", 0)
        commit = str(item.get("Commit", ""))[:8]
        loc = f"{file_p}:{line}" + (f" @{commit}" if commit else "")
        findings.append(
            Finding(
                severity="critical",
                tool="gitleaks",
                title=f"Leaked `{rule}` in {loc}",
                detail=str(item.get("Description") or f"Gitleaks rule `{rule}` matched."),
                patch="Revoke the credential immediately, scrub it from git history (`git filter-repo`), and load via secret store.",
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_gitleaks(workspace_dir: str = ".", timeout: float = 120.0, runner: Callable = _default_runner) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and not shutil.which("gitleaks"):
        return _missing_tool_report("gitleaks", "gitleaks", target)
    t0 = time.monotonic()
    has_git = os.path.isdir(os.path.join(target, ".git"))
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        rep_path = tf.name
    try:
        mode = "git" if has_git else "dir"
        cmd = ["gitleaks", mode, target, "--report-format", "json", "--report-path", rep_path, "--no-banner"]
        rc, stdout, stderr = runner(cmd, timeout=timeout)
        raw = ""
        if os.path.isfile(rep_path):
            with open(rep_path, encoding="utf-8", errors="ignore") as f:
                raw = f.read()
        if not raw and stdout.strip().startswith("["):
            raw = stdout
        findings = parse_gitleaks_json(raw) if raw.strip() else []
        return {
            "tool": "strawberry.gitleaks",
            "version": "0.1.0",
            "checked_at_utc": utc_now(),
            "target_url": target,
            "mode": mode,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "available": True,
            "exit_code": rc,
            "findings": findings,
        }
    finally:
        try:
            os.remove(rep_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 3. Semgrep (AST-Based Multi-Language SAST)
# ---------------------------------------------------------------------------


def parse_semgrep_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: List[Finding] = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        check_id = r.get("check_id", "semgrep-rule")
        path = r.get("path", "?")
        line = (r.get("start") or {}).get("line", 0)
        msg = str(extra.get("message") or check_id)
        sev = _norm_sev(extra.get("severity", "warning"))
        fix = extra.get("fix")
        patch = f"Apply suggested fix: `{str(fix)[:120]}`" if fix else f"Refactor `{path}:{line}` to remediate `{check_id}`."
        findings.append(
            Finding(
                severity=sev,
                tool="semgrep",
                title=f"[{check_id}] {path}:{line}",
                detail=msg[:200],
                patch=patch,
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_semgrep(
    workspace_dir: str = ".",
    config: str = "p/owasp-top-ten",
    timeout: float = 180.0,
    runner: Callable = _default_runner,
) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and not shutil.which("semgrep"):
        return _missing_tool_report("semgrep", "semgrep", target)
    t0 = time.monotonic()
    cmd = ["semgrep", "scan", "--config", config, "--json", "--quiet", "--metrics=off", target]
    rc, stdout, stderr = runner(cmd, timeout=timeout)
    findings = []
    err = None
    try:
        findings = parse_semgrep_json(stdout)
    except Exception as e:
        err = f"parse error: {e} (rc={rc}, stderr={stderr[:200]})"
    return {
        "tool": "strawberry.semgrep",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "config": config,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "exit_code": rc,
        "error": err,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 4. Checkov (IaC & CI/CD Security Auditor)
# ---------------------------------------------------------------------------


def parse_checkov_json(raw_json: str) -> Tuple[int, List[Dict[str, str]]]:
    if not raw_json.strip():
        return 0, []
    data = json.loads(raw_json)
    blocks = data if isinstance(data, list) else [data]
    passed = 0
    findings: List[Finding] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        summary = block.get("summary") or {}
        passed += int(summary.get("passed", 0))
        results = block.get("results") or {}
        for fc in results.get("failed_checks") or []:
            cid = fc.get("check_id", "CKV")
            cname = fc.get("check_name", "IaC policy violation")
            f_path = fc.get("file_path", "?")
            sev = _norm_sev(fc.get("severity") or "medium")
            guideline = fc.get("guideline") or "Update IaC template to satisfy CIS/Checkov least-privilege control."
            findings.append(
                Finding(
                    severity=sev,
                    tool="checkov",
                    title=f"[{cid}] {cname} ({f_path})",
                    detail=f"Resource `{fc.get('resource', '-')}` failed policy `{cid}`.",
                    patch=str(guideline),
                )
            )
    return passed, sort_findings([f.to_dict() for f in findings])


def run_checkov(workspace_dir: str = ".", timeout: float = 180.0, runner: Callable = _default_runner) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and not shutil.which("checkov"):
        return _missing_tool_report("checkov", "checkov", target)
    t0 = time.monotonic()
    cmd = ["checkov", "-d", target, "-o", "json", "--quiet", "--compact", "--soft-fail"]
    rc, stdout, stderr = runner(cmd, timeout=timeout)
    passed = 0
    findings: List[Dict[str, str]] = []
    err = None
    try:
        passed, findings = parse_checkov_json(stdout)
    except Exception as e:
        err = f"parse error: {e} (rc={rc}, stderr={stderr[:200]})"
    return {
        "tool": "strawberry.checkov",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "passed_checks": passed,
        "error": err,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 5. Syft + Grype (CycloneDX SBOM Generator + CVE Matcher)
# ---------------------------------------------------------------------------


def parse_grype_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: List[Finding] = []
    seen = set()
    for m in data.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        vid = vuln.get("id", "CVE")
        pkg = art.get("name", "pkg")
        ver = art.get("version", "")
        key = (vid, pkg, ver)
        if key in seen:
            continue
        seen.add(key)
        fix_versions = (vuln.get("fix") or {}).get("versions") or []
        patch = (
            f"Upgrade `{pkg}` ({ver}) to `>= {fix_versions[0]}`."
            if fix_versions
            else f"Review advisory `{vid}` and update or replace `{pkg}@{ver}`."
        )
        findings.append(
            Finding(
                severity=_norm_sev(vuln.get("severity", "medium")),
                tool="sbom",
                title=f"{vid} in {pkg}@{ver}",
                detail=str(vuln.get("description") or f"Matched via Grype against CycloneDX SBOM.")[:180],
                patch=patch,
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_sbom_and_grype(
    workspace_dir: str = ".",
    out_dir: str = "strawberry_audit",
    timeout: float = 180.0,
    runner: Callable = _default_runner,
) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and (not shutil.which("syft") or not shutil.which("grype")):
        return _missing_tool_report("sbom", "syft/grype", target)
    os.makedirs(out_dir, exist_ok=True)
    sbom_path = os.path.join(out_dir, "sbom.cdx.json")
    t0 = time.monotonic()

    rc1, _, err1 = runner(["syft", f"dir:{target}", "-o", f"cyclonedx-json={sbom_path}", "-q"], timeout=timeout)
    components = 0
    if os.path.isfile(sbom_path):
        try:
            with open(sbom_path, encoding="utf-8") as f:
                components = len((json.load(f)).get("components") or [])
        except Exception:
            pass

    use_trivy_sbom = (
        runner is _default_runner
        and not os.path.isdir("/root/.cache/grype/db")
        and os.path.isdir("/root/.cache/trivy/db")
        and shutil.which("trivy")
    )
    findings = []
    err = None
    if use_trivy_sbom:
        rc2, stdout2, err2 = runner(
            ["trivy", "sbom", "--format", "json", "--skip-db-update", "--quiet", sbom_path],
            timeout=timeout,
        )
        try:
            findings = parse_trivy_json(stdout2)
            for f in findings:
                f["tool"] = "sbom"
        except Exception as e:
            err = f"trivy sbom parse error: {e} (rc1={rc1}, rc2={rc2}, err={err1 or err2})"
    else:
        grype_cmd = ["grype", f"sbom:{sbom_path}", "-o", "json", "-q"]
        if os.path.isdir("/root/.cache/grype/db"):
            grype_cmd = ["env", "GRYPE_DB_AUTO_UPDATE=false"] + grype_cmd
        rc2, stdout2, err2 = runner(grype_cmd, timeout=timeout)
        try:
            findings = parse_grype_json(stdout2)
        except Exception as e:
            err = f"grype parse error: {e} (rc1={rc1}, rc2={rc2}, err={err1 or err2})"

    return {
        "tool": "strawberry.sbom",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "sbom_file": sbom_path,
        "components_cataloged": components,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "error": err,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 6. Hadolint (Dockerfile Security Linter)
# ---------------------------------------------------------------------------


def parse_hadolint_json(raw_json: str, rel_file: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    items = json.loads(raw_json)
    if not isinstance(items, list):
        return []
    findings: List[Finding] = []
    for item in items:
        code = item.get("code", "DL")
        line = item.get("line", 0)
        level = item.get("level", "warning")
        msg = item.get("message", "")
        findings.append(
            Finding(
                severity=_norm_sev(level),
                tool="hadolint",
                title=f"[{code}] {rel_file}:{line} — {msg[:100]}",
                detail=msg,
                patch=f"Update `{rel_file}` line {line} to resolve Hadolint rule `{code}`.",
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_hadolint(workspace_dir: str = ".", timeout: float = 60.0, runner: Callable = _default_runner) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    if runner is _default_runner and not shutil.which("hadolint"):
        return _missing_tool_report("hadolint", "hadolint", target)
    t0 = time.monotonic()

    dockerfiles: List[str] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(files):
            if fname == "Dockerfile" or fname.startswith("Dockerfile.") or fname.endswith(".Dockerfile"):
                dockerfiles.append(os.path.join(root, fname))

    all_findings: List[Dict[str, str]] = []
    for df in dockerfiles:
        rel = os.path.relpath(df, target)
        _, stdout, _ = runner(["hadolint", "-f", "json", df], timeout=timeout)
        try:
            all_findings.extend(parse_hadolint_json(stdout, rel))
        except Exception:
            pass

    return {
        "tool": "strawberry.hadolint",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "dockerfiles_scanned": [os.path.relpath(d, target) for d in dockerfiles],
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "findings": sort_findings(all_findings),
    }


# ---------------------------------------------------------------------------
# 7. Ecosystem-Native Auditors (Bandit + cargo-audit + npm audit)
# ---------------------------------------------------------------------------


def parse_bandit_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: List[Finding] = []
    for r in data.get("results") or []:
        tid = r.get("test_id", "B000")
        fname = r.get("filename", "?")
        line = r.get("line_number", 0)
        findings.append(
            Finding(
                severity=_norm_sev(r.get("issue_severity", "medium")),
                tool="eco-audit",
                title=f"[bandit:{tid}] {r.get('issue_text', '')[:90]} ({fname}:{line})",
                detail=f"Confidence: {r.get('issue_confidence', '?')} | {r.get('more_info', '')}",
                patch=f"Harden `{fname}:{line}` per Bandit `{tid}` guidance.",
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def parse_cargo_audit_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: List[Finding] = []
    for item in ((data.get("vulnerabilities") or {}).get("list")) or []:
        adv = item.get("advisory") or {}
        pkg = item.get("package") or {}
        aid = adv.get("id", "RUSTSEC")
        patched = ((item.get("versions") or {}).get("patched")) or []
        findings.append(
            Finding(
                severity="high",
                tool="eco-audit",
                title=f"[cargo-audit:{aid}] {pkg.get('name', 'crate')}@{pkg.get('version', '')}",
                detail=str(adv.get("title") or "")[:180],
                patch=f"Upgrade crate to `{patched[0]}` via `cargo update`." if patched else f"Replace or audit `{pkg.get('name')}` ({aid}).",
            )
        )
    for kind, warn_list in (data.get("warnings") or {}).items():
        if not isinstance(warn_list, list):
            continue
        for w in warn_list:
            adv = w.get("advisory") or {}
            pkg = w.get("package") or {}
            findings.append(
                Finding(
                    severity="low",
                    tool="eco-audit",
                    title=f"[cargo-audit:{kind}] {pkg.get('name', 'crate')}@{pkg.get('version', '')} ({adv.get('id', kind)})",
                    detail=str(adv.get("title") or f"Crate warning: {kind}")[:180],
                    patch=f"Consider migrating off `{pkg.get('name')}` or updating parent dependency.",
                )
            )
    return sort_findings([f.to_dict() for f in findings])


def parse_npm_audit_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: List[Finding] = []
    for name, info in (data.get("vulnerabilities") or {}).items():
        if not isinstance(info, dict):
            continue
        fix = info.get("fixAvailable")
        patch = "Run `npm audit fix` to upgrade to a patched release." if fix else f"Review advisory and replace `{name}`."
        findings.append(
            Finding(
                severity=_norm_sev(info.get("severity", "medium")),
                tool="eco-audit",
                title=f"[npm-audit] Vulnerable package `{name}` ({info.get('range', '*')})",
                detail=f"Severity={info.get('severity')} | Direct={info.get('isDirect', False)}",
                patch=patch,
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_eco_audit(workspace_dir: str = ".", timeout: float = 120.0, runner: Callable = _default_runner) -> Dict[str, Any]:
    target = os.path.abspath(workspace_dir)
    t0 = time.monotonic()
    ran: List[str] = []
    findings: List[Dict[str, str]] = []

    has_py = False
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if any(f.endswith(".py") for f in files):
            has_py = True
            break

    if has_py and (runner is not _default_runner or shutil.which("bandit")):
        ran.append("bandit")
        _, out, _ = runner(["bandit", "-r", target, "-f", "json", "-q", "-x", ",".join(SKIP_DIRS)], timeout=timeout)
        try:
            findings.extend(parse_bandit_json(out))
        except Exception:
            pass

    cargo_lock = os.path.join(target, "Cargo.lock")
    if os.path.isfile(cargo_lock) and (runner is not _default_runner or shutil.which("cargo-audit")):
        ran.append("cargo-audit")
        _, out, _ = runner(["cargo-audit", "audit", "--json", "-f", cargo_lock], timeout=timeout)
        try:
            findings.extend(parse_cargo_audit_json(out))
        except Exception:
            pass

    pkg_lock = os.path.join(target, "package-lock.json")
    if os.path.isfile(pkg_lock) and (runner is not _default_runner or shutil.which("npm")):
        ran.append("npm-audit")
        _, out, _ = runner(["npm", "audit", "--json"], cwd=target, timeout=timeout)
        try:
            findings.extend(parse_npm_audit_json(out))
        except Exception:
            pass

    return {
        "tool": "strawberry.eco-audit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": target,
        "ecosystems_run": ran,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "findings": sort_findings(findings),
    }


def render_pro_tool_terminal(title: str, report: Dict[str, Any], extra_line: str = "") -> str:
    lines = [f"STRAWBERRY {title.upper()} — {report['target_url']} ({report['elapsed_ms']}ms)"]
    if extra_line:
        lines.append(extra_line)
    if report.get("error"):
        lines.append(f"  [WARN] {report['error']}")
    if report["findings"]:
        for f in report["findings"][:20]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']}")
            lines.append(f"         ↳ {f['patch']}")
    else:
        lines.append("  ✓ Zero security issues reported.")
    return "\n".join(lines) + "\n"
