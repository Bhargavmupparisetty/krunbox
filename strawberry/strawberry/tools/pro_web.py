"""strawberry.tools.pro_web — Defensive wrappers for testssl.sh, Schemathesis, and OWASP ZAP Baseline.

All three execute strictly defensive configuration / contract / passive-DAST checks and emit
normalized `Finding` objects, JSON+Markdown reports, and live dashboard updates.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

from strawberry.tools.common import Finding, extract_host_and_url, sort_findings, utc_now
from strawberry.tools.pro_code import _default_runner, _missing_tool_report, _norm_sev


# ---------------------------------------------------------------------------
# 1. testssl.sh (Deep TLS Protocol, Cipher & Cert Chain Auditor)
# ---------------------------------------------------------------------------


def parse_testssl_json(raw_json: str) -> List[Dict[str, str]]:
    if not raw_json.strip():
        return []
    items = json.loads(raw_json)
    if not isinstance(items, list):
        return []
    findings: List[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        sev_raw = str(item.get("severity", "OK")).upper()
        if sev_raw in ("OK", "INFO"):
            continue
        sev = _norm_sev(sev_raw)
        cid = item.get("id", "tls")
        finding_text = str(item.get("finding", ""))
        findings.append(
            Finding(
                severity=sev,
                tool="testssl",
                title=f"[testssl:{cid}] {finding_text[:100]}",
                detail=f"Severity={sev_raw} | CVE={item.get('cve', '-')}",
                patch=f"Harden TLS/cipher configuration for `{cid}` (enforce TLS 1.2/1.3 AEAD ciphers & valid chain).",
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_testssl(
    target: str,
    timeout: float = 120.0,
    runner: Callable = _default_runner,
) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    if runner is _default_runner and not shutil.which("testssl.sh"):
        return _missing_tool_report("testssl", "testssl.sh", url)

    t0 = time.monotonic()
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        json_path = tf.name
    try:
        cmd = [
            "testssl.sh",
            "--quiet",
            "--color",
            "0",
            "--fast",
            "--protocols",
            "--server-defaults",
            "--headers",
            "--jsonfile-pretty",
            json_path,
        ]
        proxy = (
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
        )
        if proxy:
            p = urllib.parse.urlsplit(proxy)
            if p.hostname and p.port:
                cmd.extend(["--proxy", f"{p.hostname}:{p.port}"])
        cmd.append(f"{host}:443")

        rc, stdout, stderr = runner(cmd, timeout=timeout)
        raw = ""
        if os.path.isfile(json_path):
            with open(json_path, encoding="utf-8", errors="ignore") as f:
                raw = f.read()
        findings = []
        err = None
        try:
            findings = parse_testssl_json(raw) if raw.strip() else []
        except Exception as e:
            err = f"parse error: {e} (rc={rc})"
        return {
            "tool": "strawberry.testssl",
            "version": "0.1.0",
            "checked_at_utc": utc_now(),
            "target_url": url,
            "host": host,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "available": True,
            "exit_code": rc,
            "error": err,
            "findings": findings,
        }
    finally:
        try:
            os.remove(json_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 2. Schemathesis (OpenAPI / GraphQL API Contract Validator)
# ---------------------------------------------------------------------------


def parse_schemathesis_output(stdout: str, schema: str) -> List[Dict[str, str]]:
    findings: List[Finding] = []
    for line in stdout.splitlines():
        s = line.strip()
        if any(k in s for k in ("FAILED", "Server error", "Schema violation", "Response violates")):
            findings.append(
                Finding(
                    severity="high" if "Server error" in s or "500" in s else "medium",
                    tool="schemathesis",
                    title=f"API contract violation: {s[:100]}",
                    detail=f"Detected while validating `{schema}`.",
                    patch="Align API handler response status/schema and add strict server-side input validation.",
                )
            )
    return sort_findings([f.to_dict() for f in findings])


def run_schemathesis(
    schema: str,
    base_url: Optional[str] = None,
    max_examples: int = 5,
    timeout: float = 120.0,
    runner: Callable = _default_runner,
) -> Dict[str, Any]:
    if runner is _default_runner and not shutil.which("schemathesis"):
        return _missing_tool_report("schemathesis", "schemathesis", schema)

    t0 = time.monotonic()
    cmd = [
        "schemathesis",
        "run",
        schema,
        "--checks",
        "not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance",
        "--max-examples",
        str(max_examples),
        "--no-color",
    ]
    if base_url:
        cmd.extend(["--url", base_url])

    rc, stdout, stderr = runner(cmd, timeout=timeout)
    findings = parse_schemathesis_output(stdout + "\n" + stderr, schema)
    return {
        "tool": "strawberry.schemathesis",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": base_url or schema,
        "schema": schema,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "available": True,
        "exit_code": rc,
        "output_preview": (stdout or stderr)[:1200],
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. OWASP ZAP Passive Baseline (Headless Defensive DAST)
# ---------------------------------------------------------------------------


def parse_zap_xml(raw_xml: str) -> List[Dict[str, str]]:
    if not raw_xml.strip():
        return []
    root = ET.fromstring(raw_xml)
    findings: List[Finding] = []
    seen = set()
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "info"}

    for alert in root.findall(".//alertitem"):
        name = (alert.findtext("name") or alert.findtext("alert") or "ZAP Alert").strip()
        riskcode = (alert.findtext("riskcode") or "1").strip()
        sev = risk_map.get(riskcode, "low")
        desc = re.sub(r"<[^>]+>", " ", (alert.findtext("desc") or "")).strip()
        sol = re.sub(r"<[^>]+>", " ", (alert.findtext("solution") or "")).strip()
        if name in seen:
            continue
        seen.add(name)
        findings.append(
            Finding(
                severity=sev,
                tool="zap-baseline",
                title=f"[ZAP] {name}",
                detail=desc[:200],
                patch=sol[:220] or f"Follow OWASP ZAP remediation guidance for `{name}`.",
            )
        )
    return sort_findings([f.to_dict() for f in findings])


def run_zap_baseline(
    target: str,
    timeout: float = 180.0,
    runner: Callable = _default_runner,
) -> Dict[str, Any]:
    """Run OWASP ZAP strictly in passive/non-attack baseline inspection mode (`-quickurl` with
    active scanner disabled via config)."""
    _, url = extract_host_and_url(target)
    if runner is _default_runner and not shutil.which("zap.sh"):
        return _missing_tool_report("zap-baseline", "zap.sh", url)

    t0 = time.monotonic()
    zap_home = tempfile.mkdtemp(prefix="strawberry-zap-")
    xml_out = os.path.join(zap_home, "zap_report.xml")
    try:
        cmd = [
            "zap.sh",
            "-cmd",
            "-dir",
            zap_home,
            "-config",
            "scanner.attackOnStart=false",
            "-config",
            "spider.maxDuration=1",
            "-config",
            "spider.maxDepth=2",
            "-quickurl",
            url,
            "-quickout",
            xml_out,
        ]
        proxy = (
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
        )
        if proxy:
            p = urllib.parse.urlsplit(proxy)
            if p.hostname and p.port:
                cmd.extend(
                    [
                        "-config",
                        "network.connection.httpProxy.enabled=true",
                        "-config",
                        f"network.connection.httpProxy.host={p.hostname}",
                        "-config",
                        f"network.connection.httpProxy.port={p.port}",
                    ]
                )

        rc, stdout, stderr = runner(cmd, timeout=timeout)
        raw_xml = ""
        if os.path.isfile(xml_out):
            with open(xml_out, encoding="utf-8", errors="ignore") as f:
                raw_xml = f.read()
        findings = []
        err = None
        try:
            findings = parse_zap_xml(raw_xml) if raw_xml.strip() else []
        except Exception as e:
            err = f"ZAP XML parse error: {e} (rc={rc})"
        return {
            "tool": "strawberry.zap-baseline",
            "version": "0.1.0",
            "checked_at_utc": utc_now(),
            "target_url": url,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "available": True,
            "exit_code": rc,
            "error": err,
            "findings": findings,
        }
    finally:
        shutil.rmtree(zap_home, ignore_errors=True)
