"""strawberry.tools.lazy_loader — On-demand lazy downloader/loader for defensive AppSec tools.

Keeps `krunbox` fast and lightweight by booting on the minimal ~125 MiB Alpine rootfs and
installing ONLY the specific defensive tool binaries required by the active `state_graph.json`.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from strawberry.tools.common import utc_now

# Curated registry of strictly defensive AppSec, QA, Performance, and DevSecOps tools.
# Each entry lists the binaries it checks and the minimal Alpine installation shell snippet.
DEFENSIVE_TOOL_REGISTRY: Dict[str, Dict[str, Any]] = {
    "hadolint": {
        "binaries": ["hadolint"],
        "description": "Hadolint Dockerfile security linter (~6 MiB static binary)",
        "install_cmd": (
            "curl -fsSL https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64 "
            "-o /usr/local/bin/hadolint && chmod 0755 /usr/local/bin/hadolint"
        ),
    },
    "gitleaks": {
        "binaries": ["gitleaks"],
        "description": "Gitleaks Git history & directory secret scanner (~5 MiB static binary)",
        "install_cmd": (
            "mkdir -p /tmp/lazy-gl && "
            "curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz "
            "-o /tmp/lazy-gl/gl.tgz && tar --no-same-owner -xzf /tmp/lazy-gl/gl.tgz -C /tmp/lazy-gl gitleaks && "
            "install -m 0755 /tmp/lazy-gl/gitleaks /usr/local/bin/gitleaks && rm -rf /tmp/lazy-gl"
        ),
    },
    "trivy": {
        "binaries": ["trivy"],
        "description": "Trivy SCA, IaC & secret scanner (static Go binary)",
        "install_cmd": (
            "mkdir -p /tmp/lazy-trivy && "
            "curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz "
            "-o /tmp/lazy-trivy/t.tgz && tar --no-same-owner -xzf /tmp/lazy-trivy/t.tgz -C /tmp/lazy-trivy trivy && "
            "install -m 0755 /tmp/lazy-trivy/trivy /usr/local/bin/trivy && rm -rf /tmp/lazy-trivy"
        ),
    },
    "sbom": {
        "binaries": ["syft", "grype"],
        "description": "Syft CycloneDX SBOM generator + Grype CVE matcher (Alpine apk)",
        "install_cmd": "apk add --no-cache syft grype",
    },
    "eco-audit": {
        "binaries": ["bandit", "cargo-audit"],
        "description": "Bandit (Python) + cargo-audit (Rust) ecosystem security linters",
        "install_cmd": (
            "apk add --no-cache cargo-audit py3-pip py3-virtualenv && "
            "([ -d /opt/appsec-venv ] || python3 -m venv /opt/appsec-venv) && "
            "/opt/appsec-venv/bin/pip install --no-cache-dir bandit && "
            "ln -sf /opt/appsec-venv/bin/bandit /usr/local/bin/bandit"
        ),
    },
    "checkov": {
        "binaries": ["checkov"],
        "description": "Checkov IaC & CI/CD policy auditor",
        "install_cmd": (
            "apk add --no-cache py3-pip py3-virtualenv && "
            "([ -d /opt/appsec-venv ] || python3 -m venv /opt/appsec-venv) && "
            "/opt/appsec-venv/bin/pip install --no-cache-dir checkov && "
            "ln -sf /opt/appsec-venv/bin/checkov /usr/local/bin/checkov"
        ),
    },
    "semgrep": {
        "binaries": ["semgrep"],
        "description": "Semgrep AST-based OWASP Top 10 SAST engine",
        "install_cmd": (
            "apk add --no-cache gcompat py3-pip py3-virtualenv && "
            "([ -d /opt/appsec-venv ] || python3 -m venv /opt/appsec-venv) && "
            "/opt/appsec-venv/bin/pip install --no-cache-dir semgrep && "
            "ln -sf /opt/appsec-venv/bin/semgrep /usr/local/bin/semgrep"
        ),
    },
    "schemathesis": {
        "binaries": ["schemathesis"],
        "description": "Schemathesis OpenAPI/GraphQL API contract validator",
        "install_cmd": (
            "apk add --no-cache py3-pip py3-virtualenv && "
            "([ -d /opt/appsec-venv ] || python3 -m venv /opt/appsec-venv) && "
            "/opt/appsec-venv/bin/pip install --no-cache-dir schemathesis && "
            "ln -sf /opt/appsec-venv/bin/schemathesis /usr/local/bin/schemathesis"
        ),
    },
    "testssl": {
        "binaries": ["testssl.sh"],
        "description": "testssl.sh deep TLS protocol & cipher suite auditor",
        "install_cmd": (
            "apk add --no-cache openssl procps bind-tools coreutils && "
            "mkdir -p /tmp/lazy-tssl /opt/testssl.sh && "
            "curl -fsSL https://github.com/drwetter/testssl.sh/archive/refs/heads/3.2.tar.gz -o /tmp/lazy-tssl/t.tgz && "
            "tar --no-same-owner -xzf /tmp/lazy-tssl/t.tgz --strip-components=1 -C /opt/testssl.sh && "
            "ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && rm -rf /tmp/lazy-tssl"
        ),
    },
    "cdp": {
        "binaries": ["chromium"],
        "description": "Headless Chromium for Chrome DevTools Protocol inspection",
        "install_cmd": "apk add --no-cache chromium nss freetype harfbuzz ca-certificates ttf-freefont",
    },
    "perf": {
        "binaries": ["chromium"],
        "description": "Headless Chromium for Core Web Vitals & performance auditing",
        "install_cmd": "apk add --no-cache chromium nss freetype harfbuzz ca-certificates ttf-freefont",
    },
    "zap-baseline": {
        "binaries": ["zap.sh"],
        "description": "OWASP ZAP 2.17.1 Core headless passive baseline scanner",
        "install_cmd": (
            "apk add --no-cache openjdk17-jre-headless unzip && "
            "mkdir -p /tmp/lazy-zap /opt/zap && "
            "curl -fsSL https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Core.zip "
            "-o /tmp/lazy-zap/zap.zip && unzip -qo /tmp/lazy-zap/zap.zip -d /tmp/lazy-zap/u && "
            "cp -a /tmp/lazy-zap/u/ZAP_*/* /opt/zap/ && chmod +x /opt/zap/zap.sh && "
            "ln -sf /opt/zap/zap.sh /usr/local/bin/zap.sh && rm -rf /tmp/lazy-zap"
        ),
    },
}


def _default_shell_runner(shell_cmd: str, timeout: float = 240.0) -> Tuple[int, str, str]:
    proc = subprocess.run(
        ["sh", "-c", shell_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


BUILTIN_PURE_PYTHON_TOOLS = {
    "crawl",
    "nslookup",
    "tls-audit",
    "headers-cors",
    "auth-session",
    "input-audit",
    "secrets-scan",
    "dir-probe",
    "dep-audit",
    "osv-scan",
    "sast",
    "rate-limit",
    "graphql-openapi",
    "tech-fingerprint",
    "port-audit",
    "report",
}


def required_binaries_for_tool(tool_name: str) -> List[str]:
    entry = DEFENSIVE_TOOL_REGISTRY.get(tool_name)
    return list(entry["binaries"]) if entry else []


def is_tool_installed(tool_name: str, which_fn: Callable[[str], Optional[str]] = shutil.which) -> bool:
    if tool_name in BUILTIN_PURE_PYTHON_TOOLS:
        return True
    bins = required_binaries_for_tool(tool_name)
    if not bins:
        return False
    return all(which_fn(b) is not None for b in bins)


def ensure_tool_installed(
    tool_name: str,
    timeout: float = 240.0,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    shell_runner: Callable[[str, float], Tuple[int, str, str]] = _default_shell_runner,
) -> Dict[str, Any]:
    """Ensure `tool_name`'s required defensive binary is present, lazily installing it if absent."""
    if is_tool_installed(tool_name, which_fn=which_fn):
        return {
            "tool": tool_name,
            "already_installed": True,
            "installed": True,
            "elapsed_ms": 0,
            "error": None,
        }

    spec = DEFENSIVE_TOOL_REGISTRY.get(tool_name)
    if not spec:
        return {
            "tool": tool_name,
            "already_installed": False,
            "installed": False,
            "elapsed_ms": 0,
            "error": f"Tool `{tool_name}` is not in the approved defensive lazy-load registry.",
        }

    t0 = time.monotonic()
    rc, stdout, stderr = shell_runner(spec["install_cmd"], timeout)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ok = rc == 0 and (shell_runner is not _default_shell_runner or is_tool_installed(tool_name, which_fn=which_fn))
    return {
        "tool": tool_name,
        "already_installed": False,
        "installed": ok,
        "elapsed_ms": elapsed_ms,
        "checked_at_utc": utc_now(),
        "error": None if ok else (stderr[-300:] or stdout[-300:] or f"install exited with code {rc}"),
    }


def list_lazy_tool_status(which_fn: Callable[[str], Optional[str]] = shutil.which) -> List[Dict[str, Any]]:
    rows = []
    for name, spec in sorted(DEFENSIVE_TOOL_REGISTRY.items()):
        rows.append(
            {
                "tool": name,
                "binaries": spec["binaries"],
                "installed": is_tool_installed(name, which_fn=which_fn),
                "description": spec["description"],
            }
        )
    return rows
