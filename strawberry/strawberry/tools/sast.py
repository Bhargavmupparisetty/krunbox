"""strawberry.tools.sast — Multi-language Static Application Security Testing (SAST) scanner.

Scans source code across Python, JavaScript/TypeScript, Rust, Go, Shell, and HTML for
high-signal security anti-patterns (code injection sinks, shell injection, unsafe deserialization,
XSS DOM sinks, disabled TLS verification, hardcoded credentials) with exact file:line locations
and concrete remediation patterns.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Set

from strawberry.tools.common import Finding, utc_now

SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    "vendor",
    "strawberry_audit",
}

MAX_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class SastRule:
    rule_id: str
    severity: str
    extensions: Set[str]
    pattern: re.Pattern[str]
    title: str
    patch: str


RULES: List[SastRule] = [
    # Python
    SastRule(
        "PY-001",
        "high",
        {".py"},
        re.compile(r"\b(?:eval|exec)\s*\("),
        "Dynamic code execution (`eval`/`exec`)",
        "Avoid `eval()`/`exec()`; use `ast.literal_eval()` for data or explicit dispatch tables.",
    ),
    SastRule(
        "PY-002",
        "high",
        {".py"},
        re.compile(r"\bsubprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
        "Subprocess invocation with `shell=True`",
        "Pass an argument list with `shell=False` to prevent OS command injection.",
    ),
    SastRule(
        "PY-003",
        "critical",
        {".py"},
        re.compile(r"\bpickle\.loads?\s*\("),
        "Unsafe deserialization via `pickle`",
        "Never unpickle untrusted data; use JSON or a schema-validated format instead.",
    ),
    SastRule(
        "PY-004",
        "high",
        {".py"},
        re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "Unsafe `yaml.load()` without `SafeLoader`",
        "Use `yaml.safe_load()` instead of `yaml.load()`.",
    ),
    SastRule(
        "PY-005",
        "high",
        {".py"},
        re.compile(r"\bverify\s*=\s*False\b"),
        "TLS certificate verification disabled (`verify=False`)",
        "Remove `verify=False` so HTTPS connections validate server certificates.",
    ),
    SastRule(
        "PY-006",
        "high",
        {".py"},
        re.compile(r"""\.execute\s*\(\s*(?:f['"]|['"][^'"]*%\s|['"][^'"]*['"]\s*\+)"""),
        "Potential SQL string interpolation inside `.execute()`",
        "Use parameterized queries (`cursor.execute('SELECT ... WHERE id = ?', (val,))`).",
    ),
    # JavaScript / TypeScript / HTML
    SastRule(
        "JS-001",
        "high",
        {".js", ".jsx", ".mjs", ".ts", ".tsx"},
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        "Dynamic JS code execution (`eval` / `new Function`)",
        "Remove `eval()` / `new Function()`; parse structured data with `JSON.parse()`.",
    ),
    SastRule(
        "JS-002",
        "high",
        {".js", ".jsx", ".mjs", ".ts", ".tsx"},
        re.compile(r"\bdangerouslySetInnerHTML\b"),
        "React `dangerouslySetInnerHTML` XSS sink",
        "Sanitize HTML with DOMPurify before rendering or render plain text/JSX nodes.",
    ),
    SastRule(
        "JS-003",
        "medium",
        {".js", ".jsx", ".mjs", ".ts", ".tsx", ".html"},
        re.compile(r"\.(?:innerHTML|outerHTML)\s*="),
        "Direct DOM `innerHTML`/`outerHTML` assignment",
        "Use `.textContent` or sanitize untrusted HTML with DOMPurify to prevent DOM XSS.",
    ),
    SastRule(
        "JS-004",
        "high",
        {".js", ".jsx", ".mjs", ".ts", ".tsx"},
        re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
        "TLS certificate verification disabled (`rejectUnauthorized: false`)",
        "Remove `rejectUnauthorized: false` in production TLS/HTTPS clients.",
    ),
    SastRule(
        "JS-005",
        "high",
        {".js", ".mjs", ".ts"},
        re.compile(r"\bchild_process\b[^\n]*\bexec\s*\(\s*`"),
        "Shell command template literal in `child_process.exec`",
        "Use `execFile()` or `spawn()` with an explicit argument array instead of interpolated shell strings.",
    ),
    # Rust
    SastRule(
        "RS-001",
        "high",
        {".rs"},
        re.compile(r"\bdanger_accept_invalid_certs\s*\(\s*true\s*\)"),
        "TLS certificate verification disabled in Rust HTTP client",
        "Remove `.danger_accept_invalid_certs(true)` to enforce certificate verification.",
    ),
    # Go
    SastRule(
        "GO-001",
        "high",
        {".go"},
        re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        "TLS certificate verification disabled (`InsecureSkipVerify: true`)",
        "Set `InsecureSkipVerify: false` (default) in `tls.Config`.",
    ),
    # Universal hardcoded secrets
    SastRule(
        "SEC-001",
        "critical",
        {".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go", ".sh", ".html", ".env"},
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Hardcoded AWS Access Key ID in source code",
        "Revoke the AWS key immediately and load credentials from environment/IAM roles.",
    ),
    SastRule(
        "SEC-002",
        "critical",
        {".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go", ".sh", ".html"},
        re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"),
        "Hardcoded Stripe Live Secret Key in source code",
        "Rotate the Stripe key immediately and inject it via server-side secrets manager.",
    ),
    SastRule(
        "SEC-003",
        "critical",
        {".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go", ".sh", ".html"},
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Embedded Private Key PEM block in source code",
        "Remove private keys from version control, rotate the keypair, and store keys in a vault.",
    ),
]


def _is_comment_line(ext: str, stripped: str) -> bool:
    if ext in (".py", ".sh") and stripped.startswith("#"):
        return True
    if ext in (".js", ".jsx", ".mjs", ".ts", ".tsx", ".rs", ".go") and (
        stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    ):
        return True
    return False


def _looks_like_regex_definition(line: str) -> bool:
    return "re.compile(" in line or "Regex::new(" in line


def _is_pure_string_literal_line(stripped: str) -> bool:
    """Skip standalone documentation/help string lines for code-sink rules (never skipped for SEC-*)."""
    s = stripped.rstrip(",").strip()
    return (
        len(s) >= 2
        and ((s[0] == '"' and s[-1] == '"' and s.count('"') == 2) or (s[0] == "'" and s[-1] == "'" and s.count("'") == 2))
    )


def run_sast_scan(workspace_dir: str = ".", max_findings: int = 100) -> Dict[str, Any]:
    t0 = time.monotonic()
    supported_exts: Set[str] = set()
    for r in RULES:
        supported_exts.update(r.extensions)

    files_scanned = 0
    lines_scanned = 0
    matches: List[Dict[str, Any]] = []
    findings: List[Finding] = []

    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(files):
            ext = os.path.splitext(fname)[1].lower()
            if ext not in supported_exts:
                continue
            fpath = os.path.join(root, fname)
            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
                with open(fpath, encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue

            files_scanned += 1
            rel_path = os.path.relpath(fpath, workspace_dir)
            applicable_rules = [r for r in RULES if ext in r.extensions]

            for lineno, line in enumerate(content.splitlines(), start=1):
                lines_scanned += 1
                stripped = line.strip()
                if not stripped or "strawberry-ignore" in line or _is_comment_line(ext, stripped):
                    continue
                if _looks_like_regex_definition(line):
                    continue
                for rule in applicable_rules:
                    if not rule.rule_id.startswith("SEC-") and _is_pure_string_literal_line(stripped):
                        continue
                    if rule.pattern.search(line):
                        snippet = stripped[:120]
                        matches.append(
                            {
                                "rule_id": rule.rule_id,
                                "severity": rule.severity,
                                "file": rel_path,
                                "line": lineno,
                                "title": rule.title,
                                "snippet": snippet,
                                "patch": rule.patch,
                            }
                        )
                        findings.append(
                            Finding(
                                severity=rule.severity,
                                tool="sast",
                                title=f"[{rule.rule_id}] {rule.title} ({rel_path}:{lineno})",
                                detail=f"Code: `{snippet}`",
                                patch=rule.patch,
                            )
                        )
                        if len(matches) >= max_findings:
                            break
                if len(matches) >= max_findings:
                    break
            if len(matches) >= max_findings:
                break
        if len(matches) >= max_findings:
            break

    return {
        "tool": "strawberry.sast",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": os.path.abspath(workspace_dir),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "files_scanned": files_scanned,
        "lines_scanned": lines_scanned,
        "matches_found": len(matches),
        "matches": matches,
        "findings": [f.to_dict() for f in findings],
    }


def render_sast_terminal(report: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY SAST CODE SCANNER — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Scanned: {report['files_scanned']} file(s) ({report['lines_scanned']} lines) | Issues: {report['matches_found']}",
    ]
    if report["matches"]:
        lines.append("")
        for m in report["matches"][:20]:
            lines.append(f"  [{m['severity'].upper()}] {m['rule_id']} {m['file']}:{m['line']} — {m['title']}")
            lines.append(f"         ↳ {m['snippet']}")
    else:
        lines.append("  ✓ Zero high-signal SAST security anti-patterns detected.")
    return "\n".join(lines) + "\n"
