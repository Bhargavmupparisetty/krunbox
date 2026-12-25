"""strawberry.tools.nslookup — DNS lookup & domain security record auditor."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from strawberry.tools.common import Finding, doh_query, extract_host_and_url, utc_now

DEFAULT_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]

DANGLING_PROVIDERS = (
    "github.io",
    "herokuapp.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "cloudfront.net",
    "pantheonsite.io",
    "fastly.net",
    "surge.sh",
)


def run_nslookup(target: str, record_types: List[str] | None = None, resolver=doh_query) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    types = [t.upper() for t in (record_types or DEFAULT_RECORD_TYPES)]
    t0 = time.monotonic()

    records: Dict[str, List[Dict[str, Any]]] = {}
    dnssec_validated = False

    for rtype in types:
        res = resolver(host, rtype)
        records[rtype] = res.get("answers", [])
        if res.get("ad"):
            dnssec_validated = True

    # Also query _dmarc.<host> for email spoofing posture
    dmarc_res = resolver(f"_dmarc.{host}", "TXT")
    dmarc_records = dmarc_res.get("answers", [])
    records["DMARC"] = dmarc_records

    findings: List[Finding] = []

    # 1. Check CAA record
    if not records.get("CAA"):
        findings.append(
            Finding(
                severity="low",
                tool="nslookup",
                title="Missing CAA DNS record",
                detail=f"No CAA record found for {host}; any public CA could issue certificates.",
                patch=f"Add a CAA record restricting certificate issuance (e.g., `0 issue \"letsencrypt.org\"`).",
            )
        )

    # 2. Check SPF & DMARC if MX exists (or root domain)
    txt_values = [r["data"] for r in records.get("TXT", [])]
    has_spf = any("v=spf1" in v.lower() for v in txt_values)
    has_dmarc = any("v=dmarc1" in r["data"].lower() for r in dmarc_records)
    if records.get("MX") and not has_spf:
        findings.append(
            Finding(
                severity="medium",
                tool="nslookup",
                title="Missing SPF record on mail-enabled domain",
                detail=f"{host} publishes MX records without an SPF TXT policy.",
                patch="Publish a TXT record such as `v=spf1 include:_spf.yourprovider.com -all`.",
            )
        )
    if records.get("MX") and not has_dmarc:
        findings.append(
            Finding(
                severity="medium",
                tool="nslookup",
                title="Missing DMARC policy",
                detail=f"_dmarc.{host} has no `v=DMARC1` TXT record.",
                patch="Publish `_dmarc` TXT record: `v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain`.",
            )
        )

    # 3. Check CNAME targets for dangling-record takeover risk
    for cname in records.get("CNAME", []):
        cname_target = cname["data"].rstrip(".").lower()
        if any(cname_target.endswith(prov) for prov in DANGLING_PROVIDERS):
            target_a = resolver(cname_target, "A")
            if target_a.get("status_code") == 3 or not target_a.get("answers"):
                findings.append(
                    Finding(
                        severity="high",
                        tool="nslookup",
                        title="Potential dangling CNAME (subdomain takeover risk)",
                        detail=f"{host} CNAME points to `{cname_target}` which returned NXDOMAIN/no A record.",
                        patch=f"Remove the stale CNAME `{cname_target}` from DNS or reclaim the backing cloud service.",
                    )
                )

    # 4. Check DNSSEC
    if not dnssec_validated:
        findings.append(
            Finding(
                severity="info",
                tool="nslookup",
                title="DNSSEC not validated",
                detail=f"Resolver did not set AD (Authenticated Data) flag for {host}.",
                patch="Enable DNSSEC at your DNS registrar/provider if supported.",
            )
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    a_count = len(records.get("A", []))
    aaaa_count = len(records.get("AAAA", []))
    cname_count = len(records.get("CNAME", []))
    ns_count = len(records.get("NS", []))

    return {
        "tool": "strawberry.nslookup",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": elapsed_ms,
        "dnssec_validated": dnssec_validated,
        "summary": {
            "a_records": a_count,
            "aaaa_records": aaaa_count,
            "cname_records": cname_count,
            "mx_records": len(records.get("MX", [])),
            "ns_records": ns_count,
            "txt_records": len(records.get("TXT", [])),
            "caa_records": len(records.get("CAA", [])),
            "has_spf": has_spf,
            "has_dmarc": has_dmarc,
            "findings_count": len(findings),
        },
        "records": records,
        "findings": [f.to_dict() for f in findings],
    }


def render_nslookup_terminal(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"STRAWBERRY NSLOOKUP — {report['host']} ({report['elapsed_ms']}ms)",
        f"Records: A={s['a_records']} AAAA={s['aaaa_records']} CNAME={s['cname_records']} NS={s['ns_records']} MX={s['mx_records']} TXT={s['txt_records']} CAA={s['caa_records']} | DNSSEC={'YES' if report['dnssec_validated'] else 'NO'}",
        "",
    ]
    for rtype, rows in report["records"].items():
        if not rows:
            continue
        lines.append(f"  {rtype}:")
        for r in rows[:10]:
            lines.append(f"    • {r['data']}  (TTL {r['ttl']}s)")
    if report["findings"]:
        lines.append("")
        lines.append("DNS Security Findings:")
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']} — {f['detail']}")
    return "\n".join(lines) + "\n"


def render_nslookup_markdown(report: Dict[str, Any]) -> str:
    out = [
        f"# Strawberry DNS Lookup (`nslookup`): `{report['host']}`",
        "",
        f"- **Checked At (UTC):** {report['checked_at_utc']}",
        f"- **DNSSEC Validated:** `{report['dnssec_validated']}`",
        "",
        "## DNS Records",
        "",
        "| Type | TTL | Value |",
        "| :--- | :---: | :--- |",
    ]
    for rtype, rows in report["records"].items():
        for r in rows:
            val = r["data"].replace("|", "\\|")
            out.append(f"| `{rtype}` | {r['ttl']}s | `{val}` |")
    out.extend(["", "## Findings & Patch Recommendations", ""])
    for f in report["findings"]:
        out.append(f"- **[{f['severity'].upper()}] {f['title']}** — {f['detail']}  \n  *Patch:* {f['patch']}")
    return "\n".join(out) + "\n"
