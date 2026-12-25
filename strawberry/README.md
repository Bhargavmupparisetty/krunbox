# `strawberry` — Agent OS AppSec & DevTools Toolbox inside `krunbox`

`strawberry` is a modular, pure-Python defensive security auditing and browser DevTools suite pre-installed inside the `krunbox` microVM (`/usr/local/bin/strawberry`). Every command outputs human-readable terminal summaries, saves structured `.json` + `.md` reports inside `/workspace`, and emits live progress updates to the separate read-only `krunbox dashboard` sub-terminal.

## Installed Commands (28 Tools + Full `audit` Runner)

| Command | Category | What It Audits / Produces |
| :--- | :--- | :--- |
| `strawberry crawl <url>` | Discovery | BFS crawler, internal/external link graph, `sitemap.json`, `sitemap.md`, `sitemap.xml` |
| `strawberry cdp <url>` | Browser DevTools | Headless Chromium CDP inspector: network waterfall, cookies, localStorage, console, security headers, perf, screenshots |
| `strawberry nslookup <target>` | DNS Security | `A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/_dmarc` lookup, SPF/DMARC/CAA, DNSSEC & dangling-CNAME check |
| `strawberry tls-audit <target>` | Transport Security | Live TLS protocol/cipher/cert expiry days, HTTP→HTTPS redirect, and HSTS check |
| `strawberry headers-cors <target>` | HTTP Hardening | CSP, HSTS, XFO, XCTO, Referrer-Policy, Permissions-Policy & benign Origin CORS reflection audit |
| `strawberry auth-session <target>` | Session & Auth | `Set-Cookie` flags (`HttpOnly`/`Secure`/`SameSite`), POST form CSRF fields, `Cache-Control: no-store`, passive `--jwt` check |
| `strawberry input-audit <target>` | Input Hygiene | HTML form/input validation check, benign alphanumeric canary reflection check, verbose error leakage check |
| `strawberry secrets-scan <target>` | Client Assets | Scans HTML & same-origin JS bundles for accidentally exposed API keys/tokens and `sourceMappingURL` |
| `strawberry dir-probe <target>` | Misconfiguration | Checks `/.env`, `/.git/HEAD`, `/.git/config`, `/swagger.json`, `/debug`, `/.well-known/security.txt` (SPA-safe) |
| `strawberry dep-audit [target]` | Supply Chain | Inspects workspace `package.json`/`requirements.txt` pinning, legacy frontend JS libs, and missing script SRI |
| `strawberry rate-limit <target>` | Rate Limit / Methods | Single-request `RateLimit-*` header & `OPTIONS` `Allow` method (`TRACE`/`TRACK`) hygiene check |
| `strawberry graphql-openapi <target>` | API Schema | Detects publicly exposed OpenAPI/Swagger specs and enabled GraphQL `__schema` introspection |
| `strawberry tech-fingerprint <target>` | Disclosure | Checks `Server`, `X-Powered-By`, version leaks, CDN/platform headers, and `<meta name="generator">` |
| `strawberry port-audit <target>` | Web Transport | Verifies HTTP port 80 redirects cleanly to HTTPS port 443 |
| `strawberry perf <target>` | Browser Perf / CDP | Measures Core Web Vitals (TTFB/FCP/LCP/CLS), DOM/JS heap, blocking scripts, compression & cache headers |
| `strawberry osv-scan [dir]` | Live CVE Scan | Parses `package-lock.json`/`Cargo.lock`/`requirements.txt`/`go.mod` and queries OSV.dev for real CVEs & fixed versions |
| `strawberry sast [dir]` | Static Code Security | Scans Python/JS/TS/Rust/Go/HTML for code/shell injection, unsafe deserialization, DOM XSS, TLS bypass & hardcoded keys |
| `strawberry trivy [dir]` | Pro SCA / IaC / Secrets | Runs **Trivy** (`appsec-pro`) for CVEs, Dockerfile/K8s/Terraform misconfigs, and secrets |
| `strawberry gitleaks [dir]` | Pro Git Secrets | Runs **Gitleaks** (`appsec-pro`) across full `.git` commit history & directories |
| `strawberry semgrep [dir]` | Pro AST SAST | Runs **Semgrep** (`appsec-pro`) with OWASP Top 10 AST rule packs |
| `strawberry checkov [dir]` | Pro IaC & CI/CD | Runs **Checkov** (`appsec-pro`) on Dockerfiles, GitHub Actions, Terraform, and K8s YAML |
| `strawberry sbom [dir]` | Pro SBOM + CVEs | Runs **Syft** (CycloneDX SBOM) + **Grype** (NVD/GHSA CVE matching) |
| `strawberry hadolint [dir]` | Pro Container Lint | Runs **Hadolint** (`appsec-pro`) on every `Dockerfile*` in workspace |
| `strawberry eco-audit [dir]` | Pro Ecosystem Linters | Auto-runs **Bandit** (Python), **cargo-audit** (Rust), and **npm audit** (Node) |
| `strawberry testssl <target>` | Pro Deep TLS | Runs **testssl.sh** (`appsec-pro`) for exhaustive TLS protocol, cipher & cert checks |
| `strawberry schemathesis <schema>` | Pro API Contract | Runs **Schemathesis** (`appsec-pro`) to validate OpenAPI/GraphQL response schemas & status codes |
| `strawberry zap-baseline <target>` | Pro Passive DAST | Runs **OWASP ZAP** (`appsec-pro`) headless passive baseline web audit |
| `strawberry report -i <dir>` | Reporting | Aggregates all JSON outputs into prioritized `security_report.json` + `security_report.md` (with `vercel.json` patch) |
| `strawberry audit <target>` | Full Suite | Runs all defensive checks end-to-end (`--with-cdp` adds Headless Chromium CDP) and generates the consolidated report |

## State-Graph Execution & Lazy Loading (Fast Lightweight Boot)

Instead of running all 28 tools blindly or requiring a heavy snapshot upfront, `strawberry` can plan a targeted JSON state graph (`state_graph.json`) for your request and lazily install only the missing defensive tools needed by that graph:

```bash
# 1. Generate a targeted JSON state graph (inspectable before running)
strawberry plan "Audit Dockerfile and check for leaked secrets" --workspace /workspace -o audit_out

# 2. Walk the saved state_graph.json step-by-step (lazy-loading only missing binaries)
strawberry run-graph audit_out/state_graph.json

# Or plan + run in one command:
strawberry smart "Check DNS, TLS, and security headers for https://mathematica.vercel.app" -o audit_out

# View or manually lazy-install defensive binaries:
strawberry install list
strawberry install hadolint
```

## Example Usage Inside `krunbox`

```bash
strawberry tools
strawberry nslookup https://mathematica.vercel.app
strawberry audit https://mathematica.vercel.app --with-cdp --max-pages 10 -o audit_mathematica
```
