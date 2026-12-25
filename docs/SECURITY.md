# OUTSIGHT — Security Architecture & Threat Model

> **Status:** Implemented (`v0.1.0` — Local-First Single-User Edition)

## 1. Authorised-Use Policy & Scope Control

OUTSIGHT is strictly for **defensive monitoring of infrastructure you own or have explicit written permission to assess**.

- **DNS TXT Ownership Verification:** Active assessments require a valid TXT record at `_surfaceshift-verify.<root_domain>` matching a cryptographically random token (`secrets.token_urlsafe(32)`). Regenerating the token immediately invalidates the old token and revokes active assessment permissions.
- **Explicit Scope Management:** Passive discovery candidates do not automatically become authorised active targets. Per-domain scope policies manage included/excluded hostnames, IP/CIDR exclusions, and permitted assessment types.
- **Label-Boundary Scope Matching:** `evil-example.com` never matches `example.com`. Matching checks exact equality or `hostname.endswith("." + root_domain)` after lowercasing, trailing-dot stripping, IDNA normalisation, and abbreviated/numeric IPv4 TLD rejection.
- **Worker Revalidation:** Background jobs revalidate ownership verification and scope immediately before execution, not only when queued.

## 2. Threat Model & Mitigations

| Threat | Mitigation |
| --- | --- |
| **SSRF (Server-Side Request Forgery)** | `net_guard` resolves destination IPs using Python `ipaddress` and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, `fe80::/10`), multicast, unspecified, and reserved ranges. |
| **DNS Rebinding** | Resolve the hostname once, validate every returned IP, and connect directly to the validated IP while preserving the `Host` header and TLS SNI (`server_hostname`). |
| **Cloud Metadata Endpoints** | Explicitly block `169.254.169.254`, `fd00:ec2::254`, and all link-local/ULA ranges. |
| **Malicious Redirects** | Disable automatic redirects (`follow_redirects=False`) and ambient proxy settings (`trust_env=False`). Inspect each `Location` header manually: enforce scheme (`http`/`https` only), scope rules, max redirect hops, and `net_guard` IP validation on every hop. |
| **Out-of-Scope Hostnames** | Validate every hostname on input, after CT parsing, and immediately before every DNS/HTTP/TLS action. |
| **Uncontrolled Request Rates** | Conservative defaults, per-domain and global concurrency limits, and bounded retry backoff. |
| **Excessive Resource Consumption** | Hard response body read limits, connect/read timeouts, max redirect hops, max CT response bytes, and graph node limits. |
| **Database Injection** | Exclusively use SQLAlchemy ORM and bound parameters; no raw string-interpolated SQL. |
| **CSV Formula Injection** | Exported CSV cells are neutralised against leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`). |
| **Sensitive Data Leakage** | Verification tokens are redacted from audit logs and unrelated API responses. No secrets are stored in frontend bundles. |
| **Local API Exposure** | Bind FastAPI and Vite to `127.0.0.1` by default, restrict CORS to local origins, and attach `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. |

## 3. Accuracy & Honesty Guarantees

- **Timeouts ≠ Absence:** A timeout is stored explicitly and never reported as "service absent" or "port closed".
- **Unavailable Data ≠ Clean Posture:** If a CT source fails or returns HTTP `404`/`502`, the scan is marked `partial` with the error recorded and never triggers false asset-removal events.
- **Evidence-Backed Findings:** Every finding links to stored observations, timestamps, and deterministic rules. Severity and confidence are kept independent.
- **Known Limitation:** No built-in multi-user auth/RBAC; do not expose the API publicly without an external authenticating reverse proxy and TLS. No independent third-party security audit has been conducted on `v0.1.0`.
