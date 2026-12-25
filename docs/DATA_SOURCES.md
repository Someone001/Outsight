# OUTSIGHT — Free External Data Sources

> **Status:** Active Reference (`v0.1.0` Public Beta)

OUTSIGHT must operate with **no paid APIs and no required API keys**. Below are the free data sources used, along with their real-world limitations.

## 1. Certificate Transparency — `crt.sh`

- **Endpoint:** `https://crt.sh/?q=%25.<domain>&output=json`
- **Cost / Auth:** Free, no API key required.
- **What it provides:** Historical and current SSL/TLS certificate records containing `common_name` and `name_value` (SANs).
- **Known Limitations:**
  - Can be slow, return HTTP `502`/`503`/`429`, or time out under load.
  - Only finds hostnames that have appeared in publicly logged TLS certificates (misses non-TLS services or internal-only certs).
  - Contains wildcard entries (`*.example.com`) and stale historical hostnames that no longer resolve.
- **Mitigation in OUTSIGHT:** Treat `crt.sh` strictly as a best-effort passive candidate source. Always apply timeouts, retry with backoff, cap response size, and report `partial` scan status if unavailable.

## 2. Public DNS Resolution (`dnspython`)

- **Cost / Auth:** Free, uses system resolvers or user-configured public resolvers.
- **What it provides:** Live `A`, `AAAA`, `CNAME`, `MX`, `NS`, and `TXT` records.
- **Known Limitations:**
  - Recursive resolvers cache records (TTL) and may differ from authoritative state briefly.
  - `SERVFAIL` or timeouts do not mean a domain does not exist (`NXDOMAIN`).
- **Mitigation in OUTSIGHT:** Record the exact resolution status (`ok`, `nxdomain`, `servfail`, `timeout`, `no_answer`) and timestamp.

## 3. Direct HTTP/HTTPS & TLS Inspection

- **Cost / Auth:** Free, direct network probes to explicitly authorised, scope-validated hosts.
- **What it provides:** Live status codes, redirect chains, security headers, TLS protocol version, and X.509 certificate metadata.
- **Known Limitations:**
  - WAFs/CDNs may rate-limit or block automated requests (e.g. HTTP 403/429).
  - Only probes explicitly authorised ports (`80`, `443` by default).

## 4. What Cannot Be Implemented Reliably for Free

- **Historical WHOIS / Passive DNS archives** (e.g., SecurityTrails, Censys, Shodan full history): Require paid APIs or API keys. OUTSIGHT builds its *own* local historical database over time instead.
- **Guaranteed global internet-wide port discovery**: Free passive sources do not provide reliable real-time port data without paid APIs. Active scanning is intentionally kept conservative and opt-in.
- **Zero-downtime CT ingestion**: Public `crt.sh` has no SLA. Future phases may optionally add a second free CT log source (e.g., CertSpotter free tier without key has strict rate limits — to be verified before adding).
