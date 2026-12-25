# OUTSIGHT — Product Specification

> **Status:** Implemented Core (`v0.1.0` Public Beta — Local-First Single-User Edition)

## 1. Product Vision

OUTSIGHT is a local-first, open-source External Attack Surface Monitoring (EASM) and Infrastructure Drift Detection platform. It helps security engineers, SREs, and domain owners maintain an evidence-backed history of what is exposed on their authorised domains.

## 2. Primary Differentiator

Most free tools stop at one-time subdomain enumeration. OUTSIGHT focuses on **historical exposure drift**:
- Knowing *what changed* between yesterday and today.
- Tracking *why* an asset is flagged (raw DNS, HTTP, and TLS evidence).
- Surfacing *potentially forgotten infrastructure* over multiple snapshots rather than noisy single-scan guesses.

## 3. Functional Modules

### A. Asset Discovery *(Implemented in `v0.1.0`)*
- Passive Certificate Transparency (CT) discovery.
- Subdomain normalisation (lowercase, trailing-dot removal, wildcard stripping, IDNA ASCII).
- Strict scope validation (exact root domain or proper subdomain label boundary).
- Separate states for `candidate` vs. `authorised` assets.

### B. Exposure Assessment *(Implemented in `v0.1.0`)*
- Real DNS resolution (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`) with distinct error states (`nxdomain`, `servfail`, `timeout`).
- HTTP and HTTPS reachability checks with conservative timeouts.
- Redirect chain capture and validation.
- TLS certificate inspection (issuer, SANs, validity dates, fingerprint, self-signed detection, TLS version).
- HTTP security header inspection (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`).
- *Future optional module:* Conservative port/service exposure assessment (not in initial MVP).

### C. Infrastructure Mapping *(Planned — Phase 4)*
- Domain → Hostname → DNS Record → IP → Service relationships.
- Interactive graph visualisation with node inspection drawer showing raw evidence.

### D. Exposure Drift *(Planned — Phase 3)*
- Immutable historical snapshots per scan run.
- Diffing between any two snapshots:
  - New and removed assets.
  - DNS record additions, removals, and IP/CNAME changes.
  - HTTP/HTTPS availability and status code changes.
  - TLS certificate fingerprint, issuer, or expiry changes.
  - Security header additions/removals/changes.

### E. Forgotten Infrastructure Investigation *(Planned — Phase 3)*
- Rule-based investigation queue backed by evidence:
  - Repeatedly unavailable services (consecutive failed snapshots, distinguishing timeouts from NXDOMAIN/connection refused).
  - Potentially dangling CNAME records (CNAME target returns NXDOMAIN or fails resolution repeatedly).
  - Old development/staging/test naming patterns (`dev.`, `staging.`, `uat.`, `old.`, `legacy.`) that remain publicly accessible.
  - Stale assets with expiring/expired certificates.

### F. Reporting *(Planned — Phase 5)*
- JSON (machine-readable, full evidence).
- CSV (tabular inventory, drift events, findings).
- PDF (ReportLab summary + historical comparisons + evidence appendix).

## 4. Non-Goals (Out of Scope)

- Offensive exploitation, brute-forcing, vulnerability scanning with intrusive payloads, or credential testing.
- Paid threat-intelligence enrichment or commercial API keys.
- Unnecessary AI/ML models or LLM-based severity hallucination.
- Multi-tenant SaaS hosting in the initial release.
