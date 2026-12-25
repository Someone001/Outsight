# OUTSIGHT — User Guide

End-to-end operational guide for `v0.1.0`. See [docs/API.md](API.md) for REST endpoint details.

## 1. Domain Registration
Open **Domains & Scans**, enter a root domain you own or have written authorisation to monitor (for example `example.org`), and click **Register Domain**.

## 2. DNS Ownership Verification
After registering a domain, copy the displayed TXT record details:
- **Type:** `TXT`
- **Host:** `_surfaceshift-verify` (resolves to `_surfaceshift-verify.<domain>`)
- **Value:** `surfaceshift-verification=<token>`

Publish the record at your DNS provider, wait for propagation, then click **Verify Ownership**. Use **Regenerate Verification Token** if you need to rotate or re-verify; regenerating immediately invalidates the old token and disables active assessments while preserving historical assets and snapshots.

## 3. Passive Asset Discovery
Click **Run Discovery** (or use `python -m surfaceshift.cli discover <domain>`). OUTSIGHT queries Certificate Transparency (`crt.sh`) and performs real DNS lookups (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`). If `crt.sh` is unavailable, DNS results are preserved and the scan is honestly marked `partial`.

## 4. Scope Management & HTTP/HTTPS/TLS Assessments
Before active assessment, verify ownership is valid and configure any excluded hostnames or IP/CIDR ranges in the domain's **Scope Management** panel. Trigger manual or bulk HTTP/HTTPS/TLS assessments from **Assets** or **Domains & Scans**. Every check enforces SSRF/DNS-rebinding protections, manual redirect revalidation, and conservative rate limits.

## 5. Findings & Investigations
Review deterministic, evidence-backed observations under **Findings** (states: `Open`, `Acknowledged`, `In progress`, `Resolved`, `Accepted risk`, `False positive`). Promote suspicious items (such as dangling CNAME candidates or expiring certificates) into **Investigations** to record analyst notes, link affected assets/evidence, and track resolution or dismissal.

## 6. Scheduled Monitoring & Background Worker
Start the worker process in a separate terminal:
```bash
cd backend
python -m surfaceshift.worker
```
Configure independent schedules (`6h`, `12h`, `daily`, `weekly`, or custom interval) under **Monitoring & Schedules**. Active schedules recheck domain ownership and scope before running.

## 7. Reports & Exports
Navigate to **Reports**, choose a domain and optional date range, and download **PDF**, **JSON**, or **CSV** reports. All exports reflect stored observations, timestamps, evidence, and explicit limitations for partial or failed scans.

## 8. Backup & Recovery
Navigate to **Settings → Backup & Recovery** to create validated local SQLite backups, check integrity and schema compatibility, and restore from a selected backup (which automatically creates a pre-restore safety backup first).
