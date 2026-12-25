# Security Policy & Responsible Disclosure

## Authorised-Use Policy

OUTSIGHT is designed **exclusively for defensive monitoring of internet-facing infrastructure that you own or have explicit written authorisation to assess**. Do not register, probe, or scan domains or IP addresses without permission.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes (security fixes) |
| `< 0.1.0` | No |

## Threat Model Summary

OUTSIGHT defends against:
- **Unauthorised scanning** via DNS TXT domain ownership verification and explicit scope checks revalidated immediately before active execution (including inside background workers).
- **SSRF & DNS rebinding** via IP validation (blocking private, loopback, link-local, multicast, reserved, and cloud metadata ranges), IP pinning, `trust_env=False`, and manual redirect revalidation.
- **Data injection & leakage** via SQLAlchemy ORM bound parameters, CSV formula-injection neutralisation, audit-log redaction, and local-only SQLite persistence.
- **Local API exposure** via `127.0.0.1` binding by default and local-only CORS validation.

See [docs/SECURITY.md](docs/SECURITY.md) for the complete threat model and mitigations.

## Security Limitations

- OUTSIGHT is currently a **single-user, local-only** application without built-in multi-user authentication or RBAC. Do not expose it directly to untrusted networks or the public internet.
- Automated tests verify specific controls, but OUTSIGHT has **not** undergone an independent third-party penetration test or security certification.
- Passive Certificate Transparency discovery relies on external public endpoints (default: `crt.sh`), whose availability is outside OUTSIGHT's control.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities — especially SSRF, DNS-rebinding, scope-bypass, or ownership-verification bypass issues.

Report privately via **GitHub Security Advisories** on the repository (or via the maintainer contact listed on the repository profile) with:
- A clear description of the vulnerability and affected file/component.
- Minimal reproduction steps using a local test server or a domain you control.
- Potential impact and suggested remediation, if known.

We aim to acknowledge reports within 5 business days and provide a status update once the issue is triaged.
