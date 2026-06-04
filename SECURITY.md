# Security Policy — cloud-drift-diff

## What needs protecting

`cloud-drift-diff` diffs hardened IaC `baseline.json` against `live.json` cloud snapshots and generates minimal RFC 6902 JSON Patch operations.

- **Assets at risk:** Cloud infrastructure baseline definitions, live state snapshots (which may contain resource IDs, IAM policies, or network rules), and generated patch files.
- **Threat actors & vectors:** Deeply nested or adversarial JSON payloads causing recursion exhaustion; JSON Pointer (RFC 6901) escaping bugs in generated patches targeting unintended keys; accidental secret exposure if live snapshots include plaintext parameters.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| RFC 6901/6902 pointer escaping (`remediate.py`) | Escapes `~` and `/` in JSON Patch paths so keys cannot inject unintended patch locations. | OWASP A03 (Injection / Integrity) |
| Read-only diff & patch generation | Never applies patches directly to live cloud APIs; outputs reversible RFC 6902 patches for review. | CIS Least Privilege, OWASP A08 |
| Zero external runtime dependencies | Python 3.11+ standard library only. | OWASP A06, SLSA |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

Strip secret values (API keys, connection strings, passwords) from `baseline.json` and `live.json` snapshots before running `cloud-drift-diff`, as drift reports and RFC 6902 patches echo changed field values.

## Known limits

- Does not automatically redact secret values present inside input JSON snapshots.
- Very deeply nested JSON structures are bounded by Python's recursion limit.
- Patch safety depends on human/CI review before applying to production IaC.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/cloud-drift-diff/security/advisories/new
