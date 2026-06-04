# cloud-drift-diff

**Multi-Cloud / IaC Live-vs-Baseline Drift & Minimal Remediation Patch Generator**

`cloud-drift-diff` is a zero-dependency Python 3.11+ CLI tool that performs deep structural diffing between IaC/cloud **baseline** and **live** JSON state snapshots (AWS, Azure, GCP, M365), classifies security risk severity, and generates minimal, reversible **RFC 6902 JSON Patch** operations to restore live state back to baseline.

## Architecture

```mermaid
flowchart LR
    B["baseline.json (IaC / Hardened State)"] --> D["diff_engine.py (Deep Structural Diff + Severity)"]
    L["live.json (Live Cloud Snapshot)"] --> D
    D --> MD["drift.md (Markdown Report)"]
    D --> JS["drift.json (JSON Report)"]
    D --> P["patch.json (Minimal RFC 6902 Patch)"]
    L --> A["remediate.py (apply-patch + Verification)"]
    P --> A
    A --> R["remediated.json (Zero Remaining Drift)"]
```

## Features

- **Zero Runtime Dependencies**: Pure Python 3.11+ standard library.
- **Deep Structural Diffing**: Handles nested objects, arrays (with index-safe reverse-order removals), RFC 6901 JSON Pointer escaping (`~0`, `~1`), and strict `bool` vs `int` comparison.
- **Security-Aware Severity Classification**:
  - `CRITICAL`: Open-world CIDR ingress (`0.0.0.0/0`, `::/0`), public storage exposure (`block_public_acls=false`, `public_access=true`, `allUsers`, `public-read`), disabled firewalls/encryption.
  - `HIGH`: IAM policies, roles, principals, Conditional Access, MFA, and TLS/SSL protocol downgrades.
  - `MEDIUM`: General configuration drift (ports, DNS TTL/records, retention).
  - `LOW`: Tags, labels, descriptions, and metadata.
- **Minimal RFC 6902 Remediation Patches**: Emits `add`, `remove`, and `replace` operations that deterministically restore `live` to `baseline` with zero remaining drift.

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Quick Start

1. **Generate realistic multi-cloud sample snapshots:**

```bash
cloud-drift-diff init-sample --out-dir ./sample
```

2. **Run drift analysis and generate reports + minimal RFC 6902 patch:**

```bash
cloud-drift-diff diff \
  --baseline ./sample/baseline.json \
  --live ./sample/live.json \
  --md drift.md \
  --json drift.json \
  --patch patch.json
```

3. **Preview or apply the remediation patch and verify zero remaining drift:**

```bash
# Dry-run preview
cloud-drift-diff apply-patch \
  --live ./sample/live.json \
  --patch patch.json \
  --out remediated.json \
  --dry-run

# Apply and verify against baseline
cloud-drift-diff apply-patch \
  --live ./sample/live.json \
  --patch patch.json \
  --out remediated.json \
  --baseline ./sample/baseline.json
```

## Development & Testing

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
