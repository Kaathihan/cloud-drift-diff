# cloud-drift-diff

[![CI](https://github.com/Kaathihan/cloud-drift-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/cloud-drift-diff/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/cloud-drift-diff/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/cloud-drift-diff/actions/workflows/codeql.yml)

Structural diff and minimal RFC 6902 patch generator for IaC baseline vs. live cloud JSON snapshots. Python 3.11+, zero runtime dependencies.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="cloud-drift-diff terminal preview" src="assets/hero-dark.svg" width="880">
</picture>

`cloud-drift-diff` compares a hardened `baseline.json` against a `live.json` export (AWS, Azure, GCP, M365), classifies each change by security impact (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and emits minimal `add`/`remove`/`replace` RFC 6902 patch operations. It handles nested objects, reverse-order array removals, RFC 6901 pointer escaping (`~0`, `~1`), and strict `bool` vs `int` checks.

## How it works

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

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Usage

Generate sample multi-cloud snapshots:

```bash
.venv/bin/cloud-drift-diff init-sample --out-dir ./sample
```

Diff live state against baseline and write Markdown, JSON, and RFC 6902 patch outputs:

```bash
.venv/bin/cloud-drift-diff diff \
  --baseline ./sample/baseline.json \
  --live ./sample/live.json \
  --md drift.md \
  --json drift.json \
  --patch patch.json
```

Preview (`--dry-run`) or apply the patch and verify zero remaining drift against `baseline.json`:

```bash
.venv/bin/cloud-drift-diff apply-patch \
  --live ./sample/live.json \
  --patch patch.json \
  --out remediated.json \
  --dry-run

.venv/bin/cloud-drift-diff apply-patch \
  --live ./sample/live.json \
  --patch patch.json \
  --out remediated.json \
  --baseline ./sample/baseline.json
```

## Examples

Run [`examples/demo.sh`](examples/demo.sh) (or [`examples/demo.ps1`](examples/demo.ps1) on Windows). Sample outputs are in [`examples/sample-drift-report.md`](examples/sample-drift-report.md) and [`examples/sample-patch.json`](examples/sample-patch.json).

## Tests

```bash
.venv/bin/pytest -q
```

11 tests covering diffing, RFC 6901/6902 patch generation, severity classification, and remediation verification.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
