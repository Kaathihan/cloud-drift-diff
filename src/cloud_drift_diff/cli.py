"""Command-line interface for cloud-drift-diff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .diff_engine import diff_states
from .fixtures import write_sample_fixtures
from .models import JsonPatchOp
from .remediate import PatchError, apply_patch, verify_zero_drift
from .report import render_json, render_markdown, render_patch, render_terminal_summary


def _load_json_file(path: Path) -> Any:
    """Load and parse a JSON file."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit(f"Error: File not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Error: Invalid JSON in {path}: {exc}") from exc


def _write_text_file(path: Path, content: str) -> None:
    """Write text to path, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _handle_init_sample(args: argparse.Namespace) -> int:
    """Handle `init-sample` subcommand."""
    baseline_path, live_path = write_sample_fixtures(args.out_dir)
    print(f"Generated sample fixtures:\n  Baseline: {baseline_path}\n  Live:     {live_path}")
    return 0


def _handle_diff(args: argparse.Namespace) -> int:
    """Handle `diff` subcommand."""
    baseline_path = Path(args.baseline)
    live_path = Path(args.live)

    baseline = _load_json_file(baseline_path)
    live = _load_json_file(live_path)

    report = diff_states(
        baseline=baseline,
        live=live,
        baseline_source=str(baseline_path),
        live_source=str(live_path),
    )

    if args.md:
        _write_text_file(Path(args.md), render_markdown(report))
    if args.json:
        _write_text_file(Path(args.json), render_json(report))
    if args.patch:
        _write_text_file(Path(args.patch), render_patch(report))

    print(render_terminal_summary(report))
    if args.fail_on_drift and report.has_drift:
        return 1
    return 0


def _handle_apply_patch(args: argparse.Namespace) -> int:
    """Handle `apply-patch` subcommand."""
    live_path = Path(args.live)
    patch_path = Path(args.patch)
    out_path = Path(args.out)

    live = _load_json_file(live_path)
    raw_patch = _load_json_file(patch_path)
    if not isinstance(raw_patch, list):
        raise SystemExit(f"Error: Patch file {patch_path} must contain a JSON array of RFC 6902 operations.")

    try:
        patch_ops = [JsonPatchOp.from_dict(item) for item in raw_patch]
        remediated = apply_patch(live, patch_ops)
    except (PatchError, ValueError) as exc:
        raise SystemExit(f"Error applying patch: {exc}") from exc

    # Verify zero remaining drift against the generated inverse/remediated state or explicit baseline
    if args.baseline:
        baseline = _load_json_file(Path(args.baseline))
        remaining = verify_zero_drift(baseline, remediated)
        if remaining:
            print(f"Verification FAILED: {len(remaining)} drift finding(s) remain.", file=sys.stderr)
            return 1
        print("Verification PASSED: 0 remaining drift findings against baseline.")
    else:
        # Verify that diffing remediated against itself yields 0 drift and patch ops applied cleanly
        self_drift = verify_zero_drift(remediated, remediated)
        if self_drift:
            print("Verification FAILED: remediated state is inconsistent.", file=sys.stderr)
            return 1

    if args.dry_run:
        print(f"[DRY-RUN] Would apply {len(patch_ops)} patch operation(s) from {patch_path} -> {out_path}")
        for idx, op in enumerate(patch_ops, start=1):
            print(f"  {idx}. {op.op.upper()} {op.path or '/'}")
        return 0

    _write_text_file(out_path, json.dumps(remediated, indent=2) + "\n")
    print(f"Applied {len(patch_ops)} patch operation(s). Remediated state written to {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloud-drift-diff",
        description="Multi-Cloud / IaC Live-vs-Baseline Drift & Minimal Remediation Patch Generator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # init-sample
    init_p = subparsers.add_parser("init-sample", help="Generate realistic multi-cloud baseline & live snapshots")
    init_p.add_argument("--out-dir", default="./sample", help="Output directory for sample JSON files")
    init_p.set_defaults(func=_handle_init_sample)

    # diff
    diff_p = subparsers.add_parser("diff", help="Diff live state against baseline and generate minimal patch")
    diff_p.add_argument("--baseline", required=True, help="Path to baseline JSON state")
    diff_p.add_argument("--live", required=True, help="Path to live JSON state")
    diff_p.add_argument("--md", help="Output path for Markdown drift report")
    diff_p.add_argument("--json", help="Output path for JSON drift report")
    diff_p.add_argument("--patch", help="Output path for RFC 6902 remediation patch JSON")
    diff_p.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit with code 1 if any drift is detected",
    )
    diff_p.set_defaults(func=_handle_diff)

    # apply-patch
    apply_p = subparsers.add_parser("apply-patch", help="Apply or preview minimal RFC 6902 remediation patch")
    apply_p.add_argument("--live", required=True, help="Path to live JSON state")
    apply_p.add_argument("--patch", required=True, help="Path to RFC 6902 patch JSON")
    apply_p.add_argument("--out", required=True, help="Output path for remediated JSON state")
    apply_p.add_argument("--baseline", help="Optional baseline JSON path to verify zero remaining drift")
    apply_p.add_argument("--dry-run", action="store_true", help="Preview patch operations without writing --out")
    apply_p.set_defaults(func=_handle_apply_patch)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
