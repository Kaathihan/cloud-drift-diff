"""End-to-end CLI and report tests."""

import json
from pathlib import Path

from cloud_drift_diff.cli import main


def test_cli_end_to_end_pipeline(tmp_path: Path, capsys) -> None:
    sample_dir = tmp_path / "sample"
    md_path = tmp_path / "drift.md"
    json_path = tmp_path / "drift.json"
    patch_path = tmp_path / "patch.json"
    remediated_path = tmp_path / "remediated.json"

    # 1. init-sample
    rc = main(["init-sample", "--out-dir", str(sample_dir)])
    assert rc == 0
    baseline_path = sample_dir / "baseline.json"
    live_path = sample_dir / "live.json"
    assert baseline_path.exists()
    assert live_path.exists()

    # 2. diff
    rc = main([
        "diff",
        "--baseline", str(baseline_path),
        "--live", str(live_path),
        "--md", str(md_path),
        "--json", str(json_path),
        "--patch", str(patch_path),
    ])
    assert rc == 0
    assert md_path.exists()
    assert json_path.exists()
    assert patch_path.exists()

    md_text = md_path.read_text(encoding="utf-8")
    assert "# Cloud Drift & Remediation Report" in md_text
    assert "CRITICAL" in md_text

    report_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert report_data["summary"]["TOTAL"] > 0

    # 3. apply-patch --dry-run
    rc = main([
        "apply-patch",
        "--live", str(live_path),
        "--patch", str(patch_path),
        "--out", str(remediated_path),
        "--dry-run",
    ])
    assert rc == 0
    assert not remediated_path.exists()

    # 4. apply-patch + verify zero remaining drift against baseline
    rc = main([
        "apply-patch",
        "--live", str(live_path),
        "--patch", str(patch_path),
        "--out", str(remediated_path),
        "--baseline", str(baseline_path),
    ])
    assert rc == 0
    assert remediated_path.exists()

    baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    remediated_data = json.loads(remediated_path.read_text(encoding="utf-8"))
    assert remediated_data == baseline_data

    out = capsys.readouterr().out
    assert "Verification PASSED: 0 remaining drift findings" in out
