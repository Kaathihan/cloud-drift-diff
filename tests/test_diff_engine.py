"""Unit tests for diff_engine."""

from cloud_drift_diff.diff_engine import (
    diff_states,
    escape_pointer_token,
    unescape_pointer_token,
)
from cloud_drift_diff.fixtures import build_sample_baseline, build_sample_live
from cloud_drift_diff.models import DriftOp, Severity


def test_pointer_escaping_roundtrip() -> None:
    raw = "a/b~c/d~0"
    escaped = escape_pointer_token(raw)
    assert escaped == "a~1b~0c~1d~00"
    assert unescape_pointer_token(escaped) == raw


def test_zero_drift_identical_states() -> None:
    baseline = build_sample_baseline()
    report = diff_states(baseline, baseline)
    assert not report.has_drift
    assert report.findings == []
    assert report.patch == []
    assert report.summary_counts()["TOTAL"] == 0


def test_bool_vs_int_detected_as_drift() -> None:
    report = diff_states({"flag": True}, {"flag": 1})
    assert report.has_drift
    assert len(report.findings) == 1
    assert report.findings[0].op == DriftOp.REPLACE


def test_severity_classification() -> None:
    baseline = {
        "aws": {
            "sg": {"cidr": "10.0.0.0/8"},
            "s3": {"block_public_acls": True, "tags": {"owner": "secops"}},
            "iam": {"role": "readonly"},
            "dns": {"ttl": 300},
        }
    }
    live = {
        "aws": {
            "sg": {"cidr": "0.0.0.0/0"},
            "s3": {"block_public_acls": False, "tags": {"owner": "temp"}},
            "iam": {"role": "admin"},
            "dns": {"ttl": 60},
        }
    }
    report = diff_states(baseline, live)
    by_path = {f.path: f for f in report.findings}

    assert by_path["/aws/sg/cidr"].severity == Severity.CRITICAL
    assert by_path["/aws/s3/block_public_acls"].severity == Severity.CRITICAL
    assert by_path["/aws/iam/role"].severity == Severity.HIGH
    assert by_path["/aws/dns/ttl"].severity == Severity.MEDIUM
    assert by_path["/aws/s3/tags/owner"].severity == Severity.LOW


def test_sample_fixtures_have_expected_severities() -> None:
    report = diff_states(build_sample_baseline(), build_sample_live())
    counts = report.summary_counts()
    assert counts["CRITICAL"] >= 3
    assert counts["HIGH"] >= 2
    assert counts["LOW"] >= 1
    assert counts["TOTAL"] == len(report.findings)
