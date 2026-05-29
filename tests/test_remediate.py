"""Unit tests for RFC 6902 patch generation and application."""

import pytest

from cloud_drift_diff.diff_engine import diff_states
from cloud_drift_diff.fixtures import build_sample_baseline, build_sample_live
from cloud_drift_diff.models import JsonPatchOp
from cloud_drift_diff.remediate import PatchError, apply_patch, generate_patch, verify_zero_drift


def test_roundtrip_sample_fixtures_zero_drift() -> None:
    baseline = build_sample_baseline()
    live = build_sample_live()

    patch = generate_patch(baseline, live)
    assert len(patch) > 0

    remediated = apply_patch(live, patch)
    assert remediated == baseline
    assert verify_zero_drift(baseline, remediated) == []


def test_list_add_and_remove_index_ordering() -> None:
    # Live has extra items at multiple positions and missing items
    baseline = {"rules": ["r1", "r2"]}
    live = {"rules": ["r1", "r_extra_1", "r_extra_2", "r_extra_3"]}

    patch = generate_patch(baseline, live)
    remediated = apply_patch(live, patch)
    assert remediated == baseline
    assert verify_zero_drift(baseline, remediated) == []


def test_list_grow_from_live_to_baseline() -> None:
    baseline = {"items": [{"id": 1}, {"id": 2}, {"id": 3}]}
    live = {"items": [{"id": 1}]}

    patch = generate_patch(baseline, live)
    remediated = apply_patch(live, patch)
    assert remediated == baseline


def test_escaped_keys_patch_roundtrip() -> None:
    baseline = {"a/b": {"c~d": 1}}
    live = {"a/b": {"c~d": 2, "extra/key": True}}

    report = diff_states(baseline, live)
    remediated = apply_patch(live, report.patch)
    assert remediated == baseline


def test_apply_patch_test_op_and_errors() -> None:
    doc = {"a": [1, 2]}
    res = apply_patch(doc, [JsonPatchOp(op="test", path="/a/1", value=2), JsonPatchOp(op="add", path="/a/-", value=3)])
    assert res == {"a": [1, 2, 3]}
    assert doc == {"a": [1, 2]}  # original untouched

    with pytest.raises(PatchError):
        apply_patch(doc, [JsonPatchOp(op="test", path="/a/1", value=999)])

    with pytest.raises(PatchError):
        apply_patch(doc, [JsonPatchOp(op="remove", path="/missing")])
