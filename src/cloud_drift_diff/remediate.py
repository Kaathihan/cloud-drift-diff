"""Minimal, reversible RFC 6902 JSON Patch generator, applier, and drift verifier."""

from __future__ import annotations

import copy
from typing import Any

from .diff_engine import diff_states, unescape_pointer_token
from .models import DriftFinding, JsonPatchOp


class PatchError(ValueError):
    """Raised when an RFC 6902 JSON Patch operation cannot be applied."""


def _parse_pointer(path: str) -> list[str]:
    """Parse an RFC 6901 JSON Pointer into unescaped reference tokens."""
    if path == "":
        return []
    if not path.startswith("/"):
        raise PatchError(f"Invalid JSON Pointer (must start with '/' or be empty): {path!r}")
    return [unescape_pointer_token(token) for token in path[1:].split("/")]


def _parse_array_index(token: str, length: int, allow_append: bool = False) -> int:
    """Validate and convert an RFC 6901 array index token."""
    if token == "-" and allow_append:
        return length
    if not token.isdigit() or (len(token) > 1 and token.startswith("0")):
        raise PatchError(f"Invalid array index token: {token!r}")
    idx = int(token)
    upper = length if allow_append else length - 1
    if idx < 0 or idx > upper:
        raise PatchError(f"Array index {idx} out of bounds for length {length}")
    return idx


def _resolve_parent(doc: Any, tokens: list[str]) -> tuple[Any, str]:
    """Traverse to the parent container of the target token."""
    curr = doc
    for token in tokens[:-1]:
        if isinstance(curr, dict):
            if token not in curr:
                raise PatchError(f"Missing object key {token!r} along path")
            curr = curr[token]
        elif isinstance(curr, list):
            idx = _parse_array_index(token, len(curr), allow_append=False)
            curr = curr[idx]
        else:
            raise PatchError(f"Cannot traverse into non-container type {type(curr).__name__}")
    return curr, tokens[-1]


def _apply_single_op(doc: Any, op: JsonPatchOp) -> Any:
    """Apply a single RFC 6902 operation to doc (mutating doc in place except root)."""
    tokens = _parse_pointer(op.path)

    if op.op == "add":
        if not op.has_value:
            raise PatchError(f"'add' operation requires 'value': {op}")
        val = copy.deepcopy(op.value)
        if not tokens:
            return val
        parent, leaf = _resolve_parent(doc, tokens)
        if isinstance(parent, dict):
            parent[leaf] = val
        elif isinstance(parent, list):
            idx = _parse_array_index(leaf, len(parent), allow_append=True)
            parent.insert(idx, val)
        else:
            raise PatchError(f"Cannot add to non-container type {type(parent).__name__}")
        return doc

    if op.op == "remove":
        if not tokens:
            raise PatchError("Cannot remove root document")
        parent, leaf = _resolve_parent(doc, tokens)
        if isinstance(parent, dict):
            if leaf not in parent:
                raise PatchError(f"Cannot remove missing key {leaf!r}")
            del parent[leaf]
        elif isinstance(parent, list):
            idx = _parse_array_index(leaf, len(parent), allow_append=False)
            parent.pop(idx)
        else:
            raise PatchError(f"Cannot remove from non-container type {type(parent).__name__}")
        return doc

    if op.op == "replace":
        if not op.has_value:
            raise PatchError(f"'replace' operation requires 'value': {op}")
        val = copy.deepcopy(op.value)
        if not tokens:
            return val
        parent, leaf = _resolve_parent(doc, tokens)
        if isinstance(parent, dict):
            if leaf not in parent:
                raise PatchError(f"Cannot replace missing key {leaf!r}")
            parent[leaf] = val
        elif isinstance(parent, list):
            idx = _parse_array_index(leaf, len(parent), allow_append=False)
            parent[idx] = val
        else:
            raise PatchError(f"Cannot replace in non-container type {type(parent).__name__}")
        return doc

    if op.op == "test":
        if not op.has_value:
            raise PatchError(f"'test' operation requires 'value': {op}")
        if not tokens:
            target = doc
        else:
            parent, leaf = _resolve_parent(doc, tokens)
            if isinstance(parent, dict):
                if leaf not in parent:
                    raise PatchError(f"Test failed: missing key {leaf!r}")
                target = parent[leaf]
            elif isinstance(parent, list):
                idx = _parse_array_index(leaf, len(parent), allow_append=False)
                target = parent[idx]
            else:
                raise PatchError(f"Test failed: non-container parent {type(parent).__name__}")
        if type(target) is not type(op.value) or target != op.value:
            raise PatchError(f"Test failed at {op.path!r}: expected {op.value!r}, got {target!r}")
        return doc

    raise PatchError(f"Unsupported RFC 6902 operation: {op.op!r}")


def apply_patch(doc: Any, patch_ops: list[JsonPatchOp] | list[dict[str, Any]]) -> Any:
    """Apply a sequence of RFC 6902 patch operations to a deep copy of doc."""
    result = copy.deepcopy(doc)
    for raw_op in patch_ops:
        op = raw_op if isinstance(raw_op, JsonPatchOp) else JsonPatchOp.from_dict(raw_op)
        result = _apply_single_op(result, op)
    return result


def generate_patch(baseline: Any, live: Any) -> list[JsonPatchOp]:
    """Generate minimal RFC 6902 patch operations to restore live back to baseline."""
    return diff_states(baseline, live).patch


def verify_zero_drift(baseline: Any, remediated: Any) -> list[DriftFinding]:
    """Verify zero remaining drift between baseline and remediated state."""
    return diff_states(baseline, remediated).findings
