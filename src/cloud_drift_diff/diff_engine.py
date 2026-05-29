"""Deep structural diff engine with security-aware severity classification."""

from __future__ import annotations

from typing import Any

from .models import DriftFinding, DriftOp, DriftReport, JsonPatchOp, Severity

_PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_PUBLIC_PRINCIPALS = frozenset({"allUsers", "allAuthenticatedUsers", "*"})
_PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})

_LOW_PATH_KEYWORDS = (
    "tags",
    "tag",
    "labels",
    "label",
    "metadata",
    "description",
    "display_name",
    "comment",
    "annotations",
    "owner",
    "cost_center",
)

_HIGH_PATH_KEYWORDS = (
    "iam",
    "policy",
    "policies",
    "role",
    "roles",
    "principal",
    "principals",
    "permission",
    "permissions",
    "privilege",
    "mfa",
    "auth",
    "conditional_access",
    "tls",
    "ssl",
    "cipher",
    "protocol",
    "kms",
    "encryption",
    "certificate",
    "assume_role",
)

_CRITICAL_FALSE_KEYS = frozenset({
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
    "uniform_bucket_level_access",
    "encryption_enabled",
    "firewall_enabled",
    "mfa_required",
})

_CRITICAL_TRUE_KEYS = frozenset({
    "public_access",
    "public_read",
    "allow_public_access",
    "publicly_accessible",
})


def escape_pointer_token(token: str) -> str:
    """Escape a single JSON Pointer reference token per RFC 6901."""
    return token.replace("~", "~0").replace("/", "~1")


def unescape_pointer_token(token: str) -> str:
    """Unescape a single JSON Pointer reference token per RFC 6901."""
    return token.replace("~1", "/").replace("~0", "~")


def join_pointer(base: str, token: str | int) -> str:
    """Append an escaped token or list index to an RFC 6901 JSON Pointer."""
    escaped = escape_pointer_token(str(token))
    return f"{base}/{escaped}" if base else f"/{escaped}"


def _contains_critical_value(value: Any) -> str | None:
    """Recursively check if a value introduces a critical security exposure."""
    if isinstance(value, str):
        if value in _PUBLIC_CIDRS:
            return f"Open-world CIDR exposure ({value})"
        if value in _PUBLIC_PRINCIPALS:
            return f"Wildcard/public principal exposure ({value})"
        if value.lower() in _PUBLIC_ACLS:
            return f"Public ACL exposure ({value})"
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            kl = str(k).lower()
            if kl in _CRITICAL_TRUE_KEYS and v is True:
                return f"Public exposure flag enabled ({k}=true)"
            if kl in _CRITICAL_FALSE_KEYS and v is False:
                return f"Critical security control disabled ({k}=false)"
            nested = _contains_critical_value(v)
            if nested:
                return nested
        return None
    if isinstance(value, list):
        for item in value:
            nested = _contains_critical_value(item)
            if nested:
                return nested
        return None
    return None


def classify_severity(path: str, op: DriftOp, baseline_value: Any, live_value: Any) -> tuple[Severity, str]:
    """Classify drift severity and return (Severity, human-readable reason)."""
    lower_path = path.lower()
    segments = [unescape_pointer_token(s).lower() for s in path.split("/") if s]
    leaf = segments[-1] if segments else ""

    # 1. Check for CRITICAL security regressions in live_value or critical flags
    if leaf in _CRITICAL_TRUE_KEYS and live_value is True and baseline_value is not True:
        return Severity.CRITICAL, f"Public exposure flag enabled in live state ({leaf}=true)"

    if leaf in _CRITICAL_FALSE_KEYS and live_value is False and baseline_value is not False:
        return Severity.CRITICAL, f"Critical security control disabled in live state ({leaf}=false)"

    if isinstance(live_value, str):
        if live_value in _PUBLIC_CIDRS and baseline_value not in _PUBLIC_CIDRS:
            return Severity.CRITICAL, f"Open-world CIDR ingress/egress introduced ({live_value})"
        if live_value in _PUBLIC_PRINCIPALS and baseline_value not in _PUBLIC_PRINCIPALS:
            return Severity.CRITICAL, f"Wildcard/public principal introduced ({live_value})"
        if live_value.lower() in _PUBLIC_ACLS and str(baseline_value).lower() not in _PUBLIC_ACLS:
            return Severity.CRITICAL, f"Public storage ACL introduced ({live_value})"

    if op in (DriftOp.REMOVE, DriftOp.REPLACE):
        critical_hit = _contains_critical_value(live_value)
        if critical_hit and not _contains_critical_value(baseline_value):
            return Severity.CRITICAL, critical_hit

    # 2. Check for LOW (tags, labels, metadata, descriptions)
    if any(seg in _LOW_PATH_KEYWORDS for seg in segments):
        return Severity.LOW, "Metadata, tag, or label drift"

    # 3. Check for HIGH (IAM, RBAC, TLS/SSL, auth, encryption)
    if any(kw in lower_path for kw in _HIGH_PATH_KEYWORDS):
        return Severity.HIGH, "IAM, authentication, or transport security configuration drift"

    # 4. Default to MEDIUM for general structural/configuration drift
    return Severity.MEDIUM, "Resource configuration drift"


def _values_equal(a: Any, b: Any) -> bool:
    """Strict equality that distinguishes bool from int (True != 1, False != 0)."""
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    return a == b


def _diff_recursive(
    baseline: Any,
    live: Any,
    path: str,
    findings: list[DriftFinding],
    patch_ops: list[JsonPatchOp],
) -> None:
    """Recursively diff baseline vs live, collecting findings and ordered RFC 6902 patch ops."""
    if isinstance(baseline, dict) and isinstance(live, dict):
        baseline_keys = list(baseline.keys())
        live_keys = list(live.keys())

        # Keys present in baseline but missing in live -> add to live
        for key in baseline_keys:
            if key not in live:
                child_path = join_pointer(path, key)
                sev, reason = classify_severity(child_path, DriftOp.ADD, baseline[key], None)
                finding = DriftFinding(
                    path=child_path,
                    op=DriftOp.ADD,
                    severity=sev,
                    reason=reason,
                    baseline_value=baseline[key],
                    live_value=None,
                )
                findings.append(finding)
                patch_ops.append(finding.to_patch_op())

        # Keys present in both -> recurse
        for key in baseline_keys:
            if key in live:
                child_path = join_pointer(path, key)
                _diff_recursive(baseline[key], live[key], child_path, findings, patch_ops)

        # Keys present in live but missing in baseline -> remove from live
        for key in live_keys:
            if key not in baseline:
                child_path = join_pointer(path, key)
                sev, reason = classify_severity(child_path, DriftOp.REMOVE, None, live[key])
                finding = DriftFinding(
                    path=child_path,
                    op=DriftOp.REMOVE,
                    severity=sev,
                    reason=reason,
                    baseline_value=None,
                    live_value=live[key],
                )
                findings.append(finding)
                patch_ops.append(finding.to_patch_op())
        return

    if isinstance(baseline, list) and isinstance(live, list):
        common_len = min(len(baseline), len(live))
        for idx in range(common_len):
            child_path = join_pointer(path, idx)
            _diff_recursive(baseline[idx], live[idx], child_path, findings, patch_ops)

        # Extra items in baseline -> add in ascending index order
        if len(baseline) > len(live):
            for idx in range(len(live), len(baseline)):
                child_path = join_pointer(path, idx)
                sev, reason = classify_severity(child_path, DriftOp.ADD, baseline[idx], None)
                finding = DriftFinding(
                    path=child_path,
                    op=DriftOp.ADD,
                    severity=sev,
                    reason=reason,
                    baseline_value=baseline[idx],
                    live_value=None,
                )
                findings.append(finding)
                patch_ops.append(finding.to_patch_op())

        # Extra items in live -> remove in descending index order to avoid index-shift bugs
        elif len(live) > len(baseline):
            for idx in range(len(live) - 1, len(baseline) - 1, -1):
                child_path = join_pointer(path, idx)
                sev, reason = classify_severity(child_path, DriftOp.REMOVE, None, live[idx])
                finding = DriftFinding(
                    path=child_path,
                    op=DriftOp.REMOVE,
                    severity=sev,
                    reason=reason,
                    baseline_value=None,
                    live_value=live[idx],
                )
                findings.append(finding)
                patch_ops.append(finding.to_patch_op())
        return

    # Primitives or mismatched types
    if not _values_equal(baseline, live):
        target_path = path if path else ""
        sev, reason = classify_severity(target_path, DriftOp.REPLACE, baseline, live)
        finding = DriftFinding(
            path=target_path,
            op=DriftOp.REPLACE,
            severity=sev,
            reason=reason,
            baseline_value=baseline,
            live_value=live,
        )
        findings.append(finding)
        patch_ops.append(finding.to_patch_op())


def diff_states(
    baseline: Any,
    live: Any,
    baseline_source: str = "baseline.json",
    live_source: str = "live.json",
) -> DriftReport:
    """Compute deep structural drift between baseline and live JSON states."""
    findings: list[DriftFinding] = []
    patch_ops: list[JsonPatchOp] = []
    _diff_recursive(baseline, live, "", findings, patch_ops)
    sorted_findings = sorted(findings, key=lambda f: (f.severity.rank, f.path))
    return DriftReport(
        baseline_source=baseline_source,
        live_source=live_source,
        findings=sorted_findings,
        patch=patch_ops,
    )
