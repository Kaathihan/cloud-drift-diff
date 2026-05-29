"""Realistic multi-cloud baseline and drifted live snapshot fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_sample_baseline() -> dict[str, Any]:
    """Return a clean, hardened multi-cloud baseline state snapshot."""
    return {
        "schema_version": "1.0",
        "environment": "production",
        "aws": {
            "security_groups": [
                {
                    "id": "sg-0a1b2c3d4e",
                    "name": "prod-api-ingress",
                    "ingress": [
                        {"protocol": "tcp", "port": 443, "cidr": "10.0.0.0/8", "description": "Internal HTTPS"},
                        {"protocol": "tcp", "port": 22, "cidr": "10.20.0.0/16", "description": "Bastion SSH"},
                    ],
                }
            ],
            "s3_buckets": [
                {
                    "name": "acme-prod-ledger-archive",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                    "encryption_enabled": True,
                    "tags": {"env": "prod", "owner": "platform-sec"},
                }
            ],
            "iam_policies": [
                {
                    "name": "LedgerReadOnly",
                    "effect": "Allow",
                    "actions": ["s3:GetObject", "s3:ListBucket"],
                    "principal": "arn:aws:iam::123456789012:role/ledger-reader",
                }
            ],
        },
        "azure": {
            "storage_accounts": [
                {
                    "name": "acmeprodblobs",
                    "public_access": False,
                    "min_tls_version": "TLS1_2",
                    "tags": {"cost_center": "cc-401", "tier": "gold"},
                }
            ],
            "network_security_groups": [
                {
                    "name": "nsg-prod-web",
                    "firewall_enabled": True,
                    "rules": [
                        {"name": "allow-https", "priority": 100, "source_cidr": "10.0.0.0/8", "port": 443}
                    ],
                }
            ],
        },
        "gcp": {
            "gcs_buckets": [
                {
                    "name": "acme-gcp-analytics-raw",
                    "uniform_bucket_level_access": True,
                    "iam_bindings": [
                        {
                            "role": "roles/storage.objectViewer",
                            "members": ["serviceAccount:etl-runner@acme-prod.iam.gserviceaccount.com"],
                        }
                    ],
                    "labels": {"team": "data-eng", "compliance": "soc2"},
                }
            ],
            "cloud_dns": {
                "zone": "prod-acme-internal",
                "records": [
                    {"name": "api.prod.acme.internal.", "type": "A", "ttl": 300, "rrdatas": ["10.10.1.15"]}
                ],
            },
        },
        "m365": {
            "conditional_access": {
                "require_mfa_admins": True,
                "block_legacy_auth": True,
                "allowed_tls_min": "TLSv1.2",
            },
            "tenant_metadata": {
                "display_name": "Acme Corp Production",
                "technical_contact": "secops@acme.example",
            },
        },
    }


def build_sample_live() -> dict[str, Any]:
    """Return a drifted live snapshot with realistic security regressions and metadata drift."""
    return {
        "schema_version": "1.0",
        "environment": "production",
        "aws": {
            "security_groups": [
                {
                    "id": "sg-0a1b2c3d4e",
                    "name": "prod-api-ingress",
                    "ingress": [
                        {"protocol": "tcp", "port": 443, "cidr": "10.0.0.0/8", "description": "Internal HTTPS"},
                        {"protocol": "tcp", "port": 22, "cidr": "0.0.0.0/0", "description": "Temp debug SSH"},
                    ],
                }
            ],
            "s3_buckets": [
                {
                    "name": "acme-prod-ledger-archive",
                    "block_public_acls": False,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                    "encryption_enabled": True,
                    "tags": {"env": "prod", "owner": "temp-contractor"},
                }
            ],
            "iam_policies": [
                {
                    "name": "LedgerReadOnly",
                    "effect": "Allow",
                    "actions": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                    "principal": "arn:aws:iam::123456789012:role/ledger-reader",
                }
            ],
        },
        "azure": {
            "storage_accounts": [
                {
                    "name": "acmeprodblobs",
                    "public_access": True,
                    "min_tls_version": "TLS1_0",
                    "tags": {"cost_center": "cc-401", "tier": "gold", "ad_hoc_note": "migrated"},
                }
            ],
            "network_security_groups": [
                {
                    "name": "nsg-prod-web",
                    "firewall_enabled": True,
                    "rules": [
                        {"name": "allow-https", "priority": 100, "source_cidr": "10.0.0.0/8", "port": 443}
                    ],
                }
            ],
        },
        "gcp": {
            "gcs_buckets": [
                {
                    "name": "acme-gcp-analytics-raw",
                    "uniform_bucket_level_access": True,
                    "iam_bindings": [
                        {
                            "role": "roles/storage.objectViewer",
                            "members": [
                                "serviceAccount:etl-runner@acme-prod.iam.gserviceaccount.com",
                                "allUsers",
                            ],
                        }
                    ],
                    "labels": {"team": "data-eng", "compliance": "soc2"},
                }
            ],
            "cloud_dns": {
                "zone": "prod-acme-internal",
                "records": [
                    {"name": "api.prod.acme.internal.", "type": "A", "ttl": 60, "rrdatas": ["10.10.1.15"]}
                ],
            },
        },
        "m365": {
            "conditional_access": {
                "require_mfa_admins": True,
                "block_legacy_auth": False,
                "allowed_tls_min": "TLSv1.0",
            },
            "tenant_metadata": {
                "display_name": "Acme Corp Production",
                "technical_contact": "secops@acme.example",
            },
        },
    }


def write_sample_fixtures(out_dir: str | Path) -> tuple[Path, Path]:
    """Write baseline.json and live.json into out_dir and return their paths."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    baseline_path = target_dir / "baseline.json"
    live_path = target_dir / "live.json"

    baseline_path.write_text(json.dumps(build_sample_baseline(), indent=2) + "\n", encoding="utf-8")
    live_path.write_text(json.dumps(build_sample_live(), indent=2) + "\n", encoding="utf-8")
    return baseline_path, live_path
