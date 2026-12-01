# Cloud Drift & Remediation Report

- **Baseline:** `baseline.json`
- **Live:** `live.json`
- **Total Drift Findings:** 12
- **Minimal Remediation Patch Ops:** 12

## Severity Summary

| Severity | Count |
| :--- | ---: |
| **CRITICAL** | 4 |
| **HIGH** | 4 |
| **MEDIUM** | 1 |
| **LOW** | 3 |
| **TOTAL** | **12** |

## Drift Findings

| Severity | Op | JSON Pointer | Reason | Live | Baseline |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | `replace` | `/aws/s3_buckets/0/block_public_acls` | Critical security control disabled in live state (block_public_acls=false) | `false` | `true` |
| **CRITICAL** | `replace` | `/aws/security_groups/0/ingress/1/cidr` | Open-world CIDR ingress/egress introduced (0.0.0.0/0) | `"0.0.0.0/0"` | `"10.20.0.0/16"` |
| **CRITICAL** | `replace` | `/azure/storage_accounts/0/public_access` | Public exposure flag enabled in live state (public_access=true) | `true` | `false` |
| **CRITICAL** | `remove` | `/gcp/gcs_buckets/0/iam_bindings/0/members/1` | Wildcard/public principal introduced (allUsers) | `"allUsers"` | `null` |
| **HIGH** | `remove` | `/aws/iam_policies/0/actions/2` | IAM, authentication, or transport security configuration drift | `"s3:PutObject"` | `null` |
| **HIGH** | `replace` | `/azure/storage_accounts/0/min_tls_version` | IAM, authentication, or transport security configuration drift | `"TLS1_0"` | `"TLS1_2"` |
| **HIGH** | `replace` | `/m365/conditional_access/allowed_tls_min` | IAM, authentication, or transport security configuration drift | `"TLSv1.0"` | `"TLSv1.2"` |
| **HIGH** | `replace` | `/m365/conditional_access/block_legacy_auth` | IAM, authentication, or transport security configuration drift | `false` | `true` |
| **MEDIUM** | `replace` | `/gcp/cloud_dns/records/0/ttl` | Resource configuration drift | `60` | `300` |
| **LOW** | `replace` | `/aws/s3_buckets/0/tags/owner` | Metadata, tag, or label drift | `"temp-contractor"` | `"platform-sec"` |
| **LOW** | `replace` | `/aws/security_groups/0/ingress/1/description` | Metadata, tag, or label drift | `"Temp debug SSH"` | `"Bastion SSH"` |
| **LOW** | `remove` | `/azure/storage_accounts/0/tags/ad_hoc_note` | Metadata, tag, or label drift | `"migrated"` | `null` |

## Minimal RFC 6902 Remediation Patch

```json
[
  {
    "op": "replace",
    "path": "/aws/security_groups/0/ingress/1/cidr",
    "value": "10.20.0.0/16"
  },
  {
    "op": "replace",
    "path": "/aws/security_groups/0/ingress/1/description",
    "value": "Bastion SSH"
  },
  {
    "op": "replace",
    "path": "/aws/s3_buckets/0/block_public_acls",
    "value": true
  },
  {
    "op": "replace",
    "path": "/aws/s3_buckets/0/tags/owner",
    "value": "platform-sec"
  },
  {
    "op": "remove",
    "path": "/aws/iam_policies/0/actions/2"
  },
  {
    "op": "replace",
    "path": "/azure/storage_accounts/0/public_access",
    "value": false
  },
  {
    "op": "replace",
    "path": "/azure/storage_accounts/0/min_tls_version",
    "value": "TLS1_2"
  },
  {
    "op": "remove",
    "path": "/azure/storage_accounts/0/tags/ad_hoc_note"
  },
  {
    "op": "remove",
    "path": "/gcp/gcs_buckets/0/iam_bindings/0/members/1"
  },
  {
    "op": "replace",
    "path": "/gcp/cloud_dns/records/0/ttl",
    "value": 300
  },
  {
    "op": "replace",
    "path": "/m365/conditional_access/block_legacy_auth",
    "value": true
  },
  {
    "op": "replace",
    "path": "/m365/conditional_access/allowed_tls_min",
    "value": "TLSv1.2"
  }
]
```
