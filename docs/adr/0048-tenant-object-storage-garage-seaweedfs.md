# ADR 0048: S3 Object Storage for Platform and Tenants — Garage Default, SeaweedFS/Ceph RGW Upgrade Path

- Status: Accepted (Garage AGPL-3.0/Apache-2.0-compatible self-hosted S3 for small-to-medium installs; SeaweedFS Apache-2.0 for multi-tenant scale)
- Date: 2026-12-11

## Context

Swirl Cloud needs an in-cluster S3-compatible object store for both platform
needs (Barman PostgreSQL WAL archiving, backups, GitLab artifacts/LFS, model
weights) and tenant buckets (`TODO.md` §31, §54). MinIO's community edition
moved to source-only maintenance in late 2025 and its repository was archived
in 2026, ruling it out for new deployments.

| Candidate | Licence | Strengths | Trade-offs |
| --- | --- | --- | --- |
| **Garage** (Deuxfleurs, France) | AGPL-3.0 | EU-maintained (France), tiny memory footprint (~100–256 MiB), built-in multi-site geo-replication, native S3 API, per-key bucket permissions & quotas | No S3 Object Lock / WORM retention yet; smaller ecosystem for massive multi-PB clusters |
| **SeaweedFS** | Apache-2.0 | Permissive licence, high throughput, S3 API + versioning + lifecycle + IAM/buckets, scales to large clusters | More moving parts (master, volume, filer, S3 gateway) than Garage |
| **Ceph RGW** | LGPL-2.1 / LGPL-3.0 | Full enterprise S3 (Object Lock, lifecycle, multi-tenancy) | Heavy memory/disk overhead; justified only on 6+ storage-node clusters |

## Decision

1. **Adopt Garage as the lightweight EU-sovereign default S3 engine** for
   single-server and 3-node self-hosted installations (minimal RAM footprint,
   French open-source maintainer, fits the 16 GiB light profile).
2. **Adopt SeaweedFS (Apache-2.0) as the permissive-licence multi-tenant S3
   tier** for partner/commercial hosted installations where Apache-2.0 and full
   S3 versioning/lifecycle/bucket policies are required.
3. **Keep the control-plane interface storage-engine agnostic** via Kubernetes
   COSI (`objectstorage.k8s.io/v1alpha1` `BucketClaim`) rendered by
   `scripts/lib/cozystack_driver.py`, so switching `bucketClassName` between
   `swirl-s3-garage`, `swirl-s3-seaweedfs`, or `swirl-s3-ceph` requires zero
   API or application contract changes.
4. **Ransomware retention lock (WORM):** until the in-cluster store supports
   verified S3 Object Lock, off-site retention-locked backups (§37) target an
   external EU Object-Lock-capable S3 bucket.

## Consequences

- Eliminates MinIO dependency cleanly while keeping a single COSI `BucketClaim`
  contract across all installation sizes.
- Matches both Swirl Cloud's EU sovereignty goals (Garage) and commercial
  partner licence hygiene (SeaweedFS Apache-2.0).
