# ADR 0059: Staff Endpoint Backup — Kopia vs. UrBackup

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** [ADR 0048](0048-tenant-object-storage-garage-seaweedfs.md)

## Context

Staff laptops hold local documents and working directories that exist nowhere
else. File synchronization tools (such as Nextcloud Desktop) immediately
replicate ransomware-encrypted files to the server, destroying the previous
good copy. Swirl Cloud needs an opt-in staff computer backup capability (§48)
with:

1. **Client-side encryption** before data leaves the laptop.
2. **Ransomware immutability** — a compromised device must never be able to
   delete or overwrite prior backup snapshots.
3. **Object-storage backing** on Swirl Cloud's S3 service (Garage / SeaweedFS)
   with WORM / Object-Lock retention.
4. **Central fleet health** — IT support sees per-device last-backup age and
   Prometheus fires an alert if any enrolled laptop has not backed up in 7 days.

## Options Considered

### Option A: Kopia (`Apache-2.0`) in Repository Server Mode

- **Pros:**
  - Permissive `Apache-2.0` licence.
  - Native client-side AEAD encryption (AES-256-GCM / ChaCha20-Poly1305) with
    content-addressed deduplication and compression.
  - `kopia server` issues per-device credentials with **append-only ACLs**:
    laptops may create snapshots and restore their own files, while `delete` and
    maintenance/pruning permissions stay exclusively on the server side.
  - Writes directly to Swirl Cloud's S3 Object-Lock buckets (`COMPLIANCE` /
    `GOVERNANCE` retention), eliminating bespoke local RAID/ZFS dependencies.
  - Native Linux, macOS, and Windows clients (CLI + tray UI) and built-in
    Prometheus metrics endpoint for per-source snapshot age alerts.
- **Cons:**
  - Does not perform bare-metal Windows disk-image cloning (file-level backup
    only — acceptable because managed laptops are reprovisioned from MDM/OS
    images and only user data needs point-in-time recovery).

### Option B: UrBackup (`AGPL-3.0`)

- **Pros:**
  - Mature status dashboard per client and full Windows image backup support.
- **Cons:**
  - Expects local POSIX/ZFS/Btrfs server storage rather than native S3
    Object-Lock buckets, complicating multi-node HA and off-site replication.
  - `AGPL-3.0` adds copyleft distribution obligations for hosted MSP/partner
    editions compared with `Apache-2.0`.

## Decision

Adopt **Kopia** (`Apache-2.0`) in `kopia server` repository mode as Swirl
Cloud's staff computer backup service:

1. **Storage:** backed by a dedicated WORM/Object-Lock S3 bucket on Swirl Cloud
   object storage (`retention >= 30 days`).
2. **Ransomware boundary:** each enrolled laptop authenticates with a unique
   per-device Kopia server credential restricted to snapshot creation and
   read-only restore; snapshot deletion and retention changes require platform
   administrator credentials.
3. **Access & identity:** reachable exclusively over the staff VPN (§45) or
   enrolled device mTLS, with the IT support status UI gated behind Keycloak SSO.
4. **Monitoring:** scrape Kopia server metrics in Prometheus and alert
   (`StaffDeviceBackupStale`) whenever any active device exceeds 7 days without a
   successful snapshot.

## Consequences

- A folder deleted or ransomware-encrypted on a staff laptop can be restored
  onto a replacement machine without exposing plaintext user files to storage
  administrators.
- Bare-metal OS image recovery remains out of scope and is handled by device
  enrollment / MDM playbooks (§37).
