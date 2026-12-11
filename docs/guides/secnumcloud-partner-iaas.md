# Deploying Swirl Cloud on an ANSSI SecNumCloud-Qualified IaaS Zone

To serve regulated French public-sector, health (HDS), and financial (DORA)
customers without waiting years to certify custom data centers, Swirl Cloud
supports installing with `SOVEREIGNTY_MODE=strict` on top of an **ANSSI
SecNumCloud 3.2-qualified IaaS zone** (such as 3DS Outscale, Cloud Temple, or
OVHcloud SecNumCloud).

## Required `SOVEREIGNTY_MODE=strict` Settings

Verify your installation config offline before deployment with
[`scripts/verify-sovereignty-strict.py`](../../scripts/verify-sovereignty-strict.py):

```env
SOVEREIGNTY_MODE=strict
IAAS_PROVIDER=3ds-outscale
DATA_COUNTRY=FR
BACKUP_COUNTRY=FR
TLS_SOURCE=acme
K3S_NODE_TRANSPORT=wireguard
IMAGE_MIRROR_REGISTRY=registry.internal.eu.example
GITHUB_MIRROR_ENABLED=false
OUTAGE_WATCH_CLOUDFLARE=false
```

```bash
python3 scripts/verify-sovereignty-strict.py --config /path/to/strict.env --json
```

In `strict` mode:
- Non-EU SaaS edges (`TLS_SOURCE=cloudflare`, `K3S_NODE_TRANSPORT=tailscale`,
  `GITHUB_MIRROR_ENABLED=true`, `OUTAGE_WATCH_CLOUDFLARE=true`) are **refused**.
- All container images and vulnerability databases are pulled through the
  installation's EU `IMAGE_MIRROR_REGISTRY` (or offline release bundle).
- Off-site encrypted backups (`restic` + encrypted Longhorn volume backup
  gateway) target EU-located S3/NFS storage inside the qualified zone or a
  second EU site.

## Shared Responsibility Matrix

| Layer | ANSSI SecNumCloud IaaS Partner | Swirl Cloud Platform | Customer / Tenant |
| --- | --- | --- | --- |
| Physical data center, power, cooling, physical access, media destruction | **Owns** (covered by SecNumCloud qualification) | — | — |
| Hypervisor hardware, firmware, IaaS network fabric & private VPC isolation | **Owns** | Consumes via private VPC / OpenTofu ([`scripts/generate-estate-tofu.py`](../../scripts/generate-estate-tofu.py)) | — |
| Node OS hardening, host firewall, WireGuard mesh, K3s control plane, etcd encryption | — | **Owns** (verified by `verify-platform.py --strict`) | — |
| Keycloak SSO/MFA, Vault KMS/Transit, External Secrets, PSS `restricted`, NetworkPolicies | — | **Owns** (automated controls in `k8s/files/compliance-controls.yaml`) | Configures tenant users & roles |
| Nightly tamper-evident audit seals, monthly Compliance Evidence pack, DORA register | — | **Owns** (`scripts/audit-seal.py`, `scripts/generate-dora-register.py`) | Submits to auditor/supervisor |
| Application code, business data classification, GDPR legal basis | — | Supplies policy guardrails & encrypted backups | **Owns** |
