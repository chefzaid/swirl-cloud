# Cloud Control Plane (Ubicloud-Style Engine Over Cozystack)

Swirl Cloud provisions owned, metered cloud resources through a durable
relational control plane ([ADR 0043](../adr/0043-cloud-control-plane-cozystack-ubicloud.md))
paired with a Cozystack-first Kubernetes manifest driver.

## Components

- **Size catalogue:** [`config/cloud-sizes.yaml`](../../config/cloud-sizes.yaml)
  defines fixed monthly EUR sizes for `vm`, `volume`, `postgres`, `kubernetes`,
  `bucket`, and `runner` (`scripts/lib/cloud_sizes.py`).
- **Control plane & durable job engine:**
  [`scripts/lib/cloud_control_plane.py`](../../scripts/lib/cloud_control_plane.py)
  stores desired/actual state, typed resource IDs (`vm_`, `net_`, `vol_`, `pg_`,
  `k8s_`, `bkt_`, `fw_`, `run_`), atomic project quotas and monthly EUR ceilings,
  idempotency keys, single-policy-point RBAC (`owner`, `admin`, `developer`,
  `viewer`, `billing`, `agent`), append-only audit events, exact relational
  resource-hour metering, lease-based crash-resumable jobs, and drift sweeps.
- **Cozystack manifest driver:**
  [`scripts/lib/cozystack_driver.py`](../../scripts/lib/cozystack_driver.py)
  renders declarative manifests for KubeVirt (`VirtualMachine`,
  `VirtualMachineInstance`), Kube-OVN (`Subnet` + project isolation
  `NetworkPolicy`), PVCs (`longhorn` / `linstor-nvme`), CloudNativePG (`Cluster`
  with Barman S3 PITR), Kamaji (`TenantControlPlane` + Cluster API
  `MachineDeployment`), and COSI (`BucketClaim`).
- **Versioned HTTP API:** [`scripts/cloud-api.py`](../../scripts/cloud-api.py)
  serves `/v1/*` and publishes OpenAPI 3.1 at `/v1/openapi.json`.
- **CLI:** [`scripts/swirl-cli.py`](../../scripts/swirl-cli.py) drives the
  control plane for local evaluation, manifest rendering, reconciliation,
  metering, audit inspection, and drift checks.
- **MCP Server (Agentic DevOps):** [`scripts/cloud-mcp.py`](../../scripts/cloud-mcp.py)
  speaks JSON-RPC 2.0 over stdio for AI coding agents (Claude Code, Cursor,
  Codex). Authenticates via `SWIRL_CLOUD_API_KEY`, defaults to read-only,
  refuses `prod` mutations, and records every allowed or denied call in
  `audit_events`.

## Quick start (5-minute local sandbox)

```bash
python3 scripts/swirl-dev.py --state-dir /tmp/swirl-dev-sandbox --serve --port 8090
```

`scripts/swirl-dev.py` enrolls two simulated EU hypervisor hosts, seeds a full
demo project (VPC, volume, KubeVirt VM, firewall, HA PostgreSQL with PITR,
Kamaji Kubernetes, S3 bucket, CI runner), writes mode `0600` developer and
read-only MCP keys, exports ready-to-apply Cozystack YAML and OpenTofu HCL
(`exports/main.tf`), and optionally serves `/v1/openapi.json` and `/v1/metrics`
on `127.0.0.1`.

Or drive individual steps with `scripts/swirl-cli.py`:

```bash
DB=/tmp/swirl-cloud.db
python3 scripts/swirl-cli.py --db "$DB" sizes
python3 scripts/swirl-cli.py --db "$DB" --org acme --project web network create --name main --cidr 10.240.1.0/24
python3 scripts/swirl-cli.py --db "$DB" --org acme --project web volume create --name data --size vol-replicated-20
python3 scripts/swirl-cli.py --db "$DB" --org acme --project web vm create --name api-1 --size vm-standard-2 --network net_... --volume vol_...
python3 scripts/swirl-cli.py --db "$DB" reconcile
python3 scripts/swirl-cli.py --db "$DB" render vm_...
python3 scripts/swirl-cli.py --db "$DB" --org acme --project web meter --role billing
```

## Verification

```bash
python3 tests/test-cloud-sizes.py
python3 tests/test-cloud-control-plane.py
```
