# Agentic DevOps with Swirl Cloud MCP & Sovereign Audit Trail

Swirl Cloud ships a read-only-first **Model Context Protocol (MCP)** server
([`scripts/cloud-mcp.py`](../../scripts/cloud-mcp.py)) so AI coding agents
(Claude Code, Cursor, Codex, Antigravity) can inspect infrastructure, quotas,
metering, manifests, and audit events—and optionally create **non-prod
sandbox** resources—under strict, cryptographically sealed governance.

## Security Model (One Decision Point)

- **Hashed scoped API keys:** Create an `agent` role key via `swirl-cli.py key create`
  or `POST /v1/projects/{org}/{project}/keys`. Only its SHA-256 hash is stored;
  pass the plaintext token exclusively through the `SWIRL_CLOUD_API_KEY`
  environment variable (never on a command line).
- **Read-only by default:** Agent keys cannot mutate any resource unless
  `allowed_actions` explicitly includes `resource.create`.
- **Hard `prod` & release-freeze guardrails:** `cloud_control_plane.authorize()`
  unconditionally refuses `env=prod` mutations for `agent` tokens and enforces
  active release freezes identically across the HTTP API, CLI, OpenTofu, and MCP.
- **Sovereign audit trail:** Every allowed and denied MCP call is written to
  `audit_events`, filterable via `GET /v1/projects/{org}/{project}/events?role=agent`,
  and sealed daily into SHA-256 hash-chained `MANIFEST.json` directories via
  [`scripts/lib/cloud_evidence.py`](../../scripts/lib/cloud_evidence.py).

## Client Configuration (Claude Code / Cursor / Codex)

Add Swirl Cloud to your MCP client configuration (`.mcp.json` or IDE MCP
settings):

```json
{
  "mcpServers": {
    "swirl-cloud": {
      "command": "python3",
      "args": [
        "/path/to/swirl-cloud/scripts/cloud-mcp.py",
        "--db",
        "/var/lib/swirl-cloud/control-plane.sqlite3"
      ],
      "env": {
        "SWIRL_CLOUD_API_KEY": "${SWIRL_CLOUD_API_KEY}"
      }
    }
  }
}
```

## Available MCP Tools

| Tool | Scope | Purpose |
| --- | --- | --- |
| `swirl_list_sizes` | Read-only | Inspect canonical sizes with active enterprise rate-card overrides and currency |
| `swirl_get_rate_card` | Read-only | Read the active enterprise rate card (currency, metering/AI rates, size overrides) |
| `swirl_driver_capabilities` | Read-only | Report installed IaaS operators/CRDs vs missing APIs for `--driver kubectl` |
| `swirl_drift_status` | Read-only | Inspect the latest scheduled control-plane drift sweep (in-sync, missing, orphaned) |
| `swirl_render_golden_image_manifests` | Read-only | Render digest-pinned CDI `DataVolume` + `DataSource` manifests for golden VM images |
| `swirl_list_resources` | Read-only | List VMs, DBs, VPCs, Kamaji clusters, buckets, Valkey, ClickHouse |
| `swirl_get_quota` | Read-only | Inspect project resource limits, current usage, and EUR ceiling |
| `swirl_get_metering` | Read-only | Read exact relational resource-hour usage and accrued EUR |
| `swirl_list_events` | Read-only | Read append-only project audit log (including prior agent calls) |
| `swirl_render_manifests` | Read-only | Inspect Cozystack/Kubernetes manifests for a resource in scope |
| `swirl_list_hosts` | Read-only | Check enrolled hypervisor hosts and available capacity |
| `swirl_create_sandbox_resource` | Scoped write (non-prod only) | Provision a `sandbox`/`int` preview resource; `prod` is always refused |

## Live Read-Only Infrastructure & SRE Diagnostics Tools (`835` Tools)

When started with `--api-url` (or `SWIRL_CLOUD_API_URL`) pointing at a live
`cloud-control-plane` instance, `scripts/cloud-mcp.py` exposes **835 strictly
read-only `swirl_live_*` MCP tools** mapped 1:1 to `GET /v1/live/*` endpoints.
These tools allow AI agents to diagnose live cluster, storage, network,
security, observability, GitOps, FinOps, and bare-metal host health without
holding cluster credentials or mutating state:

- **Strict read-only guarantee:** every `swirl_live_*` tool issues `GET`
  requests only, never reads Kubernetes `Secret` payloads or Vault plaintext
  values, and authenticates through `SWIRL_CLOUD_API_KEY`.
- **Domain coverage:** Kubernetes workloads (probes, QoS, OOM history,
  rollouts, DaemonSets/StatefulSets/CronJobs, initContainers), Longhorn & PVC
  storage (capacity, thin-provisioning, backups, RPO, reclaim policies),
  networking (Services, Endpoints blackholes, Ingress TLS & duplicate-route
  detection, NetworkPolicy coverage & egress rules), security posture (PSS,
  seccomp, non-root, capabilities, privileged/hostPath/hostNetwork watchdogs,
  CIS checks), Prometheus & Alertmanager observability (scrape target health,
  TSDB WAL/compactions/head cardinality, PromQL concurrency, silences), Argo CD
  & GitLab GitOps velocity, FinOps metering, bare-metal Linux host telemetry
  (CPU/IRQ/load, memory/PageTables/swap, disk IOPS/latency, conntrack/TCP/ARP/ICMP,
  thermals, FDs & entropy), and SHA-256 executive attestation seals.

### Remote Live Mode Configuration

```json
{
  "mcpServers": {
    "swirl-cloud-live": {
      "command": "python3",
      "args": [
        "/path/to/swirl-cloud/scripts/cloud-mcp.py",
        "--api-url",
        "https://cloud.example.com"
      ],
      "env": {
        "SWIRL_CLOUD_API_KEY": "${SWIRL_CLOUD_API_KEY}"
      }
    }
  }
}
```

## Quick Local Trial

```bash
python3 scripts/swirl-dev.py --state-dir /tmp/swirl-dev-sandbox
export SWIRL_CLOUD_API_KEY="$(cat /tmp/swirl-dev-sandbox/keys/mcp-readonly.key)"
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' \
  | python3 scripts/cloud-mcp.py --db /tmp/swirl-dev-sandbox/control-plane.sqlite3
```
