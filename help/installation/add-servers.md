---
title: Add servers and turn on high availability
description: Add worker or control-plane servers over a private network, check the enrollment, and plan the move to high availability.
order: 4
updated: 2026-12-06
---

Swirl Cloud starts on one server. Add servers when the [capacity dashboard](../operations/capacity-and-costs.md) shows you need more room, or when you want the platform to survive the loss of a server. You enroll new servers from the first one over SSH and a private network, during installation or at any time afterwards. Extra servers add capacity; making the shared services redundant is a separate step, the high-availability profile, summarized at the end of this page.

## Workers or control planes

| | Control plane | Worker |
| --- | --- | --- |
| Runs | The Kubernetes API and the cluster database (embedded etcd); also workloads when schedulable | Application and platform workloads |
| Count | Odd: 1, 3, 5… A majority must stay up | Any number |
| Add it to | Survive the loss of a control plane (three or more) | Add capacity, or keep control planes free of workloads |
| Host controls | UFW and Lynis | UFW |

Both roles get the AppArmor profile, the registry mirror and the storage prerequisites. Added servers get no public inbound access, Fail2ban or CrowdSec: only the first server is exposed. Without workers, control planes must stay schedulable. With workers, you can make control planes *controller-only*, so they run no application workloads.

## Before you add a server

Each new server needs:

- Debian or Ubuntu, a unique host name and a unique private address;
- SSH key access from the first server, with `root` or passwordless `sudo`;
- console or rescue access from your provider, in case a network change goes wrong;
- the same private network as the existing servers (below).

Enrollment proves that private SSH works before it closes the provider-facing path with the firewall.

## Choose a private node network

Traffic between servers stays on a private network: an OVHcloud vRack, an encrypted Tailscale network or a trusted LAN. Pick one transport for the whole cluster:

| Transport | Use when | Prepare |
| --- | --- | --- |
| OVHcloud vRack | Every server is an eligible OVHcloud Dedicated Server | An active vRack, attached interfaces, an unused private (RFC 1918) subnet and one address per server |
| Tailscale | Servers span providers, locations or unrelated networks | A tailnet and a short-lived personal API access token |
| Local LAN | Every server is on one on-premises network | A fixed private address per server and a trusted node range |

### OVHcloud vRack

Activate a vRack in the OVHcloud Control Panel and note each server's service name, its private network interface (name or MAC address) and the private address you give it. Attach the servers yourself in the Control Panel, or let the installer attach them through the OVHcloud API. For API attachment, create temporary API credentials limited to these rights, and revoke them after enrollment:

```text
GET  /vrack
GET  /vrack/*
POST /vrack/*/dedicatedServerInterface
GET  /dedicated/server/*/networking
```

The installer configures the private interface (Netplan or ifupdown) and keeps the public route. See the [OVHcloud documentation](https://docs.ovhcloud.com/).

### Tailscale

Use an Owner, Admin or Network admin account of your tailnet, because the installer changes the tailnet policy and device tags. Under **Settings → Keys**, generate a personal API access token (`tskey-api-…`, not a device auth key) with the shortest practical expiry. The installer issues one-use tagged device keys itself, merges the cluster's tags and grants into your tailnet policy, and limits cluster database traffic to control planes. Revoke the token afterwards. See the [Tailscale documentation](https://tailscale.com/kb).

### Local LAN

Connect every server to the same switch, VLAN or router, and give each a fixed private address (static, or a DHCP reservation): Kubernetes breaks if node addresses change. Choose the trusted node range carefully, because every address in it can reach the Kubernetes API, the cluster database and storage ports. Prefer a dedicated VLAN or a narrow range without laptops, phones or IoT devices. The installer changes no host networking in LAN mode.

## Enroll servers

### During installation

In express setup, answer **Yes** to "Add more servers to this cluster during installation?". Give the final number of control planes (including the first server), the total number of servers, the transport and the new servers: SSH targets such as `admin@host-02` for Tailscale, or private addresses for vRack and LAN, plus the first server's private address and the trusted range (for Tailscale, the API token instead). With several control planes on vRack or LAN, also give an unused address in that range for the Kubernetes API (see below). The installer enrolls them after the first server is ready.

### From the setup hub

On the first server, run `./install.sh` and choose **Add servers**:

- **Enroll new control planes from this server over SSH**
- **Enroll new workers from this server over SSH**
- **Join THIS machine to an existing cluster**, run on the new server itself.

The hub reuses the transport saved in your input file.

### From the command line

Remote enrollment from an existing control plane is recommended: it checks readiness, quorum, scheduling and storage for you.

```bash
# Expand one control plane to three:
./add-node.sh --role control-plane --mode remote --count 2

# Add two workers:
./add-node.sh --role worker --mode remote --count 2
```

`--count` is the number of servers to add; you are then asked for each one. To run without questions, list the servers. For example, two control planes on vRack:

```bash
./add-node.sh --role control-plane --mode remote --transport vrack \
  --ips 10.40.0.12,10.40.0.13 --server-url https://10.40.0.10:6443 \
  --node-network-cidr 10.40.0.0/24 --api-vip 10.40.0.5 --ssh-user admin \
  --control-plane-schedulable preserve --non-interactive
```

| Option | Meaning |
| --- | --- |
| `--role control-plane\|worker`, `--mode remote\|local` | What the new server does, and where the assistant runs. |
| `--count N` | Number of new servers to ask for. |
| `--transport vrack\|tailscale\|lan` | Private network. |
| `--ips CSV` / `--hosts CSV` | Prepared vRack or LAN addresses, or Tailscale SSH targets (`admin@host-02,admin@host-03`). |
| `--server-url URL` | Any registered control plane's private API address. |
| `--node-network-cidr CIDR` | Trusted private range. |
| `--api-vip IP` | Control planes on vRack or LAN: unused address for the Kubernetes API. |
| `--ssh-user`, `--ssh-port`, `--identity-file` | SSH access to the new servers. |
| `--labels CSV`, `--taints CSV` | Extra Kubernetes labels or taints for the new servers. |
| `--control-plane-schedulable true\|false\|preserve` | Whether control planes run workloads afterwards. |
| `--non-interactive` (or `--yes`) | Fail instead of asking; implied by `--ips` and `--hosts`. |

For workers, use the same options without `--api-vip`. `./add-node.sh --role <role> --mode <mode> --help` lists every option.

A *local join* (`--mode local`, run on the new server) joins only that machine. It needs the join token from an existing control plane, pasted at a hidden prompt or given with `--token-stdin` (the `--help` output shows how to read it). A local control-plane join also needs the exact Kubernetes version of the existing servers, and a cluster already converted to embedded etcd. Prefer remote mode: local mode cannot convert the cluster database or check the final membership.

## What enrollment checks and changes

- The final control-plane count must be odd; servers join one at a time, and each must become `Ready`.
- Names, roles and private addresses are verified; conflicting roles or identities are rejected. Servers that already joined with matching details are checked and reused, so you can rerun a failed batch with the same list. Never reset or reinstall registered servers.
- New servers get the exact Kubernetes version of the cluster.
- The first additional control plane converts a single-server cluster from SQLite to embedded etcd, after backing up its database and credentials to a root-only directory under `/var/backups/swirl-cloud`.
- Join credentials travel over standard input, never in command arguments or files.
- Private SSH is proved before the firewall closes the provider-facing path. Afterwards, added servers accept SSH only from control planes' private addresses: sign in to the first server over SSH, then from there run, for example, `ssh admin@10.40.0.20`.
- Scheduling and storage are reconciled for the new topology.

## Roles, labels and scheduling

Each server is labelled `node.swirl-cloud.io/role` (`control-plane` or `worker`) and `node.swirl-cloud.io/exposure` (the first server's exposure, `internet` or `local`; always `local` for added servers), and records its SSH account. Add your own labels and taints with `--labels` and `--taints`.

New control planes inherit the cluster's scheduling policy. When workers join a cluster whose control planes run workloads, interactive runs offer controller-only mode; unattended runs need an explicit `--control-plane-schedulable`.

Outside high availability, the storage profile sets how many copies of each volume Longhorn keeps. Storage nodes are the workers, or the control planes when there are no workers:

| Profile | Copies | Usable disk space | Survives |
| --- | ---: | --- | --- |
| `capacity` | 1 | All of it | Nothing: only backups protect a lost disk or server |
| `two-copies` | 2 | About half | The loss of one server |
| `three-copies` | 3 | About a third | The loss of two servers; required by high availability |

Without a choice, one storage node gets `capacity`, two get `two-copies` and three or more `three-copies`. Set it under **Storage** in the hub's advanced setup. Copy counts are only ever raised; reducing them is a separate storage task.

## Check the result

```bash
kubectl get nodes -o wide
./install.sh --status
```

Every server must be `Ready`, and the status report free of failures. After control-plane membership changes, refresh the private SSH rules from a surviving control plane, using its own private address:

```bash
./scripts/reconcile-control-plane-access.sh \
  --node-network-cidr 10.40.0.0/24 --control-plane-ip 10.40.0.12 --ssh-user admin
```

## The Kubernetes API endpoint

With three or more control planes, all of them serve one private API address, so `kubectl` and new servers keep working when one control plane is down:

- **vRack or LAN:** the unused address you gave (`--api-vip`) floats between control planes; it moves when its holder stops or its API is not ready.
- **Tailscale:** a Tailscale Service. It needs Tailscale Services enabled in your tailnet and Tailscale 1.86 or later on the control planes.

The address is reachable only inside the node network. To use it, sign in to the first server over SSH and run `kubectl` there (or go on from it to another control plane's private address), or use a Tailscale device of an administrator.

## Turn on high availability

Adding control planes alone replicates no shared service. The opt-in high-availability profile aims to survive the loss of one server while the others keep quorum and capacity. It is not site disaster recovery, it does not replace off-site backups, and it is not yet drill-tested on three servers.

| Component | With high availability |
| --- | --- |
| Kubernetes | Three or more control planes behind the floating API address |
| Public ingress | Traefik with a Cloudflare Tunnel connector on each control plane; public DNS points to the tunnel |
| PostgreSQL, Kafka, Vault | Three-member replicated clusters on different servers |
| Redis, CoreDNS, External Secrets, Keycloak, Argo CD | Replicated |
| GitLab, SonarQube, Odoo and other single-instance tools | Restart elsewhere after a failure, with an outage |
| Your applications | Each repository chooses its own availability |

You need at least three `Ready` control planes and three storage-capable servers on the same private network (with controller-only control planes, at least three workers), enough capacity on the remaining servers to carry the load of a failed one, and a Cloudflare token with **Cloudflare Tunnel Edit**. Activate in this order, in maintenance windows for the data moves and the switch to the tunnel:

1. Install normally and enroll the extra servers, leaving high availability off.
2. Migrate PostgreSQL to its replicated cluster.
3. Migrate Kafka to its three-node quorum.
4. Migrate Vault to three voters and distribute its recovery material.
5. Turn on the shared profile with `HIGH_AVAILABILITY_ENABLED=true`, the reviewed profile file in `PLATFORM_HA_VALUES_FILE`, the Cloudflare inputs and the final server counts, then run `./install-control-plane.sh --yes` (or `ansible-playbook -i ansible/inventory ansible/deploy.yml -e configure_cloudflare=true` on an installed platform).
6. Turn on availability for each application in its own repository.

Then check placement, quorum and storage copies with the readiness command below. It is read-only: it changes nothing and powers off no server.

```bash
python3 scripts/verify-high-availability.py
```

The controlled one-server failure drill is a separate manual step that you run afterwards, in a maintenance window. [High availability](../operations/high-availability.md) describes each step, the checks and the drill in detail.

## Learn more

- [High availability](../operations/high-availability.md)
- [Capacity, sizing and cost reporting](../operations/capacity-and-costs.md)
- [Run the installer](install.md)
- [Kubernetes documentation](https://kubernetes.io/docs/)
- [Longhorn documentation](https://longhorn.io/docs/)
- [Tailscale documentation](https://tailscale.com/kb)
