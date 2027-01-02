---
title: "Console: European bare-metal dedicated servers"
description: Compare, order, or adopt dedicated EU servers across OVHcloud, Scaleway, Hetzner, Leaseweb, Ikoula, IONOS, Contabo, and Redfish BYO racks.
order: 10
updated: 2027-01-02
---

Swirl Cloud is built for **real physical dedicated servers in Europe**, not hyperscaler VM clouds. Open **EU Bare-Metal Provisioner** (`G` then `B`) in the Web Console to compare hardware across eight European hosters, check cross-provider resilience, provision or adopt servers with strict EUR spend guardrails, gate new hardware through a burn-in check, and decommission servers with SHA-256 cryptographic destruction certificates.

## Supported European dedicated-server providers

All eight adapters enforce EU/EEA datacenters only and keep provider API credentials strictly in HashiCorp Vault (`secret/data/infra/baremetal-providers/<provider>` — never in SQLite, Git, or logs):

- **OVHcloud Baremetal** (`FR`/`DE`/`PL` — `GRA`, `RBX`, `SBG`, `LIM`, `WAW`): vRack L2 VLANs, Additional IPs, IPMI KVM, ISO 27001 / HDS / SecNumCloud-adjacent.
- **Scaleway Bare Metal** (`FR`/`NL`/`PL` — `fr-par-1/2`, `nl-ams-1`, `pl-waw-2`): Elastic Metal & Dedibox, Private Networks L2, BMC KVM-over-IP.
- **Hetzner Dedicated** (`DE`/`FI` — `FSN1`, `NBG1`, `HEL1`): Robot API, **live Server Auction (Serverbörse)** zero-setup-fee bargain feed, vSwitch L2 VLAN, `installimage` unattended RAID/LUKS, Rescue System.
- **Leaseweb Bare Metal** (`NL`/`DE` — `AMS-01`, `FRA-10`): 10–25 Gbps uplinks, Private Networking VLAN, IPMI/iDRAC/iLO.
- **Ikoula Dedicated** (`FR` — `RMS1` Reims): French sovereign ISO 27001 / HDS dedicated servers.
- **IONOS Bare Metal** (`DE`/`FR`/`ES` — `de/fra`, `de/txl`, `fr/par`, `es/vit`): ISO 27001 / BSI C5 dedicated servers and Private LAN.
- **Contabo Bare Metal** (`DE` — `EU-NUE`, `EU-MUC`, `EU-DUS`): high-RAM/NVMe dedicated value servers.
- **Generic Colocation / BYO Bare Metal** (`redfish-byo`): DMTF Redfish v1 + IPMI SOL + iPXE netboot for customer-owned racks.

## Five-tab Console workflow

1. **Metal Radar & Auction:** filter offerings by hoster, EU country, GPU, ECC RAM, zero setup fee, or click **Fetch Live Hetzner Auction** to pull current Serverbörse deals; save persistent **Auction Watchlists** with EUR ceilings, CPU/RAM minimums, and DC affinity to rank top bargains (`0–100` deal score); rank by `€/month`, `€/core`, `€/GiB RAM`, or delivery ETA, or open **TCO Benchmark** to compare 12–36 month EU bare-metal TCO side-by-side against hyperscaler cloud pricing.
2. **Workload Auto-Matcher & Live Scale-Up Advisor:** choose a Swirl Cloud role (`Control Plane HA`, `KubeVirt Hypervisor`, `Longhorn NVMe Storage`, `Sovereign AI / GPU`, `Dedicated Client Tenant`, or `Off-Site DR Standby`), node count, and optional EUR cap to get exact allocatable RAM, N-1 survival, and Longhorn 30%-reserve storage headroom math — or open **Scale-Up Advisor** to connect live Kubernetes cluster headroom directly to anti-correlated EU dedicated server expansion candidates across a second European hoster.
3. **Sovereignty & Anti-Correlation Advisor:** scores your active dedicated fleet (`0–100`, Grade `A–F`), flags single-hoster, single-datacenter, or non-EU blast-radius concentration, and offers **Cluster Blueprints** (`ha-control-plane-3`, `cozystack-iaas-5`, `sovereign-ai-cluster`, `zero-lockin-dr-pair`) to dry-run and batch-provision Grade-A multi-hoster EU topologies in one click.
4. **Dedicated Fleet & Day-2 Cockpit:** inspect every ordered or adopted server, copy its **Bootstrap Kit** (cloud-init, `scripts/lib/node-enrollment.sh`, and secret-free OpenTofu HCL), inspect the fleet **L2 / WireGuard Plan** (vRack/RPN/vSwitch VLAN segments + cross-provider WireGuard mesh), open the **Failover & BGP Plan** (provider-native Floating/Failover IP & BGP Anycast mappings, Reverse-DNS PTR records, cross-hoster standby pairings, and declarative MetalLB `BGPPeer` / `BGPAdvertisement` YAML), open **Carbon & ESG** (EU datacenter grid carbon intensity `gCO2e/kWh`, provider PUE & renewable energy percentages, Scope 2/3 CO2e estimates, and hardware amortization for CSRD reporting), open **iPXE Netboot** (HTTPS-only secret-free `#!ipxe` boot menu and per-host PXE seed profiles for Ubuntu 24.04 LTS, Debian 12, Talos Linux, and diagnostic rescue RAMDisk across EU hosters and BYO colocation racks), open **3-2-1 Backup Plan** (anti-correlated cross-provider & cross-country EU WORM Object Lock S3/Restic backup target placement and estimated monthly EUR spend), open **SLA Credit Audit** (per-hoster incident ledger, measured 30-day availability vs. contractual SLA guarantees, automatic breach detection, and SHA-256 claimable EUR credit schedules), open **Latency & IXP** (EU inter-datacenter fiber RTT estimation, DE-CIX/France-IX/AMS-IX peering hub mapping, and synchronous etcd/Longhorn quorum vs. async DR replication verdicts), open **Renewals & Refresh** (per-server contract renewal dates, provider cancellation notice deadlines, 12-month commitment savings, and 36–48 month hardware refresh calendar), open **Migration Plan** (zero-downtime cross-hoster EU dedicated server replacement matching, monthly/annual EUR savings delta, and 6-step drain-to-wipe cutover runbooks), open **Benchmarks** (workload-weighted CPU, ECC RAM, NVMe I/O, and GPU hardware benchmark & `pts/EUR` value rankings across all 8 EU dedicated hosters), open **DR Drill** (simulate single-server, single-datacenter, or full-hoster EU outages with etcd quorum survival, surviving vCPU/RAM %, estimated RTO, and ordered failover runbooks), open **Budget Forecast** (project 6–60 month EU bare-metal spend, EU VAT, quarterly growth nodes, setup fees, and cumulative hyperscaler EUR savings), open **Firmware & BIOS** (audit DMTF Redfish/IPMI out-of-band BMC posture, UEFI Secure Boot, TPM 2.0, and CPU microcode hygiene across EU dedicated & BYO racks), open **Procurement RFP** (generate a multi-hoster EU dedicated server shortlist, 36-month EUR budget envelope, and SHA-256 sealed Markdown RFP document), open **Rack & PDU** (size 42U rack elevation, 230V A+B dual-PSU failover amps/kW against 80%-derated breakers, ToR switch/BMC ports, cooling BTU/h, and ASCII rack diagrams), open **Legal & Schrems II** (audit all 8 EU hosters for HQ jurisdiction, CLOUD Act exposure, GDPR Art. 28 DPA, SecNumCloud/BSI C5/ISO 27001/HDS certifications, and DORA exit readiness), open **Burn-In Matrix** (aggregate fleet-wide NVMe SMART pass rates, wear %, ECC errors, KVM readiness, and quarantined/RMA servers), open **WireGuard Mesh** (render zero-secret full-mesh `wg0.conf` peer templates with Vault KV boot key injection, configurable listen port/MTU, and automated key rotation commands), open **Readiness Seal** (produce a SHA-256 sealed 5-pillar executive certificate across anti-correlation, Schrems II law, firmware/Secure Boot, NVMe SMART burn-in, and zero-secret WireGuard mesh), open **Bandwidth & Egress** (audit unmetered/included EU dedicated server uplinks and calculate monthly/annual EUR egress savings vs. hyperscaler internet traffic fees), open **RAID & Longhorn** (size NVMe RAID-1/RAID-10/ZFS-mirror layouts, LUKS2 encryption, OS/etcd partitions, and Longhorn 30%-reserve replicated PVC capacity), **Export OpenTofu HCL**, export a role-grouped secret-free **Ansible Inventory** (`inventory-eu.ini` excluding quarantined hardware), open the **Compliance Report** (8-control ISO 27001, NIS2, DORA Art. 28, GDPR Art. 17 & 32 audit pack sealed with SHA-256), or open the **Maintenance Plan** (quorum-safe rolling OS/kernel/firmware upgrade waves that strictly protect Kubernetes etcd & Longhorn storage quorum), run the **Hardware Burn-In Gate** (NVMe SMART, wear `< 80%`, ECC RAM, `/dev/kvm`, NTP — auto-enrolling into `/v1/hosts` on pass or quarantining with a pre-filled provider RMA ticket on fail), run audited **Power / Rescue / OS Reinstall** actions (with optional live Vault-backed provider REST dispatch), open a time-boxed `<= 60 min` **BMC / KVM** session, or execute a **Safe Decommission & Cryptographic Wipe**.
5. **Providers, Vault & Wipe Certs:** bind write-only API keys into HashiCorp Vault (**Vault Keys**, never persisted in SQLite), adopt already-owned dedicated servers (**Sync Server**), configure per-provider monthly EUR budget ceilings and dual-person approval thresholds (orders exceeding the threshold require a distinct `approved_by` approver), and download SHA-256 sealed **ISO 27001 / GDPR Art. 17** media destruction certificates.

## CLI and read-only MCP parity

```bash
# Compare offerings and match a 3-node HA control plane
python3 scripts/swirl-cli.py baremetal offerings --sort-by eur_per_core
python3 scripts/swirl-cli.py baremetal recommend --role control-plane-ha --nodes 3

# Dry-run cost & bootstrap check against a live API
python3 scripts/swirl-cli.py --api-url https://cloud.example.eu baremetal provision \
  --provider hetzner --sku hetzner-auction-epyc-64g --hostname bm-fsn-01 --datacenter FSN1 --dry-run

# Inspect private L2/WireGuard mesh plan, fleet summary, blueprints & OpenTofu HCL
python3 scripts/swirl-cli.py baremetal summary
python3 scripts/swirl-cli.py baremetal blueprints
python3 scripts/swirl-cli.py baremetal blueprint-plan --blueprint ha-control-plane-3 --prefix prod-eu
python3 scripts/swirl-cli.py baremetal network-plan
python3 scripts/swirl-cli.py baremetal tofu-export
python3 scripts/swirl-cli.py baremetal ansible-inventory
python3 scripts/swirl-cli.py baremetal compare --months 36
python3 scripts/swirl-cli.py baremetal tco --months 36
python3 scripts/swirl-cli.py baremetal compliance-report
python3 scripts/swirl-cli.py baremetal maintenance-plan --target-os ubuntu-24.04-lts
python3 scripts/swirl-cli.py baremetal scale-advisor --target-pct 65
python3 scripts/swirl-cli.py baremetal failover-plan --base-domain example.com --bgp-asn 64512
python3 scripts/swirl-cli.py baremetal sustainability --horizon-years 4
python3 scripts/swirl-cli.py baremetal ipxe-profile --os-profile ubuntu-24.04-lts
python3 scripts/swirl-cli.py baremetal backup-placement --retention-days 35
python3 scripts/swirl-cli.py baremetal incidents --provider hetzner
python3 scripts/swirl-cli.py baremetal incident-add --provider hetzner --datacenter FSN1 --downtime-minutes 60 --summary "ToR switch failover"
python3 scripts/swirl-cli.py baremetal sla-audit --window-days 30
python3 scripts/swirl-cli.py baremetal latency-matrix --target-rtt-ms 15
python3 scripts/swirl-cli.py baremetal renewals --refresh-horizon-months 36
python3 scripts/swirl-cli.py baremetal migration-plan --target-provider hetzner
python3 scripts/swirl-cli.py baremetal benchmarks --workload database --limit 10
python3 scripts/swirl-cli.py baremetal dr-simulate --scenario provider --target ovhcloud
python3 scripts/swirl-cli.py baremetal budget-forecast --months 24 --growth-per-quarter 1 --vat-pct 20
python3 scripts/swirl-cli.py baremetal firmware-audit
python3 scripts/swirl-cli.py baremetal rfp-pack --org-name "Acme EU" --nodes 3 --min-cores 8 --min-ram-gib 64
python3 scripts/swirl-cli.py baremetal rack-plan --rack-u 42 --voltage-v 230 --pdu-amps 16
python3 scripts/swirl-cli.py baremetal jurisdiction-audit
python3 scripts/swirl-cli.py baremetal burn-in-summary --max-wear-pct 80
python3 scripts/swirl-cli.py baremetal wireguard-mesh --port 51820 --mtu 1420 --rotation-days 90
python3 scripts/swirl-cli.py baremetal readiness-seal --org-name "Acme EU"
python3 scripts/swirl-cli.py baremetal bandwidth-audit --egress-tb 25
python3 scripts/swirl-cli.py baremetal storage-layout --layout raid1-nvme-luks --replicas 3
python3 scripts/swirl-cli.py baremetal watchlist-add --name epyc-bargain --max-eur 90 --min-cores 8 --min-ram-gib 64 --dcs FSN1,NBG1
python3 scripts/swirl-cli.py baremetal auction-matches
python3 scripts/swirl-cli.py baremetal order-payload <server-id>
```

AI coding agents connected via `scripts/cloud-mcp.py` receive 39 strictly read-only discovery tools (`swirl_baremetal_providers`, `swirl_baremetal_offerings`, `swirl_baremetal_recommend`, `swirl_baremetal_topology`, `swirl_baremetal_servers`, `swirl_baremetal_summary`, `swirl_baremetal_network_plan`, `swirl_baremetal_tofu_export`, `swirl_baremetal_wipe_certificates`, `swirl_baremetal_blueprints`, `swirl_baremetal_ansible_inventory`, `swirl_baremetal_compare`, `swirl_baremetal_tco`, `swirl_baremetal_compliance_report`, `swirl_baremetal_auction_watchlists`, `swirl_baremetal_auction_matches`, `swirl_baremetal_maintenance_plan`, `swirl_baremetal_scale_advisor`, `swirl_baremetal_failover_plan`, `swirl_baremetal_sustainability`, `swirl_baremetal_ipxe_profile`, `swirl_baremetal_backup_placement`, `swirl_baremetal_incidents`, `swirl_baremetal_sla_audit`, `swirl_baremetal_latency_matrix`, `swirl_baremetal_renewals`, `swirl_baremetal_migration_plan`, `swirl_baremetal_benchmarks`, `swirl_baremetal_dr_simulate`, `swirl_baremetal_budget_forecast`, `swirl_baremetal_firmware_audit`, `swirl_baremetal_rfp_pack`, `swirl_baremetal_rack_plan`, `swirl_baremetal_jurisdiction_audit`, `swirl_baremetal_burn_in_summary`, `swirl_baremetal_wireguard_mesh`, `swirl_baremetal_readiness_seal`, `swirl_baremetal_bandwidth_audit`, `swirl_baremetal_storage_layout`) and can never place paid hardware orders unilaterally.
