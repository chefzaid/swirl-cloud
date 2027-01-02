/* ---------- Sovereign European Bare-Metal Dedicated Server Provisioning Fabric (§68) ---------- */
const _BM_TABS = [
  ["radar", "Metal Radar & Auction"],
  ["fleet", "Dedicated Fleet & Day-2"],
  ["matcher", "Workload Auto-Matcher"],
  ["topology", "Sovereignty & Anti-Correlation"],
  ["providers", "Providers, Vault & Wipe Certs"],
];

const _BM_ROLES = [
  "control-plane", "worker", "hypervisor", "storage", "gpu", "tenant", "dr-standby",
];
const _BM_LAYOUTS = [
  "raid1-nvme-luks", "zfs-mirror-luks", "raid10-nvme", "linstor-thin", "single-nvme-luks",
];
const _BM_WORKLOADS = [
  ["control-plane-ha", "Control Plane HA (K3s + etcd)"],
  ["kubevirt-hypervisor", "KubeVirt / Cozystack Hypervisor"],
  ["longhorn-storage", "Longhorn / LINSTOR NVMe Storage"],
  ["ai-gpu-ollama", "Sovereign AI / GPU (Ollama + vLLM)"],
  ["dedicated-tenant", "Dedicated Client Tenant Node"],
  ["dr-standby", "Off-Site DR Standby (Cross-Hoster)"],
];

function _bmOptionList(pairs) {
  return pairs.map(([v, lbl]) => el("option", { value: v, text: lbl }));
}

function _bmRow(items) {
  return el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px" }, items);
}

function _bmOpenOrderPayloadModal(serverId, hostname) {
  openModal(`Provider REST Order Payload — ${hostname}`, divText("Compiling secret-free provider API order payload & preflight…"), []);
  apiRequest("GET", `/baremetal/servers/${encodeURIComponent(serverId)}/order-payload`).then((res) => {
    const pf = res.preflight || {};
    const pfRows = Object.entries(pf).map(([k, ok]) => [cellMono(k), cellPill(ok ? "PASS" : "ACTION NEEDED", ok ? "ok" : "warn")]);
    openModal(`Provider REST Order Payload — ${hostname}`, divBox(
      cardSub(`${res.displayName} · ${res.request.method} ${res.request.endpoint} · ${res.request.authScheme} · SHA-256 ${String(res.payloadSha256 || "").slice(0, 12)}`),
      buildTable(["Preflight Gate", "Status"], pfRows),
      el("pre", { class: "code-box", text: JSON.stringify(res.request, null, 2) }),
    ), [btnSm("Copy Order JSON", () => copyText(JSON.stringify(res.request, null, 2), "Provider order payload"))]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenBootstrapModal(serverId, hostname) {
  openModal(`Bootstrap Kit — ${hostname}`, divText("Loading cloud-init, enrollment CLI & OpenTofu HCL…"), []);
  apiRequest("GET", `/baremetal/servers/${encodeURIComponent(serverId)}/bootstrap`).then((kit) => {
    const body = divBox(
      cardSub(`${kit.provider} · ${kit.osTemplate} · ${kit.diskLayout} · ${kit.privateNetworkType} · SHA-256 ${String(kit.bootstrapSha256 || "").slice(0, 12)}`),
      el("div", { class: "nav-group-label", text: "1. Signed Node Enrollment & CIS/ANSSI Hardening Command" }), el("pre", { class: "code-box", text: kit.enrollCommand || "" }),
      el("div", { class: "nav-group-label", text: "2. Zero-Touch Cloud-Init (Passwordless SSH + Metadata)" }), el("pre", { class: "code-box", text: kit.cloudInitYaml || "" }),
      el("div", { class: "nav-group-label", text: "3. Declarative Secret-Free OpenTofu HCL" }), el("pre", { class: "code-box", text: kit.tofuHcl || "" }),
    );
    openModal(`Bootstrap Kit — ${hostname}`, body, [
      btnSm("Provider API Payload", () => _bmOpenOrderPayloadModal(serverId, hostname)), btnSm("Copy Enroll CLI", () => copyText(kit.enrollCommand || "", "Enroll command")),
      btnSm("Copy Cloud-Init", () => copyText(kit.cloudInitYaml || "", "Cloud-Init YAML")), btnSm("Copy OpenTofu HCL", () => copyText(kit.tofuHcl || "", "OpenTofu HCL")),
    ]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmCopyBurnInProbe(srv) {
  apiRequest("GET", `/baremetal/servers/${encodeURIComponent(srv.id)}/burn-in-script`)
    .then((res) => copyText(res.script || "", "SSH burn-in probe script"))
    .catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenBurnInModal(srv, onDone) {
  const [smartSel, kvmSel] = [el("select", { class: "input" }, _bmOptionList([["true", "SMART Passed"], ["false", "SMART Failed (Quarantine & RMA)"]])), el("select", { class: "input" }, _bmOptionList([["true", "/dev/kvm Available"], ["false", "No KVM"]]))];
  const [wearIn, eccIn, jsonIn] = [el("input", { class: "input", type: "number", value: "3", min: "0", max: "100" }), el("input", { class: "input", type: "number", value: "0", min: "0" }), el("input", { class: "input", placeholder: "Optional: paste JSON from SSH burn-in probe to override fields" })];
  const body = divBox(
    cardSub("Verify NVMe SMART health, wear, ECC RAM, /dev/kvm, and NTP before uncordon & auto-enrollment into /v1/hosts."),
    formField("Paste SSH Probe JSON (Optional)", jsonIn), formField("NVMe SMART Self-Test", smartSel),
    formField("NVMe Wear % (< 80%)", wearIn), formField("ECC Uncorrected Errors", eccIn), formField("Hardware Virtualization", kvmSel));
  openModal(`Hardware Burn-In Gate — ${srv.hostname}`, body, [
    btnSm("Copy SSH Burn-In Probe", () => _bmCopyBurnInProbe(srv)),
    btn("Run Burn-In Gate", async () => {
      try {
        const metrics = jsonIn.value.trim() ? JSON.parse(jsonIn.value.trim()) : { smart_passed: smartSel.value === "true", nvme_wear_pct: Number(wearIn.value || 0), media_errors: 0, ecc_uncorrected_errors: Number(eccIn.value || 0), kvm_available: kvmSel.value === "true", ntp_synced: true };
        const res = await apiRequest("POST", `/baremetal/servers/${encodeURIComponent(srv.id)}/burn-in`, { auto_enroll: true, metrics });
        closeModal(); toast(res.burnIn.passed ? `${srv.hostname} passed burn-in & enrolled!` : `${srv.hostname} quarantined — RMA ticket ready`, res.burnIn.passed ? "ok" : "err"); onDone();
      } catch (e) { toast(String(e.message || e), "err"); }
    }, "btn btn-primary")]);
}

function _bmOpenPowerModal(srv, onDone) {
  const [actSel, reasonIn, liveSel] = [
    el("select", { class: "input" }, _bmOptionList([["soft-reboot", "Soft Reboot (ACPI)"], ["hard-power-cycle", "Hard Power Cycle (BMC)"], ["rescue", "Boot into Provider Rescue Mode"], ["os-reinstall", "Trigger OS Reinstall"], ["power-off", "Power Off"], ["power-on", "Power On"]])),
    el("input", { class: "input", placeholder: "Maintenance / kernel patch / incident ticket" }),
    el("select", { class: "input" }, _bmOptionList([["false", "Audit-Recorded Control Plane Only"], ["true", "Dispatch Live to Provider REST API (Vault)"]])),
  ];
  openModal(`Out-of-Band Power & Rescue — ${srv.hostname}`, divBox(
    cardSub(`Provider: ${srv.provider} · DC: ${srv.datacenter} · Current status: ${srv.status}`),
    formField("Out-of-Band Action", actSel), formField("Dispatch Mode", liveSel), formField("Audit Reason", reasonIn),
  ), [btn("Execute Action", async () => {
    try {
      const res = await apiRequest("POST", `/baremetal/servers/${encodeURIComponent(srv.id)}/power`, { action: actSel.value, reason: reasonIn.value, live_dispatch: liveSel.value === "true" });
      closeModal(); toast(res.rescueNote || `${res.action} (${(res.liveDispatch && res.liveDispatch.mode) || "ok"}) for ${srv.hostname}`, "ok"); onDone();
    } catch (e) { toast(String(e.message || e), "err"); }
  }, "btn btn-primary")]);
}

function _bmOpenBmcSession(srv) {
  apiRequest("POST", `/baremetal/servers/${encodeURIComponent(srv.id)}/bmc`, { ttl_minutes: 30 }).then((s) => {
    openModal(`Out-of-Band BMC / KVM Session — ${srv.hostname}`, divBox(
      el("div", { class: "kpi-grid" },
        kpiCard("Session ID", s.sessionId, s.provider),
        kpiCard("BMC Type", s.bmcType, `Expires ${s.expiresAt}`),
      ),
      cardSub("Session is time-boxed to 30 minutes and recorded in append-only audit_events."),
    ), [btnSm("Copy Session ID", () => copyText(s.sessionId, "BMC session ID"))]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenDecommissionModal(srv, onDone) {
  const wipeSel = el("select", { class: "input" }, _bmOptionList([
    ["nvme-crypto-erase", "NVMe Cryptographic Erase (scripts/lib/wipe-node.sh)"],
    ["luks-header-shred", "LUKS Header Shred (Cryptographic Erasure)"], ["blkdiscard-zero", "Full Block Discard & Zeroing"],
  ]));
  const [cancelSel, confirmIn] = [el("select", { class: "input" }, _bmOptionList([["false", "Keep in Provider Spare Pool"], ["true", "Cancel Provider Billing"]])), el("input", { class: "input", placeholder: srv.hostname })];
  openModal(`Decommission & Cryptographic Wipe — ${srv.hostname}`, divBox(
    cardSub("Drains/retires linked /v1/hosts node, records wipe-node.sh erasure, and issues a SHA-256 ISO 27001 / GDPR Art. 17 destruction certificate."),
    formField("Erasure Method", wipeSel), formField("Provider Billing", cancelSel), formField(`Type ${srv.hostname} to confirm`, confirmIn),
  ), [btn("Wipe & Decommission", async () => {
    if (confirmIn.value.trim() !== srv.hostname) { toast(`Type ${srv.hostname} exactly to confirm`, "err"); return; }
    try {
      const res = await apiRequest("POST", `/baremetal/servers/${encodeURIComponent(srv.id)}/decommission`, { wipe_method: wipeSel.value, cancel_provider_billing: cancelSel.value === "true" });
      closeModal(); toast(`Decommissioned ${srv.hostname} (cert ${res.wipeCertificate.certificateSha256.slice(0, 12)})`, "ok"); onDone();
    } catch (e) { toast(String(e.message || e), "err"); }
  }, "btn btn-danger")]);
}

function _bmBuildProvisionFields(offering, provMeta) {
  const dcs = (offering.datacenters || ["GRA"]).map((d) => [d, d]);
  const tpls = ((provMeta && provMeta.osTemplates) || ["ubuntu-24.04"]).map((o) => [o, o]);
  return {
    hostIn: el("input", { class: "input", value: `bm-${offering.provider.slice(0, 3)}-${String(Date.now()).slice(-4)}` }),
    dcSel: el("select", { class: "input" }, _bmOptionList(dcs)),
    roleSel: el("select", { class: "input" }, _bmOptionList(_BM_ROLES.map((r) => [r, r]))),
    osSel: el("select", { class: "input" }, _bmOptionList(tpls)),
    layoutSel: el("select", { class: "input" }, _bmOptionList(_BM_LAYOUTS.map((l) => [l, l]))),
    modeSel: el("select", { class: "input" }, _bmOptionList([["order", "Order New Server"], ["adopt", "Adopt Existing Server (€0)"]])),
    vlanIn: el("input", { class: "input", placeholder: (provMeta && provMeta.defaultVlanId) || "vrack-100 / vswitch-4001" }),
    apprIn: el("input", { class: "input", placeholder: "Optional second approver if > threshold" }),
    previewBox: divBox(),
  };
}

function _bmProvisionPayload(offering, f, dryRun) {
  return {
    provider: offering.provider, sku: offering.sku, hostname: f.hostIn.value.trim(),
    datacenter: f.dcSel.value, k3s_role: f.roleSel.value, os_template: f.osSel.value,
    disk_layout: f.layoutSel.value, mode: f.modeSel.value, vlan_id: f.vlanIn.value.trim(),
    approved_by: f.apprIn.value.trim() || undefined, dry_run: dryRun,
  };
}

function _bmOpenProvisionModal(offering, provMeta, onDone) {
  const f = _bmBuildProvisionFields(offering, provMeta);
  const run = async (dryRun) => {
    try {
      const res = await apiRequest("POST", "/baremetal/servers", _bmProvisionPayload(offering, f, dryRun));
      if (dryRun) {
        f.previewBox.textContent = ""; f.previewBox.appendChild(el("pre", { class: "code-box", text: `Dry-Run OK · Projected ${res.spendGuardrail.projectedMonthlySpendEur}/${res.spendGuardrail.budgetEur} EUR/mo\n${res.bootstrap.enrollCommand}` })); toast("Dry-run cost & bootstrap check passed", "ok");
      } else { closeModal(); toast(`Provisioned ${res.server.hostname} on ${offering.provider}/${f.dcSel.value}`, "ok"); onDone(); }
    } catch (e) { toast(String(e.message || e), "err"); }
  };
  openModal(`Provision Bare Metal — ${offering.sku}`, divBox(
    cardSub(`${offering.providerDisplayName || offering.provider} · ${offering.sku} · ${offering.cores}C / ${offering.ramGib} GiB / ${offering.storageSummary} · ${offering.monthlyEur} EUR/mo`),
    formField("Hostname", f.hostIn), formField("EU Datacenter", f.dcSel), formField("Swirl K3s Role", f.roleSel),
    formField("OS Template", f.osSel), formField("Disk & LUKS Layout", f.layoutSel), formField("Provision Mode", f.modeSel),
    formField("Private VLAN / vRack / vSwitch", f.vlanIn), formField("Second Approver (if > threshold)", f.apprIn), f.previewBox,
  ), [btnSm("Dry-Run Cost & Bootstrap", () => run(true)), btn("Provision Dedicated Server", () => run(false), "btn btn-primary")]);
}

function _bmOpenNetworkPlanModal() {
  openModal("Private L2 & WireGuard Mesh Plan", divText("Computing vRack/RPN/vSwitch & WireGuard overlay plan…"), []);
  apiRequest("GET", "/baremetal/network/plan").then((p) => {
    const segRows = (p.segments || []).map((s) => [cellStrong(s.displayName), s.privateNetworkType, s.cidr, (s.vlanIds || []).join(", "), String((s.nodes || []).length)]);
    const fwRows = (p.privateOnlyFirewallPorts || []).map((r) => [`${r.proto.toUpperCase()}/${r.port}`, r.purpose]);
    openModal("Private L2 & WireGuard Mesh Plan", divBox(
      cardSub(`Cross-provider WireGuard mesh: ${p.crossProviderWireGuardMesh ? `ENABLED (${p.wireGuardOverlayCidr}, UDP ${p.wireGuardPortUdp})` : "Single-provider L2 only"} · SHA-256 ${String(p.planSha256 || "").slice(0, 12)}`),
      segRows.length ? buildTable(["Provider", "Native L2 Fabric", "CIDR", "VLAN / vRack", "Nodes"], segRows) : cardSub("No active dedicated servers yet — provision or sync servers to generate L2 & WireGuard peer allocation."),
      buildTable(["Private-Only Port", "Purpose (Blocked on Public NIC)"], fwRows),
    ), [btnSm("Copy Plan JSON", () => copyText(JSON.stringify(p, null, 2), "Network plan JSON"))]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenTofuExportModal() {
  openModal("Export Bare-Metal Fleet OpenTofu HCL", divText("Generating secret-free OpenTofu HCL…"), []);
  apiRequest("GET", "/baremetal/tofu-export").then((res) => {
    openModal("Export Bare-Metal Fleet OpenTofu HCL", divBox(
      cardSub(`${res.serverCount} active server(s) · SHA-256 ${String(res.hclSha256 || "").slice(0, 12)} · Credentials strictly via Vault/env vars`),
      el("pre", { class: "code-box", text: res.hcl || "" }),
    ), [btnSm("Copy OpenTofu HCL", () => copyText(res.hcl || "", "Fleet OpenTofu HCL"))]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenAnsibleInventoryModal() {
  openModal("Export Bare-Metal Ansible Inventory", divText("Generating secret-free Ansible INI inventory…"), []);
  apiRequest("GET", "/baremetal/ansible-inventory").then((res) => {
    const grpTxt = Object.entries(res.groupCounts || {}).filter(([, n]) => n > 0).map(([k, n]) => `${k}=${n}`).join(" · ") || "0 hosts";
    openModal("Export Bare-Metal Ansible Inventory", divBox(
      cardSub(`${res.serverCount} server(s) (${grpTxt}) · ${res.excludedQuarantinedCount || 0} quarantined excluded · SHA-256 ${String(res.inventorySha256 || "").slice(0, 12)}`),
      el("pre", { class: "code-box", text: res.inventoryIni || "" }),
      cardSub(`Dry-run check: ${res.checkCommand || ""}`),
    ), [
      btnSm("Copy inventory-eu.ini", () => copyText(res.inventoryIni || "", "Ansible inventory INI")),
      btnSm("Download .ini", () => downloadFile("inventory-eu.ini", res.inventoryIni || "", "text/plain")),
      btnSm("Copy Playbook Cmd", () => copyText(res.ansibleCommand || "", "Ansible playbook command")),
    ]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenTcoBenchmarkModal() {
  const [mSel, outSlot] = [el("select", { class: "input", style: "max-width:160px" }, _bmOptionList([["12", "12-Month TCO"], ["24", "24-Month TCO"], ["36", "36-Month TCO"]])), divText("Computing EU bare-metal vs hyperscaler TCO…")];
  const load = async () => {
    const months = Number(mSel.value || 12);
    const [tco, cmp] = await Promise.all([apiRequest("GET", `/baremetal/tco?months=${months}`), apiRequest("POST", "/baremetal/compare", { months })]);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard(`Active Fleet (${months}m)`, `${tco.bareMetalTcoEur} €`, `${tco.bareMetalMonthlyEur} €/mo · ${tco.activeServers} server(s)`), kpiCard(`Hyperscaler Equiv (${months}m)`, `${tco.hyperscalerTcoEur} €`, `${tco.hyperscalerMonthlyEur} €/mo`), kpiCard("Sovereign Savings", `${tco.savingsTcoEur} €`, `${tco.savingsPct}% lower than hyperscaler cloud`)));
    outSlot.appendChild(cardSub(`Top EU Dedicated Deals Side-by-Side (${months}m TCO · Best TCO: ${cmp.bestTcoSku || "—"} · Best €/core: ${cmp.bestEurPerCoreSku || "—"})`));
    outSlot.appendChild(buildTable(["SKU", "Provider", "Hardware", `${months}m TCO`, "Hyperscaler", "Savings"], (cmp.items || []).map((r) => [cellStrong(r.sku), r.providerDisplayName, `${r.cores}C / ${r.ramGib}G`, `${r.tcoEur} € (${r.effectiveMonthlyEur}€/mo)`, `${r.hyperscalerTcoEur} €`, cellPill(`-${r.savingsPct}% (${r.savingsEur}€)`, "ok")])));
  };
  mSel.addEventListener("change", load);
  openModal("EU Bare-Metal TCO & Hyperscaler Benchmark", divBox(formField("Horizon", mSel), outSlot), [btnSm("Refresh", load)]);
  load();
}

function _bmOpenAuctionWatchlistsModal() {
  const [nameIn, capIn, coresIn, ramIn, dcIn, outSlot] = [el("input", { class: "input", placeholder: "Rule name (e.g. hetzner-epyc-bargain)", style: "max-width:210px" }), el("input", { class: "input", type: "number", value: "90", style: "max-width:90px" }), el("input", { class: "input", type: "number", value: "8", style: "max-width:80px" }), el("input", { class: "input", type: "number", value: "64", style: "max-width:85px" }), el("input", { class: "input", placeholder: "DCs (FSN1,NBG1)", style: "max-width:130px" }), divText("Loading saved watchlists & scored EU bare-metal deals…")];
  const load = async (live) => {
    const res = await apiRequest("GET", `/baremetal/auction/matches${live ? "?live=true" : ""}`); outSlot.textContent = "";
    const top = res.bestDeal ? `${res.bestDeal.sku} (${res.bestDeal.monthlyEur} €/mo, score ${res.bestDeal.dealScore}/100)` : "No matches yet";
    outSlot.appendChild(kpiRow(kpiCard("Watchlists", String(res.watchlistsEvaluated || 0), "Active rules"), kpiCard("Deals Matched", String(res.totalMatches || 0), `${res.liveAuctionCount || 0} live auction`), kpiCard("Top Deal", top, "Ranked by €/core & ECC")));
    const rows = (res.results || []).map((r) => [cellStrong(r.watchlist.name), `<= ${r.watchlist.maxMonthlyEur}€ · ${r.watchlist.minCores}C/${r.watchlist.minRamGib}G`, String(r.matchCount), r.matches[0] ? `${r.matches[0].sku} (${r.matches[0].monthlyEur}€, ${r.matches[0].dealScore}/100)` : "—", btnSm("Delete", async () => { await apiRequest("DELETE", `/baremetal/auction/watchlists/${encodeURIComponent(r.watchlist.id)}`); toast("Deleted watchlist", "ok"); load(false); })]);
    outSlot.appendChild(rows.length ? buildTable(["Watchlist", "Criteria", "Matches", "Best EU Deal", "Action"], rows) : cardSub("No watchlists saved yet — add a target ceiling above to score EU bare-metal & Hetzner Auction deals."));
  };
  const addRule = async () => {
    try {
      await apiRequest("POST", "/baremetal/auction/watchlists", { name: nameIn.value.trim(), max_monthly_eur: Number(capIn.value || 90), min_cores: Number(coresIn.value || 8), min_ram_gib: Number(ramIn.value || 64), preferred_dcs: dcIn.value.split(",").map((s) => s.trim()).filter(Boolean) });
      nameIn.value = ""; toast("Saved bare-metal deal watchlist", "ok"); load(false);
    } catch (e) { toast(String(e.message || e), "err"); }
  };
  openModal("EU Bare-Metal & Hetzner Auction Watchlists", divBox(_bmRow([nameIn, capIn, coresIn, ramIn, dcIn, btnSm("+ Save Rule", addRule, "btn btn-sm btn-primary")]), outSlot), [btnSm("Scan Live Hetzner Auction", () => load(true))]); load(false);
}

function _bmBuildRadarRows(items, provMap, refreshAll) {
  return (items || []).map((o) => [
    divBox(cellStrong(o.sku), cardSub(`${o.providerDisplayName} · ${o.family}${o.auction ? " ★ AUCTION" : ""}`)),
    `${(o.countries || []).join(", ")} (${(o.datacenters || []).slice(0, 3).join("/")})`,
    divBox(spanText(`${o.cores}C · ${o.ramGib} GiB${o.ecc ? " ECC" : ""}`), cardSub(`${o.storageSummary}${o.gpuCount ? ` · ${o.gpuCount}x ${o.gpuModel}` : ""}`)),
    divBox(cellStrong(`${o.monthlyEur} €/mo`), cardSub(`${o.eurPerCore} €/C · ${o.eurPerGibRam} €/GiB · setup ${o.setupFeeEur}€ · ~${o.deliveryMinutes}m`)),
    btnSm("Provision →", () => _bmOpenProvisionModal(o, provMap[o.provider], refreshAll)),
  ]);
}

function _bmRenderRadarTab(slot, provList, refreshAll) {
  const provMap = Object.fromEntries(provList.map((p) => [p.provider, p]));
  const [provSel, sortSel] = [el("select", { class: "input", style: "max-width:200px" }, _bmOptionList([["", "All 8 EU Hosters"], ...provList.map((p) => [p.provider, p.displayName])])), el("select", { class: "input", style: "max-width:170px" }, _bmOptionList([["monthly_eur", "Sort: €/month"], ["eur_per_core", "Sort: €/core"], ["eur_per_gib_ram", "Sort: €/GiB RAM"], ["delivery_minutes", "Sort: Delivery ETA"]]))];
  const [countryIn, gpuSel, tblSlot] = [el("input", { class: "input", style: "max-width:110px", placeholder: "Country (FR/DE)" }), el("select", { class: "input", style: "max-width:130px" }, _bmOptionList([["", "Any GPU"], ["true", "GPU Only"]])), divText("Loading Metal Radar…")];
  const load = async (liveAuction) => {
    const q = new URLSearchParams({ sort_by: sortSel.value });
    if (provSel.value) q.set("provider", provSel.value);
    if (countryIn.value.trim()) q.set("country", countryIn.value.trim().toUpperCase());
    if (gpuSel.value) q.set("require_gpu", "true");
    if (liveAuction) q.set("include_live_auction", "true");
    const res = await apiGetOr(`/baremetal/offerings?${q.toString()}`, { items: [] });
    tblSlot.textContent = ""; tblSlot.appendChild(buildTable(["SKU & Hoster", "EU DCs", "Hardware", "Pricing & ETA", "Action"], _bmBuildRadarRows(res.items, provMap, refreshAll)));
  };
  const bar = _bmRow([provSel, countryIn, gpuSel, sortSel, btnSm("Filter", () => load(false)), btnSm("Fetch Live Hetzner Auction", () => load(true)), btnSm("Auction Watchlists", _bmOpenAuctionWatchlistsModal)]);
  slot.appendChild(cardMb(cardHeader("European Metal Radar & Bargain Hunter", "Compare pure physical dedicated servers across 8 sovereign EU hosters — zero hyperscaler VM clouds.", cellPill("100% EU · CLOUD-Act-Free")), bar, tblSlot));
  load(false);
}

function _bmRenderFleetTab(slot, servers, refreshAll) {
  const rows = (servers || []).map((s) => [
    divBox(cellStrong(s.hostname), cardSub(`${s.provider} · ${s.sku} · ${s.datacenter} (${s.country})`)),
    divBox(cellPill(s.status), cardSub(`Role: ${s.k3s_role} · ${s.disk_layout}`)),
    `${s.cores}C / ${s.ram_gib} GiB / ${s.usable_storage_gib} GiB`, `${s.monthly_eur} €/mo`,
    _bmRow([
      btnSm("Bootstrap", () => _bmOpenBootstrapModal(s.id, s.hostname)), btnSm("Burn-In", () => _bmOpenBurnInModal(s, refreshAll)),
      btnSm("Power", () => _bmOpenPowerModal(s, refreshAll)), btnSm("BMC", () => _bmOpenBmcSession(s)),
      btnSm("Wipe", () => _bmOpenDecommissionModal(s, refreshAll))])]);
  slot.appendChild(cardMb(
    cardHeader("Provisioned & Adopted Dedicated Servers", "Zero-touch OS/LUKS bootstrap, SMART/ECC burn-in gate, out-of-band power/BMC & cryptographic decommission.", cellPill(`${servers.length} active`)),
    rows.length ? buildTable(["Server", "Pipeline & Role", "Specs", "Cost", "Day-2 Controls"], rows) : cardSub("No dedicated servers provisioned yet — pick a SKU in Metal Radar or adopt an existing server.")));
}

function _bmRenderMatcherTab(slot, provList, refreshAll) {
  const provMap = Object.fromEntries(provList.map((p) => [p.provider, p]));
  const [roleSel, nodesIn, budgetIn, outSlot] = [el("select", { class: "input", style: "max-width:260px" }, _bmOptionList(_BM_WORKLOADS)), el("input", { class: "input", type: "number", value: "3", min: "1", max: "24", style: "max-width:90px" }), el("input", { class: "input", type: "number", placeholder: "Max total €/mo", style: "max-width:150px" }), divBox()];
  const runMatch = async () => {
    const body = { workload_role: roleSel.value, node_count: Number(nodesIn.value || 3) };
    if (budgetIn.value.trim()) body.max_total_monthly_eur = Number(budgetIn.value);
    const res = await apiRequest("POST", "/baremetal/recommend", body);
    outSlot.textContent = ""; outSlot.appendChild(cardSub(res.profile.notes));
    outSlot.appendChild(buildTable(["Recommended SKU", "Allocatable RAM", "Longhorn Schedulable", "Cluster Total", "Action"], (res.recommendations || []).map((r) => [
      divBox(cellStrong(r.sku), cardSub(`${r.providerDisplayName} · ${r.cores}C / ${r.ramGib} GiB / ${r.storageSummary}`)),
      `${r.headroom.totalAllocatableRamGib} GiB (N-1: ${r.headroom.nMinus1SurvivableRamGib} GiB)`, `${r.headroom.totalLonghornSchedulableGib} GiB (after 30% reserve)`, `${r.headroom.totalMonthlyEur} €/mo (${res.nodeCount}x)`,
      btnSm("Provision →", () => _bmOpenProvisionModal(r, provMap[r.provider], refreshAll)),
    ])));
  };
  slot.appendChild(cardMb(cardHeader("Workload-to-Metal Auto-Matcher", "Right-sizes physical EU servers using exact Swirl Cloud kubelet, 30% Longhorn, and N+1 failover math."), _bmRow([roleSel, nodesIn, budgetIn, btn("Match Hardware", runMatch, "btn btn-primary")]), outSlot));
  runMatch();
}

function _bmRenderTopologyTab(slot, servers) {
  const outSlot = divText("Analyzing cross-provider resilience…");
  const runAnalyze = async () => {
    const res = await apiRequest("POST", "/baremetal/topology/analyze", { planned: [] });
    outSlot.textContent = "";
    outSlot.appendChild(el("div", { class: "kpi-grid" },
      kpiCard("Resilience Score", `${res.resilienceScore}/100 (Grade ${res.grade})`, `${res.totalNodes} bare-metal node(s)`),
      kpiCard("Provider Diversity", String(res.uniqueProviders || 0), Object.keys(res.byProvider || {}).join(", ") || "None"),
      kpiCard("DC & EU Countries", `${res.uniqueDatacenters || 0} DCs`, Object.keys(res.byCountry || {}).join(", ") || "—"),
    ));
    (res.warnings || []).forEach((w) => outSlot.appendChild(cardSub(`⚠ ${w}`)));
    (res.recommendations || []).forEach((r) => outSlot.appendChild(cardSub(`✓ ${r}`)));
  };
  slot.appendChild(cardMb(cardHeader("Cross-Provider Anti-Correlation & Sovereignty Advisor", "Detects single-hoster / single-DC / ASN blast-radius concentration across your physical fleet.", cellPill(`${servers.length} nodes`)), outSlot));
  runAnalyze();
}

function _bmOpenProviderConfigModal(p, refreshAll) {
  const [budgetIn, threshIn, vlanIn] = [el("input", { class: "input", type: "number", value: String(p.monthlyBudgetEur) }), el("input", { class: "input", type: "number", value: String(p.approvalThresholdEur) }), el("input", { class: "input", value: p.defaultVlanId || "", placeholder: "vRack / vSwitch / VLAN ID" })];
  const [dcSel, boundSel] = [el("select", { class: "input" }, _bmOptionList((p.datacenters || []).map((d) => [d.id, `${d.id} (${d.city}, ${d.country})`]))), el("select", { class: "input" }, _bmOptionList([["false", "Dry-Run Catalog Mode"], ["true", "Vault Secret Bound (Live Ready)"]]))];
  dcSel.value = p.defaultDatacenter; boundSel.value = String(Boolean(p.vaultBound));
  openModal(`Configure ${p.displayName}`, divBox(
    cardSub(`Vault path: secret/data/${p.vaultSecretPath} · Required keys: ${(p.requiredSecretKeys || []).join(", ")} (NEVER stored in SQLite)`),
    formField("Monthly Budget Ceiling (EUR)", budgetIn), formField("Dual-Person Approval Threshold (EUR)", threshIn),
    formField("Default EU Datacenter", dcSel), formField("Default Private VLAN / vRack", vlanIn), formField("Vault Credential Binding", boundSel),
  ), [btn("Save Guardrails", async () => {
    try {
      await apiRequest("PUT", `/baremetal/providers/${encodeURIComponent(p.provider)}`, { monthly_budget_eur: Number(budgetIn.value || 1500), approval_threshold_eur: Number(threshIn.value || 250), default_datacenter: dcSel.value, default_vlan_id: vlanIn.value.trim(), vault_bound: boundSel.value === "true" });
      closeModal(); toast(`Saved guardrails for ${p.displayName}`, "ok"); refreshAll();
    } catch (e) { toast(String(e.message || e), "err"); }
  }, "btn btn-primary")]);
}

function _bmOpenVaultBindModal(p, refreshAll) {
  const inputs = (p.requiredSecretKeys || []).map((k) => [k, el("input", { class: "input", type: "password", autocomplete: "off", placeholder: `Write-only ${k}` })]);
  openModal(`Bind Vault Credentials — ${p.displayName}`, divBox(
    cardSub(`Writes strictly to Vault KV v2 (secret/data/${p.vaultSecretPath}). Values are NEVER persisted in SQLite, Git, or audit logs.`),
    ...inputs.map(([k, inp]) => formField(k, inp)),
  ), [
    btn("Bind Write-Only Keys", async () => {
      try {
        const credentials = Object.fromEntries(inputs.map(([k, inp]) => [k, inp.value.trim()]));
        const res = await apiRequest("POST", `/baremetal/providers/${encodeURIComponent(p.provider)}/credentials`, { credentials });
        closeModal();
        toast(res.note || `Bound ${p.displayName} keys`, "ok");
        refreshAll();
      } catch (e) { toast(String(e.message || e), "err"); }
    }, "btn btn-primary"),
  ]);
}

function _bmOpenSyncModal(p, refreshAll) {
  const [hostIn, refIn, dcSel] = [el("input", { class: "input", placeholder: `existing-${p.provider.slice(0, 3)}-01` }), el("input", { class: "input", placeholder: "Provider server ID / NS name" }), el("select", { class: "input" }, _bmOptionList((p.datacenters || []).map((d) => [d.id, `${d.id} (${d.city})`])))];
  openModal(`Adopt / Sync Existing Server — ${p.displayName}`, divBox(
    cardSub("Idempotently imports an already-owned physical server from your provider account at 0 EUR/mo incremental spend."),
    formField("Hostname", hostIn), formField("Provider Server Ref", refIn), formField("EU Datacenter", dcSel),
  ), [btn("Adopt into Fleet", async () => {
    try {
      const off = await apiGetOr(`/baremetal/offerings?provider=${encodeURIComponent(p.provider)}`, { items: [] });
      const sku = (off.items && off.items[0] && off.items[0].sku) || "";
      const res = await apiRequest("POST", `/baremetal/providers/${encodeURIComponent(p.provider)}/sync`, { servers: [{ hostname: hostIn.value.trim(), provider_server_ref: refIn.value.trim(), datacenter: dcSel.value, sku }] });
      closeModal(); toast(`Synced ${res.imported} imported, ${res.skipped} skipped`, "ok"); refreshAll();
    } catch (e) { toast(String(e.message || e), "err"); }
  }, "btn btn-primary")]);
}

function _bmRenderProvidersTab(slot, provData, wipeCerts, refreshAll) {
  const rows = (provData.items || []).map((p) => [
    divBox(cellStrong(p.displayName), cardSub(`${p.hqCountry} · ${(p.certifications || []).join(", ")}`)),
    divBox(cellPill(p.mode), cardSub(`Vault: ${p.vaultSecretPath}`)),
    `${p.activeMonthlySpendEur} / ${p.monthlyBudgetEur} €/mo`,
    `> ${p.approvalThresholdEur} €/mo`,
    _bmRow([
      btnSm("Vault Keys", () => _bmOpenVaultBindModal(p, refreshAll)),
      btnSm("Sync Server", () => _bmOpenSyncModal(p, refreshAll)),
      btnSm("Guardrails", () => _bmOpenProviderConfigModal(p, refreshAll)),
    ]),
  ]);
  slot.appendChild(cardMb(cardHeader("European Dedicated Providers & Vault Spend Guardrails", "API tokens live strictly in HashiCorp Vault; SQLite stores budget caps and approval thresholds only.", cellPill(`${provData.totalActiveMonthlySpendEur || 0} €/mo active`)), buildTable(["Provider", "Mode & Vault Path", "Spend / Budget", "2-Person Gate", "Actions"], rows)));
  const certRows = (wipeCerts || []).map((c) => [cellStrong(c.hostname), `${c.provider}/${c.datacenter}`, c.wipeMethod, cellMono(String(c.certificateSha256 || "").slice(0, 16)), c.issuedAt]);
  slot.appendChild(cardMb(cardHeader("Cryptographic Wipe & Destruction Certificates (ISO 27001 / GDPR Art. 17)", "SHA-256 sealed records from scripts/lib/wipe-node.sh decommissions."), certRows.length ? buildTable(["Hostname", "Location", "Method", "SHA-256", "Issued"], certRows) : cardSub("No decommissioned servers yet.")));
}

function _bmOpenBlueprintsModal(refreshAll) {
  const [pfxIn, apprIn, bpSel, outSlot] = [el("input", { class: "input", value: "eu-prod", placeholder: "Cluster hostname prefix" }), el("input", { class: "input", placeholder: "Optional second approver (if > threshold)" }), el("select", { class: "input" }), divText("Loading sovereign multi-hoster blueprints…")];
  const preview = async () => {
    const res = await apiRequest("POST", "/baremetal/blueprints/plan", { blueprint_id: bpSel.value, prefix: pfxIn.value.trim() || "eu-prod" });
    outSlot.textContent = "";
    outSlot.appendChild(cardSub(`${res.nodeCount} nodes · ${res.totalCores}C / ${res.totalRamGib} GiB · ${res.totalMonthlyEur} €/mo · Anti-Correlation: ${res.resilience.resilienceScore}/100 (Grade ${res.resilience.grade})`));
    outSlot.appendChild(buildTable(["Hostname", "Provider", "DC", "SKU", "Role", "€/mo"], (res.nodes || []).map((n) => [cellStrong(n.hostname), n.provider, `${n.datacenter} (${n.country})`, cellMono(n.sku), n.k3s_role, String(n.monthly_eur)])));
  };
  apiGetOr("/baremetal/blueprints", { items: [] }).then((b) => { (b.items || []).forEach((x) => bpSel.appendChild(el("option", { value: x.id, text: `${x.title} (${x.totalMonthlyEur} €/mo)` }))); if (bpSel.options.length) preview(); });
  bpSel.addEventListener("change", preview);
  openModal("Sovereign Multi-Hoster EU Cluster Blueprints", divBox(formField("Cluster Blueprint", bpSel), formField("Hostname Prefix", pfxIn), formField("Second Approver (Dual-Person Gate)", apprIn), outSlot), [btnSm("Preview Plan", preview), btn("Provision Whole Cluster", async () => {
    try {
      const res = await apiRequest("POST", "/baremetal/blueprints/apply", { blueprint_id: bpSel.value, prefix: pfxIn.value.trim() || "eu-prod", approved_by: apprIn.value.trim() || undefined });
      closeModal(); toast(`Provisioned ${res.provisionedCount} servers (${res.totalMonthlyEur} €/mo)`, "ok"); refreshAll();
    } catch (e) { toast(String(e.message || e), "err"); }
  }, "btn btn-primary")]);
}

function _bmBuildSummaryStrip(sum) {
  const nvmeTib = (Number(sum.totalUsableStorageGib || 0) / 1024).toFixed(1);
  return kpiRow(
    kpiCard("EU Dedicated Fleet", `${sum.activeServers || 0} active`, `${sum.enrolledServers || 0} enrolled · ${sum.quarantinedServers || 0} quarantined`),
    kpiCard("Physical Capacity", `${sum.totalPhysicalCores || 0}C · ${sum.totalRamGib || 0} GiB`, `${nvmeTib} TiB NVMe · ${sum.totalGpus || 0} GPU(s)`),
    kpiCard("Active Monthly Spend", `${sum.activeMonthlySpendEur || 0} €/mo`, `Budget ceiling: ${sum.totalMonthlyBudgetEur || 0} €/mo`),
    kpiCard("Vault-Bound Hosters", `${sum.vaultBoundProviders || 0} / ${sum.totalProviders || 8}`, `${sum.wipeCertificatesCount || 0} wipe cert(s) · EU-only`),
  );
}

function _bmOpenComplianceReportModal() {
  openModal("EU Bare-Metal Sovereignty & Compliance Report", divText("Evaluating 8 ISO 27001 / NIS2 / DORA / GDPR bare-metal controls…"), []);
  apiRequest("GET", "/baremetal/compliance-report").then((r) => {
    openModal("EU Bare-Metal Sovereignty & Compliance Report", divBox(
      kpiRow(kpiCard("Compliance Grade", `Grade ${r.grade} (${r.score}%)`, `${r.passedCount}/${r.totalControls} controls passing`), kpiCard("Frameworks", "4 EU Standards", (r.frameworks || []).join(" · ")), kpiCard("Report SHA-256", String(r.reportSha256 || "").slice(0, 12), `${r.wipeCertificatesCount || 0} wipe cert(s)`)),
      buildTable(["ID", "Framework", "Control", "Status", "Evidence"], (r.controls || []).map((c) => [cellMono(c.id), c.framework, cellStrong(c.title), cellPill(c.status.toUpperCase(), c.passed ? "ok" : "warn"), c.detail])),
    ), [
      btnSm("Copy Markdown", () => copyText(r.reportMarkdown || "", "Bare-metal compliance report")),
      btnSm("Download .md", () => downloadFile("swirl-baremetal-compliance.md", r.reportMarkdown || "", "text/markdown")),
    ]);
  }).catch((e) => toast(String(e.message || e), "err"));
}

function _bmOpenMaintenancePlanModal() {
  const [osIn, outSlot] = [el("input", { class: "input", value: "ubuntu-24.04-lts", style: "max-width:220px" }), divText("Building quorum-safe rolling maintenance waves…")];
  const load = async () => {
    const p = await apiRequest("GET", `/baremetal/maintenance-plan?target_os=${encodeURIComponent(osIn.value.trim() || "ubuntu-24.04-lts")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Rolling Waves", `${p.waveCount || 0} wave(s)`, `${p.activeServers || 0} servers · ~${p.estimatedTotalMinutes || 0}m`), kpiCard("etcd Quorum Guard", p.etcdQuorumSafe ? "SAFE" : "HA WARNING", `${p.controlPlaneCount || 0} control-plane`), kpiCard("OS Template Drift", String(p.osDriftCount || 0), `Target: ${p.targetOs}`)));
    (p.warnings || []).forEach((w) => outSlot.appendChild(callout(w, "warn", "margin-bottom:8px")));
    const rows = (p.waves || []).map((w) => [`Wave ${w.wave}`, cellStrong(w.role), cellPill(w.serialQuorumGuard ? "Serial (1-by-1)" : `Batch (${w.serverCount})`, w.serialQuorumGuard ? "ok" : "info"), (w.servers || []).map((s) => `${s.hostname} (${s.recommendedAction})`).join(", "), `${w.estimatedMinutes}m`]);
    outSlot.appendChild(rows.length ? buildTable(["Wave", "Role", "Quorum Mode", "Servers & Action", "Est."], rows) : cardSub("No active non-quarantined dedicated servers to schedule yet."));
  };
  openModal("Quorum-Safe Rolling OS & Firmware Maintenance Planner", divBox(_bmRow([osIn, btnSm("Recompute Plan", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenScaleAdvisorModal() {
  const [tgtIn, capIn, outSlot] = [el("input", { class: "input", type: "number", value: "65", min: "40", max: "90", style: "max-width:95px" }), el("input", { class: "input", type: "number", placeholder: "Max €/mo", style: "max-width:120px" }), divText("Analyzing live cluster headroom against 8 EU dedicated hosters…")];
  const load = async () => {
    const q = new URLSearchParams({ target_pct: tgtIn.value || "65" });
    if (capIn.value.trim()) q.set("max_monthly_eur", capIn.value.trim());
    const r = await apiRequest("GET", `/baremetal/scale-advisor?${q.toString()}`);
    const ct = r.clusterTelemetry || {}; outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Pressure Tier", String(r.pressureTier || "healthy").toUpperCase(), r.liveTelemetrySource ? "Live K8s Telemetry" : "Offline/Override"), kpiCard("Cluster Headroom", `CPU ${ct.cpuRequestPct ?? 0}% · RAM ${ct.memoryRequestPct ?? 0}%`, `${ct.nodes || 1} node(s) · Target ${ct.targetHeadroomPct || 65}%`), kpiCard("Add Target", `+${(r.expansionTarget || {}).recommendedAddCores || 8}C / +${(r.expansionTarget || {}).recommendedAddRamGib || 64}G`, `${r.candidateCount || 0} EU candidate(s)`)));
    (r.reasons || []).forEach((msg) => outSlot.appendChild(callout(msg, r.scaleRecommended ? "warn" : "ok", "margin-bottom:8px")));
    outSlot.appendChild(buildTable(["EU SKU", "Hoster & DC", "Specs", "Price", "Anti-Corr", "Score"], (r.candidates || []).map((c) => [cellStrong(c.sku), `${c.providerDisplayName} (${c.datacenter})`, `${c.cores}C / ${c.ramGib}G`, `${c.monthlyEur} €/mo`, cellPill(c.improvesAntiCorrelation ? "New Hoster +20" : "Same Hoster", c.improvesAntiCorrelation ? "ok" : "muted"), cellPill(`${c.advisorScore}/100`, "ok")])));
  };
  openModal("Live Cluster Capacity → EU Bare-Metal Scale-Up Advisor", divBox(_bmRow([tgtIn, capIn, btnSm("Analyze Headroom", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenFailoverPlanModal() {
  const [domIn, asnIn, outSlot] = [el("input", { class: "input", value: "example.com", style: "max-width:180px" }), el("input", { class: "input", type: "number", value: "64512", min: "64512", max: "65534", style: "max-width:110px" }), divText("Generating EU Floating-IP, BGP & Reverse-DNS failover plan…")];
  let lastYaml = "";
  const load = async () => {
    const p = await apiRequest("GET", `/baremetal/failover-plan?base_domain=${encodeURIComponent(domIn.value.trim() || "example.com")}&bgp_asn=${encodeURIComponent(asnIn.value || "64512")}`);
    lastYaml = p.metallbBgpYaml || ""; outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Failover Grade", `Grade ${p.grade} (${p.readinessScore}/100)`, p.crossProviderFailoverReady ? "Cross-Hoster Ready" : "Single-Hoster Risk"), kpiCard("Reverse-DNS (PTR)", `${(p.ptrRecords || []).length} record(s)`, `Domain: ${p.baseDomain}`), kpiCard("MetalLB BGP ASN", `AS${p.bgpAsn}`, `SHA: ${String(p.planSha256 || "").slice(0, 10)}`)));
    (p.warnings || []).forEach((w) => outSlot.appendChild(callout(w, "warn", "margin-bottom:8px")));
    const rows = (p.failoverPairs || []).map((f) => [cellStrong(f.primaryHostname), `${f.primaryProvider}/${f.primaryDatacenter}`, f.standbyHostname ? `${f.standbyHostname} (${f.standbyProvider})` : "None (SPOF)", cellPill(f.crossProvider ? `Cross-Hoster (~${f.estimatedRtoSeconds}s)` : (f.standbyHostname ? "Same Hoster" : "No Standby"), f.crossProvider ? "ok" : "warn"), f.mechanism]);
    outSlot.appendChild(rows.length ? buildTable(["Primary", "Location", "Standby Peer", "Failover", "Provider Mechanism"], rows) : cardSub("No active dedicated servers yet — MetalLB BGP YAML below is ready for enrollment."));
    outSlot.appendChild(el("pre", { class: "code-box", text: lastYaml }));
  };
  openModal("EU Floating-IP, BGP Anycast & Reverse-DNS (PTR) Failover Plan", divBox(_bmRow([domIn, asnIn, btnSm("Recompute Plan", load, "btn btn-sm btn-primary")]), outSlot), [btnSm("Copy MetalLB BGP YAML", () => copyText(lastYaml, "MetalLB BGP YAML")), btnSm("Download bgp.yaml", () => downloadFile("swirl-eu-metallb-bgp.yaml", lastYaml, "text/yaml"))]); load();
}

function _bmOpenSustainabilityModal() {
  const [yrsIn, pueIn, outSlot] = [el("input", { class: "input", type: "number", value: "4", min: "1", max: "8", style: "max-width:85px" }), el("input", { class: "input", type: "number", step: "0.05", placeholder: "PUE override", style: "max-width:125px" }), divText("Estimating EU bare-metal power draw & CSRD/ESG Scope 2+3 carbon footprint…")];
  const load = async () => {
    const q = new URLSearchParams({ horizon_years: yrsIn.value || "4" });
    if (pueIn.value.trim()) q.set("pue_override", pueIn.value.trim());
    const r = await apiRequest("GET", `/baremetal/sustainability?${q.toString()}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("EU ESG Grade", `Grade ${r.esgGrade} (${r.esgScore}/100)`, `CSRD Scope 2+3 · Avg PUE ${r.weightedAveragePue}`), kpiCard("Fleet Power Draw", `${r.totalFacilityWatts || 0} W`, `${r.annualTotalKwh || 0} kWh/yr · ${r.averageRenewablePct || 100}% renewable`), kpiCard("Annual CO2e", `${r.annualTotalCo2Kg || 0} kg/yr`, `Mkt Scope2: ${r.annualMarketScope2Co2Kg}kg · Scope3: ${r.annualEmbodiedScope3Co2Kg}kg`)));
    (r.recommendations || []).forEach((msg) => outSlot.appendChild(callout(msg, "info", "margin-bottom:8px")));
    const rows = (r.servers || []).map((s) => [cellStrong(s.hostname), `${s.provider} (${s.datacenter}/${s.country})`, `${s.estimatedWattsFacility} W (PUE ${s.pue})`, `${s.gridCarbonGPerKwh} g/kWh`, `${s.renewablePct}%`, `${s.annualTotalCo2Kg} kg`]);
    outSlot.appendChild(rows.length ? buildTable(["Server", "Hoster & Grid", "Facility Power", "Grid Intensity", "Renewable", "Total CO2e/yr"], rows) : cardSub("No active EU dedicated servers enrolled yet."));
  };
  openModal("EU Bare-Metal Carbon Footprint, Power & CSRD/ESG Estimator", divBox(_bmRow([yrsIn, pueIn, btnSm("Recalculate ESG", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenIpxeProfileModal() {
  const [osSel, mirIn, outSlot] = [el("select", { class: "input", style: "max-width:200px" }, _bmOptionList([["ubuntu-24.04-lts", "Ubuntu 24.04 LTS"], ["debian-12", "Debian 12"], ["talos-linux", "Talos Linux"], ["rescue-live", "Rescue RAMDisk"]])), el("input", { class: "input", value: "https://boot.example.eu/ipxe", style: "max-width:260px" }), divText("Rendering HTTPS-only #!ipxe netboot profile…")];
  let lastScript = "";
  const load = async () => {
    const q = new URLSearchParams({ os_profile: osSel.value, kernel_mirror: mirIn.value.trim() || "https://boot.example.eu/ipxe" });
    const r = await apiRequest("GET", `/baremetal/ipxe-profile?${q.toString()}`); lastScript = r.ipxeScript || ""; outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Default OS Profile", r.osProfile, r.profileLabel || ""), kpiCard("PXE Targets", `${r.targetCount || 0} host(s)`, "HTTPS-only · secret-free"), kpiCard("Profile SHA-256", String(r.profileSha256 || "").slice(0, 12), "OVH / Scaleway / Hetzner / Redfish")));
    const rows = (r.targets || []).map((t) => [cellStrong(t.hostname), `${t.provider}/${t.datacenter}`, t.k3sRole, cellMono(t.seedUrl)]);
    if (rows.length) outSlot.appendChild(buildTable(["Hostname", "Location", "Role", "Cloud-Init Seed URL"], rows));
    outSlot.appendChild(el("pre", { class: "code-box", text: lastScript }));
  };
  openModal("Sovereign EU Bare-Metal iPXE / Netboot Profile Generator", divBox(_bmRow([osSel, mirIn, btnSm("Render #!ipxe", load, "btn btn-sm btn-primary")]), outSlot), [btnSm("Copy #!ipxe Script", () => copyText(lastScript, "iPXE netboot script")), btnSm("Download boot.ipxe", () => downloadFile("swirl-eu-boot.ipxe", lastScript, "text/plain"))]); load();
}

function _bmOpenBackupPlacementModal() {
  const [retIn, multIn, outSlot] = [el("input", { class: "input", type: "number", value: "35", min: "7", max: "3650", style: "max-width:95px" }), el("input", { class: "input", type: "number", step: "0.1", value: "1.5", min: "0.5", max: "5", style: "max-width:90px" }), divText("Computing anti-correlated 3-2-1-1-0 EU off-site backup targets…")];
  const load = async () => {
    const q = new URLSearchParams({ retention_days: retIn.value || "35", storage_multiplier: multIn.value || "1.5" });
    const r = await apiRequest("GET", `/baremetal/backup-placement?${q.toString()}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Backup Rule", r.crossProviderAndCountryCompliant ? "3-2-1-1-0 PASS" : "REVIEW", `${r.retentionDays}d WORM retention`), kpiCard("Off-Site Footprint", `${r.totalEstimatedBackupTb || 0} TB`, `${r.activeServers || 0} dedicated server(s)`), kpiCard("Est. Off-Site Cost", `${r.totalEstimatedMonthlyEur || 0} €/mo`, `SHA: ${String(r.planSha256 || "").slice(0, 10)}`)));
    const rows = (r.placements || []).map((p) => [cellStrong(p.hostname), `${p.sourceProvider} (${p.sourceCountry})`, `${p.targetDisplayName}`, cellPill(p.crossProvider && p.crossCountry ? "Cross-Hoster + EU" : "Partial", p.crossProvider && p.crossCountry ? "ok" : "warn"), `${p.estimatedBackupTb} TB · ${p.estimatedMonthlyEur} €/mo`, cellMono(p.longhornBackupTarget)]);
    outSlot.appendChild(rows.length ? buildTable(["Server", "Source", "Off-Site EU Target", "Anti-Corr", "Est. Cost", "Longhorn S3 Target"], rows) : cardSub("No active EU dedicated servers enrolled yet."));
  };
  openModal("3-2-1-1-0 EU Bare-Metal Off-Site WORM Backup Placement Advisor", divBox(_bmRow([retIn, multIn, btnSm("Compute 3-2-1 Plan", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenSlaAuditModal() {
  const [provSel, minIn, sumIn, outSlot] = [el("select", { class: "input", style: "max-width:140px" }, _bmOptionList(["ovhcloud", "scaleway", "hetzner", "leaseweb", "ikoula", "ionos", "contabo", "redfish-byo"].map((p) => [p, p]))), el("input", { class: "input", type: "number", value: "60", min: "1", style: "max-width:85px", placeholder: "Mins" }), el("input", { class: "input", placeholder: "Outage summary (e.g. GRA uplink drop)", style: "min-width:220px" }), divText("Auditing EU hoster SLA compliance & claimable EUR credits…")];
  const load = async () => {
    const r = await apiRequest("GET", "/baremetal/sla-audit");
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("SLA Breaches", `${r.breachedProviders || 0} hoster(s)`, `${r.totalIncidents || 0} logged incident(s)`), kpiCard("Claimable Credits", `${r.totalClaimableCreditEur || 0} €/mo`, "Contractual SLA refund tiers"), kpiCard("Audit SHA-256", String(r.auditSha256 || "").slice(0, 12), "Ready for provider billing ticket")));
    const rows = (r.providers || []).map((p) => [cellStrong(p.displayName), `${p.contractSlaPct}%`, `${p.observedUptimePct}% (${p.downtimeMinutes}m)`, cellPill(p.slaBreached ? `BREACH (${p.creditPct}% credit)` : "MEETS SLA", p.slaBreached ? "err" : "ok"), `${p.claimableCreditEur} €`]);
    outSlot.appendChild(buildTable(["EU Hoster", "SLA", "Observed Uptime", "Status", "Credit Claim"], rows));
  };
  const logInc = async () => {
    try { await apiRequest("POST", "/baremetal/incidents", { provider: provSel.value, downtime_minutes: Number(minIn.value || 60), summary: sumIn.value.trim() || "Provider network outage" }); sumIn.value = ""; toast("Recorded provider outage incident", "ok"); load(); } catch (e) { toast(String(e.message || e), "err"); }
  };
  openModal("EU Dedicated Hoster SLA Compliance & Credit Claim Tracker", divBox(_bmRow([provSel, minIn, sumIn, btnSm("Log Incident", logInc, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenLatencyMatrixModal() {
  const [rttIn, outSlot] = [el("input", { class: "input", type: "number", value: "15", min: "2", max: "100", style: "max-width:95px" }), divText("Computing EU inter-datacenter RTT & IXP peering matrix…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/latency-matrix?target_rtt_ms=${encodeURIComponent(rttIn.value || "15")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Sites & Mode", `${r.siteCount || 0} EU site(s)`, r.mode === "active-fleet" ? "Active dedicated fleet" : "Reference 4-hoster EU hubs"), kpiCard("Avg / Max RTT", `${r.avgRttMs || 0} / ${r.maxRttMs || 0} ms`, r.etcdQuorumReady ? "etcd quorum safe (<=10ms)" : "Use regional etcd / async DR"), kpiCard("Sync vs Async Pairs", `${r.syncReplicationPairs || 0} sync / ${r.asyncDrPairs || 0} async`, `SHA ${String(r.matrixSha256 || "").slice(0, 12)}`)));
    const rows = (r.pairs || []).map((p) => [cellStrong(`${p.source} ↔ ${p.target}`), `${p.distanceKm} km`, `${p.estimatedRttMs} ms`, p.peeringHub, cellPill(p.replicationMode === "sync-quorum" ? "SYNC QUORUM" : "ASYNC DR", p.replicationMode === "sync-quorum" ? "ok" : "warn")]);
    outSlot.appendChild(buildTable(["EU Site Pair", "Distance", "Est. RTT", "Peering IXP", "Replication Verdict"], rows));
  };
  openModal("EU Datacenter Latency, IXP Peering & Quorum Matrix", divBox(_bmRow([el("label", { class: "card-sub", text: "Sync RTT ceiling (ms):" }), rttIn, btnSm("Recalculate Matrix", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenRenewalsModal() {
  const [horIn, outSlot] = [el("input", { class: "input", type: "number", value: "36", min: "12", max: "72", style: "max-width:95px" }), divText("Building EU dedicated-server contract renewal & hardware refresh schedule…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/renewals?refresh_horizon_months=${encodeURIComponent(horIn.value || "36")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Annual Dedicated Spend", `${r.totalAnnualEur || 0} €/yr`, `${r.totalMonthlyEur || 0} €/mo across ${r.serverCount || 0} server(s)`), kpiCard("12m Commit Savings", `${r.potential12mCommitSavingsEur || 0} €/yr`, "Eligible EU hoster commitment discounts"), kpiCard("Refresh & Notices", `${r.refreshAttentionCount || 0} refresh · ${r.upcomingNoticeCount || 0} notice`, `SHA ${String(r.calendarSha256 || "").slice(0, 12)}`)));
    const rows = (r.items || []).map((x) => [cellStrong(x.hostname), `${x.provider}/${x.datacenter}`, x.nextRenewalDate, `${x.cancelNoticeBy} (${x.cancellationNoticeDays}d)`, `${x.refreshDueDate} (${x.remainingLifecycleMonths}m)`, cellPill(x.refreshStatus.toUpperCase(), x.refreshStatus === "healthy" ? "ok" : "warn")]);
    outSlot.appendChild(rows.length ? buildTable(["Server", "Location", "Next Renewal", "Notice By", "HW Refresh", "State"], rows) : cardSub("No active EU dedicated servers enrolled yet."));
  };
  openModal("EU Dedicated Server Contract Renewals & Hardware Refresh Calendar", divBox(_bmRow([el("label", { class: "card-sub", text: "HW refresh horizon (months):" }), horIn, btnSm("Refresh Calendar", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenMigrationPlanModal() {
  const [provSel, outSlot] = [el("select", { class: "input", style: "max-width:160px" }, _bmOptionList([["", "Any Cross-Hoster"], ...["ovhcloud", "scaleway", "hetzner", "leaseweb", "ikoula", "ionos", "contabo", "redfish-byo"].map((p) => [p, p])])), divText("Building zero-downtime EU dedicated server migration plan…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/migration-plan?target_provider=${encodeURIComponent(provSel.value)}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Migrations Planned", `${r.migrationCount || 0} server(s)`, `${r.crossProviderMoves || 0} cross-hoster move(s)`), kpiCard("Projected Savings", `${r.monthlySavingsEur || 0} €/mo`, `${r.annualSavingsEur || 0} €/yr delta`), kpiCard("Cutover Posture", r.zeroDowntimeEligible ? "ZERO DOWNTIME" : "ROLLING WINDOW", `SHA ${String(r.planSha256 || "").slice(0, 12)}`)));
    const rows = (r.migrations || []).map((m) => [cellStrong(m.sourceHostname), `${m.sourceProvider}/${m.sourceDatacenter}`, `${m.targetProvider}/${m.targetDatacenter}`, cellMono(m.targetSku), `${m.currentMonthlyEur} → ${m.targetMonthlyEur} €`, cellPill(m.estimatedDowntimeMinutes === 0 ? "0m live" : `${m.estimatedDowntimeMinutes}m`, m.estimatedDowntimeMinutes === 0 ? "ok" : "warn")]);
    outSlot.appendChild(buildTable(["Server", "From", "To EU Target", "Target SKU", "Monthly EUR", "Downtime"], rows));
  };
  openModal("Zero-Downtime EU Dedicated Server Migration & Cutover Planner", divBox(_bmRow([provSel, btnSm("Compute Migration Plan", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenBenchmarksModal() {
  const [wlSel, outSlot] = [el("select", { class: "input", style: "max-width:150px" }, _bmOptionList(["general", "database", "ai", "storage", "edge"].map((w) => [w, `Workload: ${w}`]))), divText("Ranking EU dedicated servers by hardware benchmark & EUR value…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/benchmarks?workload=${encodeURIComponent(wlSel.value)}&limit=15`);
    outSlot.textContent = "";
    const tv = r.topValue || {};
    const tr = r.topRawPerformance || {};
    outSlot.appendChild(kpiRow(kpiCard("Best EUR Value", tv.sku || "—", `${tv.scorePerEur || 0} pts/€ · ${tv.monthlyEur || 0} €/mo`), kpiCard("Top Raw Performance", tr.sku || "—", `Score ${tr.benchmarkScore || 0} · ${tr.cores || 0}c / ${tr.ramGib || 0} GiB`), kpiCard("Evaluated Catalog", `${r.evaluatedCount || 0} SKUs`, `${(r.providerWinners || []).length} EU hoster winners`)));
    const rows = (r.items || []).map((x) => [cellMono(x.sku), x.provider, `${x.cores}c / ${x.ramGib}G`, `${x.monthlyEur} €`, `${x.benchmarkScore}`, cellPill(`${x.scorePerEur} pts/€`, x.scorePerEur >= 30 ? "ok" : "info")]);
    outSlot.appendChild(buildTable(["SKU", "Hoster", "Spec", "EUR/mo", "Bench Score", "Value Index"], rows));
  };
  openModal("EU Dedicated Server Hardware Benchmark & EUR Value Index", divBox(_bmRow([wlSel, btnSm("Rank SKUs", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenDrSimulateModal() {
  const [scSel, tgtIn, outSlot] = [el("select", { class: "input", style: "max-width:155px" }, _bmOptionList([["provider", "Full EU Hoster Outage"], ["datacenter", "Single Datacenter Outage"], ["server", "Single Server Failure"]])), el("input", { class: "input", placeholder: "Target (e.g. ovhcloud / FSN1)", style: "max-width:190px" }), divText("Simulating EU bare-metal DR failover drill…")];
  const run = async () => {
    const r = await apiRequest("POST", "/baremetal/dr-simulate", { scenario: scSel.value, target: tgtIn.value.trim() });
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("DR Verdict", r.verdict || "—", `RTO ~${r.estimatedRtoMinutes || 0}m · ${r.mode}`), kpiCard("Quorum & Capacity", r.etcdQuorumPreserved ? "QUORUM OK" : "QUORUM LOST", `${r.survivingCoresPct || 0}% CPU · ${r.survivingRamPct || 0}% RAM`), kpiCard("Blast Radius", `${r.failedCount || 0}/${r.totalServers || 0} lost`, `Surviving: ${(r.survivingProviders || []).join(", ") || "none"}`)));
    outSlot.appendChild(buildTable(["Step", "Ordered EU DR Failover Runbook"], (r.recoverySteps || []).map((s, i) => [cellStrong(`#${i + 1}`), s])));
  };
  openModal("EU Bare-Metal DR Failover Drill Simulator", divBox(_bmRow([scSel, tgtIn, btnSm("Run DR Drill", run, "btn btn-sm btn-primary")]), outSlot), []);
  run();
}

function _bmOpenBudgetForecastModal() {
  const [mSel, gIn, vIn, outSlot] = [el("select", { class: "input", style: "max-width:130px" }, _bmOptionList([["12", "12 Months"], ["24", "24 Months"], ["36", "36 Months"]])), el("input", { class: "input", type: "number", value: "1", min: "0", max: "10", style: "max-width:85px" }), el("input", { class: "input", type: "number", value: "20", min: "0", max: "27", style: "max-width:85px" }), divText("Projecting EU bare-metal multi-year budget & capacity trajectory…")];
  mSel.value = "24";
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/budget-forecast?months=${encodeURIComponent(mSel.value)}&growth_per_quarter=${encodeURIComponent(gIn.value || "1")}&vat_pct=${encodeURIComponent(vIn.value || "20")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Total Net EUR", `${r.totalNetEur || 0} €`, `Gross (${r.vatPct}% VAT): ${r.totalGrossWithVatEur || 0} €`), kpiCard("Fleet Growth", `${r.startingNodes} → ${r.endingNodes} nodes`, `${r.startingMonthlyNetEur} → ${r.endingMonthlyNetEur} €/mo`), kpiCard("Hyperscaler Savings", `${r.totalNetSavingsEur || 0} €`, `${r.savingsPct || 0}% below cloud equiv`)));
    const qRows = (r.schedule || []).filter((p) => p.month === 1 || p.month % 3 === 0 || p.month === r.horizonMonths).map((p) => [cellStrong(`M${p.month}`), `${p.nodes} (+${p.addedNodes})`, `${p.netMonthlyEur} €`, `${p.grossWithVatEur} €`, `${p.hyperscalerEquivNetEur} €`, cellPill(`+${p.monthlySavingsNetEur} €`, "ok")]);
    outSlot.appendChild(buildTable(["Month", "Nodes", "Net/mo", "Gross w/ VAT", "Cloud Equiv", "Monthly Saved"], qRows));
  };
  openModal("EU Bare-Metal Fleet Capacity Forecast & Budget Projection", divBox(_bmRow([mSel, el("label", { class: "card-sub", text: "+Nodes/Q:" }), gIn, el("label", { class: "card-sub", text: "VAT %:" }), vIn, btnSm("Forecast", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenFirmwareAuditModal() {
  const [sbCb, outSlot] = [el("input", { type: "checkbox", checked: true }), divText("Auditing DMTF Redfish, IPMI, UEFI Secure Boot & TPM 2.0 hygiene…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/firmware-audit${sbCb.checked ? "" : "?allow_no_secure_boot=true"}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Avg Firmware Score", `${r.averageFirmwareScore || 0}/100`, `${r.compliantCount || 0}/${r.serverCount || 0} compliant`), kpiCard("Redfish v1 Ready", `${r.redfishCapableCount || 0} server(s)`, `${r.mode}`), kpiCard("Audit SHA-256", String(r.auditSha256 || "").slice(0, 12), `${r.actionCount || 0} need review`)));
    const rows = (r.items || []).map((x) => [cellStrong(x.hostname), `${x.provider}/${x.datacenter}`, x.oobInterface, `${x.tpm2Available ? "TPM2" : "No TPM"} · ${x.secureBootDefault ? "SecureBoot" : "Legacy"}`, cellPill(`${x.firmwareScore}/100 (${x.status})`, x.status === "compliant" ? "ok" : "warn")]);
    outSlot.appendChild(buildTable(["Server", "Location", "Out-of-Band BMC", "Hardware Trust", "Status"], rows));
  };
  openModal("DMTF Redfish / IPMI Firmware & BIOS Hygiene Audit", divBox(_bmRow([el("label", { class: "card-sub" }, sbCb, " Require UEFI Secure Boot"), btnSm("Run Firmware Audit", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenRfpPackModal() {
  const [orgIn, nIn, outSlot] = [el("input", { class: "input", value: "Sovereign EU Platform", style: "max-width:190px" }), el("input", { class: "input", type: "number", value: "3", min: "1", max: "100", style: "max-width:80px" }), divText("Generating sovereign EU dedicated-server procurement RFP pack…")];
  let lastMd = "";
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/rfp-pack?org_name=${encodeURIComponent(orgIn.value.trim() || "Sovereign EU Platform")}&nodes=${encodeURIComponent(nIn.value || "3")}`);
    lastMd = r.markdown || "";
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Qualified EU Hosters", `${r.shortlistCount || 0} hosters`, "Dedicated physical only"), kpiCard("Lowest 36m Envelope", `${r.lowest36mBudgetEur || 0} €`, `${r.nodeCount} server(s) net`), kpiCard("RFP SHA-256", String(r.rfpSha256 || "").slice(0, 12), "GDPR / NIS2 / DORA")));
    outSlot.appendChild(buildTable(["EU Hoster", "Reference SKU", "Spec", "Unit €/mo", "36m Fleet"], (r.shortlist || []).map((s) => [cellStrong(s.providerDisplayName), cellMono(s.sku), `${s.cores}c / ${s.ramGib}G`, `${s.monthlyEur} €`, `${s.fleet36mEur} €`])));
  };
  openModal("Sovereign EU Bare-Metal Procurement RFP & Quote Pack", divBox(_bmRow([orgIn, el("label", { class: "card-sub", text: "Nodes:" }), nIn, btnSm("Build RFP", load, "btn btn-sm btn-primary"), btnSm("Download .md", () => { if (lastMd) downloadFile("eu-baremetal-rfp.md", lastMd, "text/markdown"); })]), outSlot), []);
  load();
}

function _bmOpenRackPlanModal() {
  const [uIn, aIn, outSlot] = [el("input", { class: "input", type: "number", value: "42", min: "12", max: "48", style: "max-width:75px" }), el("input", { class: "input", type: "number", value: "16", min: "10", max: "63", style: "max-width:75px" }), divText("Sizing EU dedicated-server rack U-height, dual-PSU A+B amps & cooling…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/rack-plan?rack_u=${encodeURIComponent(uIn.value || "42")}&pdu_amps=${encodeURIComponent(aIn.value || "16")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Rack U Footprint", `${r.rackUnitsUsed}/${r.rackUnitsTotal}U`, `${r.rackUnitsFree}U free · ${r.mode}`), kpiCard("Dual-PSU N+1 Load", `${r.nPlus1FailoverAmps}A / ${r.safeBreakerAmps80Pct}A`, `${r.totalLoadKw} kW load · ${r.totalPeakKw} kW peak`), kpiCard("ToR & Cooling", `${r.torDataPortsRequired}×10G + ${r.oobBmcPortsRequired} BMC`, `${r.totalCoolingBtuPerHour} BTU/h`)));
    outSlot.appendChild(el("pre", { class: "code-box", style: "margin-top:8px;max-height:220px;overflow:auto", text: r.rackDiagramAscii || "" }));
  };
  openModal("EU Bare-Metal Rack Elevation, Dual-PSU Power & Colocation PDU Planner", divBox(_bmRow([el("label", { class: "card-sub", text: "Rack U:" }), uIn, el("label", { class: "card-sub", text: "PDU Amps (230V):" }), aIn, btnSm("Compute Rack Plan", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenJurisdictionAuditModal() {
  const outSlot = divText("Auditing EU hoster jurisdiction, Schrems II, CLOUD Act & DORA exit readiness…");
  const load = async () => {
    const r = await apiRequest("GET", "/baremetal/jurisdiction-audit");
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Sovereignty Score", `${r.fleetSovereigntyScore}/100 (Grade ${r.grade})`, `${r.mode}`), kpiCard("CLOUD Act Exposed", `${r.cloudActExposedCount} hoster(s)`, `${r.compliantProviders}/${r.providersEvaluated} compliant`), kpiCard("Audit SHA-256", String(r.auditSha256 || "").slice(0, 12), "GDPR Art. 28 · DORA")));
    outSlot.appendChild(buildTable(["EU Hoster", "HQ", "CLOUD Act", "Certifications", "Score", "Status"], (r.items || []).map((x) => [cellStrong(x.displayName), x.hqCountry, cellPill(x.cloudActExposure.toUpperCase(), x.cloudActExposure === "none" ? "ok" : "err"), (x.certifications || []).join(", "), `${x.sovereigntyScore}`, cellPill(x.status.toUpperCase(), x.status === "compliant" ? "ok" : "warn")])));
  };
  openModal("EU Bare-Metal Sovereignty & Schrems II / CLOUD Act Legal Matrix", divBox(outSlot), []);
  load();
}

function _bmOpenBurnInSummaryModal() {
  const outSlot = divText("Aggregating EU bare-metal NVMe SMART wear, ECC & KVM burn-in acceptance matrix…");
  const load = async () => {
    const r = await apiRequest("GET", "/baremetal/burn-in-summary");
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Burn-In Acceptance", `${r.passRatePct}% pass`, `${r.passedCount} passed · ${r.quarantinedCount} quarantined · ${r.pendingCount} pending`), kpiCard("NVMe Wear Posture", `Avg ${r.averageNvmeWearPct}%`, `Max ${r.maxNvmeWearPct}% (cap ${r.wearThresholdPct}%)`), kpiCard("ECC & RMA Status", `${r.rmaTicketCount} RMA open`, `${r.eccErrorServers} server(s) w/ ECC errors`)));
    const rows = (r.items || []).map((x) => [cellStrong(x.hostname), `${x.provider}/${x.datacenter}`, x.nvmeWearPct != null ? `${x.nvmeWearPct}%` : "—", String(x.eccUncorrectedErrors), x.kvmAvailable == null ? "—" : (x.kvmAvailable ? "KVM OK" : "No KVM"), cellPill(x.burnInState.toUpperCase(), x.burnInState === "passed" ? "ok" : (x.burnInState === "quarantined" ? "err" : "muted"))]);
    outSlot.appendChild(rows.length ? buildTable(["Server", "Location", "NVMe Wear", "ECC Errors", "KVM", "Burn-In"], rows) : cardSub("No dedicated servers enrolled yet — order or adopt a server to run the SMART/ECC burn-in gate."));
  };
  openModal("EU Dedicated Server Hardware Burn-In & Acceptance Matrix", divBox(outSlot), []);
  load();
}

function _bmOpenWireguardMeshModal() {
  const [portIn, mtuIn, outSlot] = [el("input", { class: "input", type: "number", value: "51820", min: "1024", max: "65535", style: "max-width:95px" }), el("input", { class: "input", type: "number", value: "1420", min: "1280", max: "1420", style: "max-width:85px" }), divText("Generating zero-secret WireGuard full-mesh wg0.conf peer templates…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/wireguard-mesh?port=${encodeURIComponent(portIn.value || "51820")}&mtu=${encodeURIComponent(mtuIn.value || "1420")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Mesh Topology", `${r.nodeCount} nodes · ${r.totalPeerLinks} links`, `${r.overlayCidr} · ${r.mode}`), kpiCard("Vault Rotation", `Every ${r.keyRotationDays}d`, "Zero private keys in output"), kpiCard("Mesh SHA-256", String(r.meshSha256 || "").slice(0, 12), `UDP ${r.listenPort} · MTU ${r.mtu}`)));
    const first = (r.configs || [])[0];
    if (first) outSlot.appendChild(el("pre", { class: "code-box", style: "margin-top:8px;max-height:220px;overflow:auto", text: first.wg0Conf }));
  };
  openModal("EU Bare-Metal Private WireGuard Mesh & Vault Rotation Planner", divBox(_bmRow([el("label", { class: "card-sub", text: "UDP Port:" }), portIn, el("label", { class: "card-sub", text: "MTU:" }), mtuIn, btnSm("Render Mesh", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenReadinessSealModal() {
  const [orgIn, outSlot] = [el("input", { class: "input", value: "Sovereign EU Platform", style: "max-width:220px" }), divText("Computing 5-pillar EU Bare-Metal Sovereignty & Readiness Seal…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/readiness-seal?org_name=${encodeURIComponent(orgIn.value.trim() || "Sovereign EU Platform")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Readiness Seal", `${r.overallScore}/100 (Grade ${r.grade})`, r.auditReady ? "AUDIT-READY" : "ACTION REQUIRED"), kpiCard("Fleet Posture", `${r.serverCount} server(s)`, `${r.mode} · ${r.cloudActExposedCount} CLOUD Act`), kpiCard("Seal SHA-256", String(r.sealSha256 || "").slice(0, 12), r.orgName)));
    outSlot.appendChild(buildTable(["Sovereignty Pillar", "Score", "Verification Detail"], (r.pillars || []).map((p) => [cellStrong(p.pillar), cellPill(`${p.score}/100`, p.score >= 85 ? "ok" : "warn"), p.detail])));
  };
  openModal("EU Bare-Metal Sovereignty & Operational Readiness Seal", divBox(_bmRow([el("label", { class: "card-sub", text: "Organization:" }), orgIn, btnSm("Generate Seal", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenBandwidthAuditModal() {
  const [tbIn, outSlot] = [el("input", { class: "input", type: "number", value: "20", min: "1", max: "10000", style: "max-width:110px" }), divText("Auditing EU dedicated-server unmetered bandwidth vs hyperscaler egress charges…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/bandwidth-audit?egress_tb=${encodeURIComponent(tbIn.value || "20")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Aggregate Uplink", `${r.aggregateUplinkGbps} Gbps`, `${r.unmeteredServerCount}/${r.serverCount} unmetered · ${r.mode}`), kpiCard("Monthly Egress Savings", `${r.monthlyEgressSavingsEur} €/mo`, `vs ${r.hyperscalerEgressMonthlyEur} €/mo hyperscaler (${r.monthlyEgressTb} TB)`), kpiCard("Annual Egress Savings", `${r.annualEgressSavingsEur} €/yr`, `Overage: ${r.baremetalEgressOverageEur} €/mo`)));
    outSlot.appendChild(buildTable(["Server", "Hoster / DC", "Uplink", "Included Traffic", "Overage", "Policy"], (r.items || []).map((x) => [cellStrong(x.hostname), `${x.provider}/${x.datacenter}`, `${x.uplinkGbps} Gbps`, cellPill(x.unmetered ? "UNMETERED" : `${x.includedTb} TB/mo`, "ok"), `${x.overageEur} €`, x.policy])));
  };
  openModal("EU Dedicated-Server Network Egress & Unmetered Bandwidth Audit", divBox(_bmRow([el("label", { class: "card-sub", text: "Monthly Egress (TB):" }), tbIn, btnSm("Recalculate Egress", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

function _bmOpenStorageLayoutModal() {
  const [laySel, repIn, outSlot] = [el("select", { class: "input", style: "max-width:185px" }, _bmOptionList([["raid1-nvme-luks", "RAID-1 NVMe + LUKS2"], ["raid10-nvme-luks", "RAID-10 NVMe + LUKS2"], ["zfs-mirror-luks", "ZFS Mirror + AES-GCM"], ["single-nvme-luks", "Single NVMe + LUKS2"]])), el("input", { class: "input", type: "number", value: "3", min: "1", max: "3", style: "max-width:75px" }), divText("Sizing EU dedicated-server NVMe RAID/LUKS2 & Longhorn replicated capacity…")];
  const load = async () => {
    const r = await apiRequest("GET", `/baremetal/storage-layout?layout=${encodeURIComponent(laySel.value)}&replicas=${encodeURIComponent(repIn.value || "3")}`);
    outSlot.textContent = "";
    outSlot.appendChild(kpiRow(kpiCard("Net Replicated PVC", `${r.netReplicatedPvcCapacityGib} GiB`, `${r.replicaCount}x replicas · ${r.replicaQuorumMet ? "Quorum OK" : "Add Nodes"}`), kpiCard("Longhorn Schedulable", `${r.totalLonghornSchedulableGib} GiB`, `After ${r.longhornReservePct}% reserve · ${r.totalUsablePostRaidGib} GiB usable`), kpiCard("Encryption & RAID", r.layout, r.encryption)));
    outSlot.appendChild(buildTable(["Server", "Location", "Raw NVMe", "Post-RAID", "OS/etcd", "Longhorn Sched."], (r.items || []).map((x) => [cellStrong(x.hostname), `${x.provider}/${x.datacenter}`, `${x.rawStorageGib} GiB`, `${x.usablePostRaidGib} GiB`, `${x.osAndEtcdGib} GiB`, cellPill(`${x.longhornSchedulableGib} GiB`, "ok")])));
  };
  openModal("EU Dedicated-Server NVMe RAID / LUKS2 & Longhorn Storage Planner", divBox(_bmRow([laySel, el("label", { class: "card-sub", text: "Replicas:" }), repIn, btnSm("Compute Layout", load, "btn btn-sm btn-primary")]), outSlot), []);
  load();
}

async function renderBareMetal(container) {
  const [activeTab, refreshAll, slot] = [state.baremetalTab || "radar", () => renderBareMetal(container), divText(t("loading"))];
  container.textContent = "";
  container.appendChild(pageHeader(t("navBareMetal"), t("bareMetalDesc"), "baremetal", [
    btn("Cluster Blueprints", () => _bmOpenBlueprintsModal(refreshAll), "btn btn-sm btn-primary"), btnSm("Scale-Up Advisor", _bmOpenScaleAdvisorModal), btnSm("Failover & BGP Plan", _bmOpenFailoverPlanModal), btnSm("Carbon & ESG", _bmOpenSustainabilityModal),
    btnSm("iPXE Netboot", _bmOpenIpxeProfileModal), btnSm("3-2-1 Backup Plan", _bmOpenBackupPlacementModal), btnSm("SLA Credit Audit", _bmOpenSlaAuditModal), btnSm("Latency & IXP", _bmOpenLatencyMatrixModal), btnSm("Renewals & Refresh", _bmOpenRenewalsModal), btnSm("Migration Plan", _bmOpenMigrationPlanModal), btnSm("Benchmarks", _bmOpenBenchmarksModal), btnSm("DR Drill", _bmOpenDrSimulateModal), btnSm("Budget Forecast", _bmOpenBudgetForecastModal), btnSm("Firmware & BIOS", _bmOpenFirmwareAuditModal), btnSm("Procurement RFP", _bmOpenRfpPackModal), btnSm("Rack & PDU", _bmOpenRackPlanModal), btnSm("Legal & Schrems II", _bmOpenJurisdictionAuditModal), btnSm("Burn-In Matrix", _bmOpenBurnInSummaryModal), btnSm("WireGuard Mesh", _bmOpenWireguardMeshModal), btnSm("Readiness Seal", _bmOpenReadinessSealModal), btnSm("Bandwidth & Egress", _bmOpenBandwidthAuditModal), btnSm("RAID & Longhorn", _bmOpenStorageLayoutModal), btnSm("TCO Benchmark", _bmOpenTcoBenchmarkModal), btnSm("Compliance Report", _bmOpenComplianceReportModal),
    btnSm("Maintenance Plan", _bmOpenMaintenancePlanModal), btnSm("L2 / WireGuard Plan", _bmOpenNetworkPlanModal), btnSm("Export OpenTofu HCL", _bmOpenTofuExportModal), btnSm("Ansible Inventory", _bmOpenAnsibleInventoryModal), btnSm("Enrolled Hosts →", () => navigate("hosts")), btnSm("Refresh", refreshAll),
  ]));
  container.appendChild(el("div", { class: "tabs" }, _BM_TABS.map(([id, lbl]) => el("button", { class: `tab-btn${activeTab === id ? " active" : ""}`, type: "button", text: lbl, onclick: () => { state.baremetalTab = id; refreshAll(); } }))));
  container.appendChild(slot);
  try {
    const [provData, srvData, certData, sumData] = await Promise.all([apiGetOr("/baremetal/providers", { items: [], totalActiveMonthlySpendEur: 0 }), apiGetOr("/baremetal/servers", { items: [] }), apiGetOr("/baremetal/wipe-certificates", { items: [] }), apiGetOr("/baremetal/summary", {})]);
    slot.textContent = ""; slot.appendChild(_bmBuildSummaryStrip(sumData));
    const tabMap = { radar: () => _bmRenderRadarTab(slot, provData.items || [], refreshAll), fleet: () => _bmRenderFleetTab(slot, srvData.items || [], refreshAll), matcher: () => _bmRenderMatcherTab(slot, provData.items || [], refreshAll), topology: () => _bmRenderTopologyTab(slot, srvData.items || []) };
    (tabMap[activeTab] || (() => _bmRenderProvidersTab(slot, provData, certData.items || [], refreshAll)))();
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}
