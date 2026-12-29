/* ---------- Interactive VPC & Workload Topology SVG Map ---------- */
function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  if (attrs) {
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === null || v === undefined) return;
      const kl = k.toLowerCase();
      if (k === "text") node.textContent = String(v);
      else if (kl.startsWith("on")) { if (typeof v === "function") node.addEventListener(kl.slice(2), v); }
      else if (kl === "href" || kl === "xlink:href") node.setAttribute(k, safeUrlAttr(v));
      else node.setAttribute(k, String(v));
    });
  }
  children.flat().forEach((c) => { if (c) node.appendChild(c); });
  return node;
}

async function renderTopology(container) {
  container.appendChild(pageHeader(t("navTopology"), t("topologyDesc"), "topology", [
    el("button", { class: "btn btn-sm", type: "button", text: "+ Private VPC", onclick: () => openCreateView("network") }),
    el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Launch VM", onclick: () => openCreateView("vm") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [peerData, liveCap, liveNp, liveRt, liveDs, liveSvc, liveGraph] = await Promise.all([
      apiGet(`${scopeBase()}/peerings`).catch(() => ({ items: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
      apiGet("/v1/live/routing").catch(() => ({ available: false, ingresses: [] })),
      apiGet("/v1/live/datastores").catch(() => ({ available: false, services: [], summary: {} })),
      apiGet("/v1/live/services").catch(() => ({ available: false, services: [] })),
      apiGet("/v1/live/topology/graph").catch(() => ({ available: false, summary: {}, nodes: [], edges: [] })),
    ]);
    const peerings = peerData.items || [];
    slot.textContent = "";

    const isLight = state.theme === "light";
    const strokeMuted = isLight ? "#c4bcd6" : "#3a3548";
    const fillCard = isLight ? "#ffffff" : "#1c1a22";
    const fillVpc = isLight ? "#f0e8fa" : "#251c35";
    const inkMain = isLight ? "#1a181f" : "#f3f2f6";
    const inkSub = isLight ? "#5e5770" : "#a39db3";
    const plum = "#6a33a6";
    const orange = "#e8650f";
    const okColor = isLight ? "#15803d" : "#4ade80";
    const errColor = isLight ? "#b91c1c" : "#f87171";

    if (liveGraph && liveGraph.available && (liveGraph.edges || []).length) {
      const gs = liveGraph.summary || {};
      const allEdges = liveGraph.edges || [];
      const nodeMap = Object.fromEntries((liveGraph.nodes || []).map((n) => [n.id, n]));
      const gNsSet = Array.from(new Set((liveGraph.nodes || []).map((n) => n.namespace).filter(Boolean))).sort();
      const gNsSel = el("select", { style: "max-width:165px" },
        el("option", { value: "", text: `All namespaces (${allEdges.length} links)` }),
        ...gNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const gSlot = el("div");
      function paintGraph() {
        const nf = gNsSel.value;
        const vis = allEdges.filter((e) => !nf || (nodeMap[e.from] && nodeMap[e.from].namespace === nf));
        gSlot.textContent = "";
        gSlot.appendChild(vis.length ? buildTable(["Namespace", "Source", "Relation", "Target", "Status"], vis.slice(0, 50).map((e) => {
          const srcN = nodeMap[e.from] || { namespace: "", kind: "", label: e.from, status: "" };
          const dstN = nodeMap[e.to] || { namespace: "", kind: "", label: e.to, status: "" };
          return [
            el("span", { class: "pill pill-muted mono", text: srcN.namespace || "—" }),
            el("span", { class: "mono", text: `${srcN.kind}: ${srcN.label}` }),
            cellPill(e.relation),
            el("strong", { class: "mono", text: `${dstN.kind}: ${dstN.label}` }),
            el("span", { class: `pill ${dstN.status === "ready" || dstN.status === "linked" ? "pill-ok" : "pill-warn"}`, text: dstN.status || "active" }),
          ];
        })) : el("div", { class: "card-sub", text: "No live Ingress -> Service -> Deployment edges in this namespace." }));
      }
      gNsSel.addEventListener("change", paintGraph);
      paintGraph();
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Service Dependency Graph (${gs.nodesTotal || 0} nodes · ${gs.edgesTotal || 0} edges)` }),
            el("div", { class: "card-sub", text: `${gs.ingresses || 0} HTTPS Ingresses -> ${gs.services || 0} Services -> ${gs.deployments || 0} Deployments.` }),
          ),
          el("div", { class: "page-actions" },
            gNsSel,
            el("button", { class: "btn btn-sm", type: "button", text: "Export Graph JSON", onclick: () => downloadBlob("swirl-live-topology-graph.json", JSON.stringify(liveGraph, null, 2), "application/json") }),
          ),
        ),
        gSlot,
      ));
    }

    if (liveCap && liveCap.available && Array.isArray(liveCap.namespaces) && liveCap.namespaces.length) {
      const npByNs = Object.fromEntries((liveNp.namespaceSummary || []).map((x) => [x.namespace, x]));
      const svcByNs = {};
      for (const s of (liveSvc.services || [])) {
        svcByNs[s.namespace] = (svcByNs[s.namespace] || 0) + 1;
      }
      const routeCount = (liveRt.ingresses || []).reduce((acc, ing) => acc + ((ing.routes || []).length), 0);
      const nsNodes = liveCap.namespaces.slice(0, 6);
      const dsSummary = liveDs.summary || {};
      const dsNodes = [
        ...(liveDs.services || []).map((s) => ({
          name: s.name,
          up: Boolean(s.up),
          detail: s.detail || (s.up ? "Healthy" : "Down"),
        })),
        {
          name: "Longhorn Storage",
          up: (dsSummary.longhornDegraded || 0) === 0,
          detail: `${dsSummary.longhornHealthy || 0}/${dsSummary.longhornVolumes || 0} vols · ${dsSummary.longhornDiskUsedGiB || 0} GiB`,
        },
      ];
      const edgeItems = [
        { name: "Cloudflare Edge", sub: "TLS 1.3 · Zero-Trust Tunnel", meta: `${routeCount} HTTPS routes`, ok: true },
        { name: "Traefik Ingress", sub: `${(liveRt.ingresses || []).length} Ingresses · ${(liveSvc.services || []).length} Services`, meta: `${liveSvc.unhealthyCount || 0} unhealthy svcs`, ok: (liveSvc.unhealthyCount || 0) === 0 },
        { name: "Keycloak SSO Gate", sub: "ForwardAuth · OIDC RS256", meta: `${(liveNp.policies || []).length} NetworkPolicies`, ok: true },
      ];

      const colW = 186;
      const gap = 16;
      const maxCols = Math.max(edgeItems.length, nsNodes.length, dsNodes.length, 4);
      const lSvgW = Math.max(920, maxCols * (colW + gap) + 56);
      const lSvgH = 446;
      const lSvg = svgEl("svg", {
        xmlns: "http://www.w3.org/2000/svg",
        class: "topo-svg",
        viewBox: `0 0 ${lSvgW} ${lSvgH}`,
        role: "img",
        "aria-label": "Live sovereign Kubernetes cluster network and datastore topology",
      });
      const drawLane = (y, h, label) => {
        lSvg.appendChild(svgEl("rect", { x: 14, y, width: lSvgW - 28, height: h, rx: 10, fill: "none", stroke: strokeMuted, "stroke-dasharray": "4 4", "stroke-opacity": "0.65" }));
        lSvg.appendChild(svgEl("text", { x: 26, y: y + 18, fill: inkSub, "font-size": 11, "font-weight": 700, text: label }));
      };
      drawLane(14, 110, "TIER 1 — PUBLIC EDGE, TRAEFIK INGRESS & KEYCLOAK SSO");
      drawLane(144, 134, "TIER 2 — ZERO-TRUST SEGMENTED KUBERNETES NAMESPACES");
      drawLane(298, 132, "TIER 3 — SOVEREIGN PLATFORM DATASTORES & LONGHORN STORAGE");

      const placeLiveRow = (items, y, fill, border, onClickFn) => {
        const total = items.length * colW + Math.max(0, items.length - 1) * gap;
        const startX = Math.max(28, Math.floor((lSvgW - total) / 2));
        return items.map((it, idx) => {
          const x = startX + idx * (colW + gap);
          const g = svgEl("g", { class: "topo-node", onclick: () => onClickFn(it) });
          g.appendChild(svgEl("rect", { x, y, width: colW, height: 78, rx: 9, fill, stroke: border, "stroke-width": 1.4 }));
          g.appendChild(svgEl("circle", { cx: x + 15, cy: y + 20, r: 4.5, fill: it.ok ? okColor : errColor }));
          g.appendChild(svgEl("text", { x: x + 26, y: y + 24, fill: inkMain, "font-size": 12.5, "font-weight": 700, text: String(it.name).slice(0, 21) }));
          g.appendChild(svgEl("text", { x: x + 13, y: y + 45, fill: inkSub, "font-size": 10.5, text: String(it.sub).slice(0, 29) }));
          g.appendChild(svgEl("text", { x: x + 13, y: y + 64, fill: it.accent || okColor, "font-size": 10.5, "font-weight": 600, text: String(it.meta).slice(0, 29) }));
          lSvg.appendChild(g);
          return { x: x + colW / 2, topY: y, botY: y + 78, item: it };
        });
      };

      const edgePos = placeLiveRow(edgeItems.map((e) => Object.assign({ accent: orange }, e)), 38, fillCard, orange, () => {
        state.liveTab = "routing";
        navigate("live-cluster");
      });
      const nsPos = placeLiveRow(nsNodes.map((ns) => {
        const np = npByNs[ns.namespace] || {};
        return {
          name: ns.namespace,
          sub: `${ns.activePods} pods · ${ns.requestedCpuCores}c · ${ns.requestedMemoryGiB} GiB`,
          meta: `${svcByNs[ns.namespace] || 0} svcs · ${np.policyCount || 0} NetPol${np.defaultDenyIngress ? " · Deny" : ""}`,
          ok: true,
          accent: plum,
        };
      }), 172, fillVpc, plum, () => {
        state.liveTab = "workloads";
        navigate("live-cluster");
      });
      const dsPos = placeLiveRow(dsNodes.map((d) => ({
        name: d.name,
        sub: d.detail,
        meta: d.up ? "UP · SCRAM / TLS" : "DEGRADED",
        ok: d.up,
        accent: d.up ? okColor : errColor,
      })), 326, fillCard, strokeMuted, () => {
        state.liveTab = "datastores";
        navigate("live-cluster");
      });

      // Connect Traefik Ingress -> all Namespaces (dashed orange)
      const traefikPos = edgePos[1] || edgePos[0];
      nsPos.forEach((np) => {
        const midY = (traefikPos.botY + np.topY) / 2;
        lSvg.appendChild(svgEl("path", {
          d: `M ${traefikPos.x} ${traefikPos.botY} C ${traefikPos.x} ${midY}, ${np.x} ${midY}, ${np.x} ${np.topY}`,
          fill: "none", stroke: orange, "stroke-width": 1.5, "stroke-dasharray": "5 3", "stroke-opacity": "0.8",
        }));
      });
      // Connect app/infra Namespaces -> Datastores (solid plum)
      const infraNode = nsPos.find((n) => n.item.name === "infra") || nsPos[0];
      dsPos.forEach((dp, idx) => {
        const src = nsPos[idx % nsPos.length] || infraNode;
        const midY = (src.botY + dp.topY) / 2;
        lSvg.appendChild(svgEl("path", {
          d: `M ${src.x} ${src.botY} C ${src.x} ${midY}, ${dp.x} ${midY}, ${dp.x} ${dp.topY}`,
          fill: "none", stroke: plum, "stroke-width": 1.5, "stroke-opacity": "0.65",
        }));
      });

      const ct = liveCap.totals || {};
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Sovereign Kubernetes Cluster Architecture Map" }),
            el("div", { class: "card-sub", text: `${ct.activePods || 0}/${ct.allocatablePods || 0} pods · ${routeCount} HTTPS routes · ${(liveNp.policies || []).length} NetworkPolicies · ${dsSummary.servicesHealthy || 0}/${dsSummary.servicesTotal || 0} datastores UP. Click any node to drill in.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export SVG",
              onclick: () => downloadFile("swirl-live-cluster-topology.svg", new XMLSerializer().serializeToString(lSvg), "image/svg+xml"),
            }),
            cellPill("Live Telemetry", "ok"),
          ),
        ),
        el("div", { class: "topo-wrap" }, lSvg),
      ));
    }

    const vpcs = state.resources.filter((r) => r.kind === "network");
    const edgeNodes = state.resources.filter((r) => ["loadbalancer", "public_ip", "firewall"].includes(r.kind));
    const workloads = state.resources.filter((r) => !["network", "loadbalancer", "public_ip", "firewall"].includes(r.kind));

    if (!state.resources.length) {
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "empty-state" },
          el("div", { class: "empty-title", text: "No planned IaaS VPCs or VMs in this project yet" }),
          el("div", { class: "empty-desc", text: "Create a Private VPC and a VM, Managed PostgreSQL cluster, or Kubernetes cluster to model Kube-OVN project isolation alongside the live cluster map above." }),
          el("button", { class: "btn btn-primary", type: "button", text: "+ Create Private VPC", onclick: () => openCreateView("network") }),
        ),
      ));
      return;
    }

    const colW = 210;
    const maxTier = Math.max(vpcs.length || 1, workloads.length || 1, edgeNodes.length || 1, 3);
    const svgW = Math.max(760, maxTier * (colW + 24) + 60);
    const svgH = (edgeNodes.length ? 430 : 320) + (peerings.length ? 70 : 0);

    const svg = svgEl("svg", { class: "topo-svg", viewBox: `0 0 ${svgW} ${svgH}`, role: "img", "aria-label": "Project VPC and workload topology map" });

    // Background lane bands
    const drawBand = (y, h, label) => {
      svg.appendChild(svgEl("rect", { x: 14, y, width: svgW - 28, height: h, rx: 10, fill: "none", stroke: strokeMuted, "stroke-dasharray": "4 4", "stroke-opacity": "0.65" }));
      svg.appendChild(svgEl("text", { x: 26, y: y + 18, fill: inkSub, "font-size": 11, "font-weight": 700, text: label }));
    };

    const vpcY = edgeNodes.length ? 136 : 24;
    const wlY = vpcY + 126;
    if (edgeNodes.length) drawBand(16, 102, "EDGE, GATEWAY & SECURITY GROUPS");
    drawBand(vpcY, 106, "PRIVATE KUBE-OVN VPCS (ISOLATED RFC1918 SUBNETS)");
    drawBand(wlY, 120, "WORKLOADS, DATA SERVICES & STORAGE");

    const posMap = {};
    const placeRow = (items, y, fill, borderColor) => {
      const gap = 22;
      const total = items.length * colW + Math.max(0, items.length - 1) * gap;
      const startX = Math.max(32, Math.floor((svgW - total) / 2));
      items.forEach((r, idx) => {
        const x = startX + idx * (colW + gap);
        posMap[r.id] = { x: x + colW / 2, topY: y, botY: y + 72, res: r };
        const g = svgEl("g", { class: "topo-node", onclick: () => openResourceDrawer(r) });
        g.appendChild(svgEl("rect", { x, y, width: colW, height: 72, rx: 9, fill, stroke: borderColor, "stroke-width": 1.4 }));
        const statusCol = r.actual_state === "running" ? okColor : (r.actual_state === "stopped" ? inkSub : orange);
        g.appendChild(svgEl("circle", { cx: x + 16, cy: y + 20, r: 4.5, fill: statusCol }));
        g.appendChild(svgEl("text", { x: x + 28, y: y + 24, fill: inkMain, "font-size": 13, "font-weight": 700, text: r.name.slice(0, 20) }));
        const sub = r.kind === "network"
          ? `${(r.spec && r.spec.cidr) || "10.x.0.0/24"} · ${r.region}`
          : `${r.kind.toUpperCase()} · ${r.size || "standard"}`;
        g.appendChild(svgEl("text", { x: x + 14, y: y + 44, fill: inkSub, "font-size": 11, text: sub.slice(0, 28) }));
        const rate = r.price_eur_month ? formatEur(r.price_eur_month) : r.actual_state;
        g.appendChild(svgEl("text", { x: x + 14, y: y + 61, fill: r.kind === "network" ? plum : okColor, "font-size": 11, "font-weight": 600, text: rate }));
        svg.appendChild(g);
      });
    };

    if (edgeNodes.length) placeRow(edgeNodes, 40, fillCard, orange);
    if (vpcs.length) {
      placeRow(vpcs, vpcY + 26, fillVpc, plum);
    } else {
      const gx = Math.floor((svgW - 260) / 2);
      svg.appendChild(svgEl("rect", { x: gx, y: vpcY + 28, width: 260, height: 58, rx: 9, fill: fillVpc, stroke: strokeMuted, "stroke-dasharray": "5 3" }));
      svg.appendChild(svgEl("text", { x: gx + 130, y: vpcY + 61, "text-anchor": "middle", fill: inkSub, "font-size": 12, text: "Default Project Isolation (no custom VPC)" }));
      posMap._defaultVpc = { x: gx + 130, topY: vpcY + 28, botY: vpcY + 86 };
    }
    placeRow(workloads, wlY + 28, fillCard, strokeMuted);

    // Draw edges from workloads -> VPC (explicit spec.network_id or first VPC)
    const defaultVpcPos = vpcs.length ? posMap[vpcs[0].id] : posMap._defaultVpc;
    workloads.forEach((w) => {
      const wp = posMap[w.id];
      const netId = w.spec && (w.spec.network_id || w.spec.vpc_id);
      const vp = (netId && posMap[netId]) || defaultVpcPos;
      if (wp && vp) {
        const midY = (vp.botY + wp.topY) / 2;
        svg.appendChild(svgEl("path", {
          d: `M ${vp.x} ${vp.botY} C ${vp.x} ${midY}, ${wp.x} ${midY}, ${wp.x} ${wp.topY}`,
          fill: "none", stroke: plum, "stroke-width": 1.6, "stroke-opacity": "0.75",
        }));
      }
    });
    edgeNodes.forEach((e) => {
      const ep = posMap[e.id];
      if (ep && defaultVpcPos) {
        const midY = (ep.botY + defaultVpcPos.topY) / 2;
        svg.appendChild(svgEl("path", {
          d: `M ${ep.x} ${ep.botY} C ${ep.x} ${midY}, ${defaultVpcPos.x} ${midY}, ${defaultVpcPos.x} ${defaultVpcPos.topY}`,
          fill: "none", stroke: orange, "stroke-width": 1.6, "stroke-dasharray": "5 3",
        }));
      }
    });

    // Peering banner at bottom of SVG if peerings exist
    if (peerings.length) {
      const py = wlY + 136;
      svg.appendChild(svgEl("text", { x: 26, y: py + 14, fill: inkSub, "font-size": 11, "font-weight": 700, text: `CROSS-PROJECT VPC PEERINGS (${peerings.length})` }));
      peerings.slice(0, 4).forEach((p, i) => {
        const px = 26 + i * 240;
        const active = p.status === "active";
        svg.appendChild(svgEl("rect", { x: px, y: py + 22, width: 226, height: 34, rx: 7, fill: fillCard, stroke: active ? okColor : orange }));
        svg.appendChild(svgEl("text", { x: px + 10, y: py + 43, fill: inkMain, "font-size": 11, text: `${p.direction.toUpperCase()} · ${p.status} · ${String(p.target_project_id || p.source_project_id).slice(0, 14)}` }));
      });
    }

    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Live Project Network Graph (${state.org}/${state.project})` }),
        el("span", { class: "pill pill-info", text: `${vpcs.length} VPCs · ${workloads.length} Workloads · ${peerings.length} Peerings` }),
      ),
      el("div", { class: "topo-wrap" }, svg),
      el("div", { class: "card-sub", style: "margin-top:8px", text: "Tip: Click any resource node on the map to open its live Detail Drawer (endpoints, Cozystack YAML, OpenTofu HCL, and lifecycle actions)." }),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Stateful Cloud Firewall Rule Builder ---------- */
function renderFirewalls(container) {
  container.appendChild(pageHeader(t("navFirewalls"), t("firewallsDesc"), "firewalls", [
    el("button", { class: "btn btn-sm", type: "button", text: "Inspect All Live NetworkPolicies", onclick: () => { state.liveTab = "routing"; navigate("live-cluster"); } }),
  ]));
  const liveFwSlot = el("div");
  container.appendChild(liveFwSlot);
  Promise.all([
    apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
    apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, hardware: {} })),
  ]).then(([npRes, postRes]) => {
    if ((!npRes || !npRes.available) && (!postRes || !postRes.available)) return;
    const npSum = (npRes && npRes.namespaceSummary) || [];
    const nps = (npRes && npRes.policies) || [];
    const hw = (postRes && postRes.hardware) || {};
    liveFwSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Host Firewall, Intrusion Prevention & Zero-Trust NetworkPolicies (${nps.length})` }),
          el("div", { class: "card-sub", text: "Active cluster-wide networking.k8s.io/v1 segmentation plus live bare-metal host firewall, CrowdSec, and Fail2ban telemetry." }),
        ),
        el("div", { class: "page-actions" },
          nps.length ? el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Policies CSV",
            onclick: () => downloadCsv("swirl-live-networkpolicies.csv", ["Namespace", "NetworkPolicy", "Selector", "PolicyTypes", "IngressPorts", "EgressPorts"], nps.map((p) => [p.namespace, p.name, p.selector, (p.policyTypes || []).join(";"), (p.ingressPorts || []).join(";"), (p.egressPorts || []).join(";")])),
          }) : null,
          el("span", { class: `pill ${hw.hostFirewallActive ? "pill-ok" : "pill-info"}`, text: hw.hostFirewallActive ? "Host Firewall Active" : "Live K8s NetPol" }),
        ),
      ),
      el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Active NetworkPolicies", String(nps.length), `Across ${npSum.length} namespaces`),
        kpiCard("Default-Deny Ingress", `${npSum.filter((s) => s.defaultDenyIngress).length} / ${npSum.length}`, "Namespaces zero-trust"),
        kpiCard("CrowdSec Decisions", String(hw.crowdsecDecisions || 0), "Live IPS blocks"),
        kpiCard("Fail2ban Banned IPs", String(hw.fail2banBanned || 0), hw.hostFirewallActive ? "Host nftables/ufw active" : "Host telemetry"),
      ),
      npSum.length ? buildTable(["Namespace", "Policies", "Default-Deny Ingress", "Default-Deny Egress"], npSum.map((s) => [
        cellMono(s.namespace, true),
        String(s.policyCount),
        el("span", { class: `pill ${s.defaultDenyIngress ? "pill-ok" : "pill-warn"}`, text: s.defaultDenyIngress ? "Enforced" : "Open" }),
        el("span", { class: `pill ${s.defaultDenyEgress ? "pill-ok" : "pill-muted"}`, text: s.defaultDenyEgress ? "Enforced" : "Allow-All" }),
      ])) : null,
    ));
  }).catch(() => {});
  const vpcs = state.resources.filter((r) => r.kind === "network");
  const vms = state.resources.filter((r) => r.kind === "vm");

  const ingressRules = [
    { protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" },
    { protocol: "TCP", port: 22, end_port: 22, cidr: "10.0.0.0/8" },
  ];
  const egressRules = [
    { protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" },
  ];

  const nameIn = el("input", { type: "text", value: "web-ingress-sg" });
  const targetTypeSel = el("select", null,
    el("option", { value: "network", text: "Private VPC (network)" }),
    el("option", { value: "vm", text: "Single Virtual Machine (vm)" }),
    el("option", { value: "tag", text: "Label Tag (key=value)" }),
  );
  const targetValIn = el("input", { type: "text", value: (vpcs[0] && vpcs[0].id) || (vms[0] && vms[0].id) || "vpc-core", placeholder: "Resource ID or env=prod" });
  const allowWorldCb = el("input", { type: "checkbox" });
  const justIn = el("input", { type: "text", placeholder: "Required if 0.0.0.0/0 targets SSH/DB ports (22, 5432, 3389, 6443)" });
  const allowSmtpCb = el("input", { type: "checkbox" });

  const ingList = el("div");
  const egList = el("div");
  const errSlot = el("div");
  const outSlot = el("div");

  function renderRuleList(targetEl, arr) {
    targetEl.textContent = "";
    arr.forEach((rule, idx) => {
      const protoSel = el("select", null,
        ...["TCP", "UDP", "SCTP"].map((p) => el("option", { value: p, text: p, selected: rule.protocol === p ? "selected" : null })),
      );
      protoSel.addEventListener("change", () => { rule.protocol = protoSel.value; });
      const pStart = el("input", { type: "number", value: String(rule.port), min: "1", max: "65535", placeholder: "Port" });
      pStart.addEventListener("input", () => { rule.port = Number(pStart.value) || 1; });
      const pEnd = el("input", { type: "number", value: String(rule.end_port || rule.port), min: "1", max: "65535", placeholder: "End port" });
      pEnd.addEventListener("input", () => { rule.end_port = Number(pEnd.value) || rule.port; });
      const cidrIn = el("input", { type: "text", value: rule.cidr, placeholder: "CIDR (e.g. 10.0.0.0/8)" });
      cidrIn.addEventListener("input", () => { rule.cidr = cidrIn.value.trim(); });
      targetEl.appendChild(el("div", { class: "rule-row" },
        protoSel, pStart, pEnd, cidrIn,
        el("button", { class: "btn btn-sm btn-danger", type: "button", text: "Remove", onclick: () => { arr.splice(idx, 1); renderRuleList(targetEl, arr); } }),
      ));
    });
  }
  renderRuleList(ingList, ingressRules);
  renderRuleList(egList, egressRules);

  function buildPayload() {
    let targetVal = targetValIn.value.trim() || "default-vpc";
    if (targetTypeSel.value === "tag") {
      const parts = targetVal.split("=");
      targetVal = { [(parts[0] || "tier").trim()]: (parts[1] || "web").trim() };
    }
    return {
      name: nameIn.value.trim() || "web-ingress-sg",
      target_type: targetTypeSel.value,
      target_value: targetVal,
      ingress_rules: ingressRules.map((r) => ({ protocol: r.protocol, port: r.port, end_port: r.end_port, cidr: r.cidr })),
      egress_rules: egressRules.map((r) => ({ protocol: r.protocol, port: r.port, end_port: r.end_port, cidr: r.cidr })),
      allow_world_admin: allowWorldCb.checked,
      justification: justIn.value.trim(),
      allow_smtp_port_25: allowSmtpCb.checked,
    };
  }

  async function compileRules(applyLive = false) {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", `${scopeBase()}/firewalls/compile`, { ...buildPayload(), apply: Boolean(applyLive) });
      outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Compiled Stateful NetworkPolicy (${res.manifest.metadata.name})${res.applied ? " · Applied Live" : ""}` }),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml, "NetworkPolicy YAML") }),
          ),
        ),
        el("pre", { class: "code-box", text: res.yaml }),
      ));
      toast(res.applied ? `Firewall NetworkPolicy ${res.manifest.metadata.name} applied live` : "Firewall rules validated & compiled", "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Stateful Security Group Builder" }),
      cellPill("Default-Deny Inbound · SMTP-25 Guard", "ok"),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Security Group Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Target Scope" }), targetTypeSel),
      el("div", { class: "field" }, el("label", { text: "Target ID or key=value" }), targetValIn),
    ),
    el("div", { class: "card-header", style: "margin-top:10px" },
      el("strong", { text: "Ingress Rules (Proto / Port / End Port / Source CIDR)" }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Add Ingress Rule", onclick: () => { ingressRules.push({ protocol: "TCP", port: 8080, end_port: 8080, cidr: "10.0.0.0/8" }); renderRuleList(ingList, ingressRules); } }),
    ),
    ingList,
    el("div", { class: "card-header", style: "margin-top:14px" },
      el("strong", { text: "Egress Rules (DNS UDP/TCP 53 always allowed to kube-system)" }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Add Egress Rule", onclick: () => { egressRules.push({ protocol: "TCP", port: 443, end_port: 443, cidr: "0.0.0.0/0" }); renderRuleList(egList, egressRules); } }),
    ),
    egList,
    el("div", { class: "form-row", style: "margin-top:12px" },
      el("label", { class: "check-row" }, allowWorldCb, el("span", { text: "Allow world-open (0.0.0.0/0) sensitive admin/DB port (requires justification)" })),
      el("label", { class: "check-row" }, allowSmtpCb, el("span", { text: "Override outbound SMTP port 25 abuse block" })),
    ),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Security Justification (audited)" }), justIn),
    el("div", { class: "page-actions" },
      el("button", { class: "btn btn-primary", type: "button", text: "Validate & Compile NetworkPolicy", onclick: () => compileRules(false) }),
      el("button", {
        class: "btn",
        type: "button",
        text: (state.me && state.me.driver === "kubectl") ? "Apply Live to Tenant Namespace" : "Apply Live (requires --driver kubectl)",
        disabled: !(state.me && state.me.driver === "kubectl") || (state.me && state.me.role === "viewer"),
        onclick: () => compileRules(true),
      }),
    ),
  ), outSlot);
}

/* ---------- WireGuard Site-to-Site VPN Wizard ---------- */
function renderVpn(container) {
  container.appendChild(pageHeader(t("navVpn"), t("vpnDesc"), "vpn", []));
  const firstVpc = state.resources.find((r) => r.kind === "network");
  const defaultCidr = (firstVpc && firstVpc.spec && firstVpc.spec.cidr) || "10.42.0.0/24";

  const nameIn = el("input", { type: "text", value: "hq-office" });
  const projCidrIn = el("input", { type: "text", value: defaultCidr });
  const remoteCidrsIn = el("input", { type: "text", value: "192.168.10.0/24, 192.168.20.0/24" });
  const tunnelCidrIn = el("input", { type: "text", value: "169.254.250.0/30" });
  const endpointIn = el("input", { type: "text", value: "vpn.office.example:51820" });
  const peerKeyIn = el("input", { type: "text", placeholder: "44-char base64 X25519 peer public key" });
  const listenPortIn = el("input", { type: "number", value: "51820" });
  const mtuIn = el("input", { type: "number", value: "1420" });
  const errSlot = el("div");
  const outSlot = el("div");

  function generateDemoPeerKey() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    let bin = "";
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    peerKeyIn.value = btoa(bin);
    toast("Generated sample 32-byte X25519 public key for validation", "ok");
  }

  async function compileVpn(applyLive) {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", `${scopeBase()}/vpn/compile`, {
        name: nameIn.value.trim() || "hq-office",
        project_cidr: projCidrIn.value.trim(),
        remote_cidrs: remoteCidrsIn.value.split(",").map((s) => s.trim()).filter(Boolean),
        tunnel_cidr: tunnelCidrIn.value.trim(),
        peer_endpoint: endpointIn.value.trim(),
        peer_public_key: peerKeyIn.value.trim(),
        listen_port: Number(listenPortIn.value) || 51820,
        mtu: Number(mtuIn.value) || 1420,
        apply: Boolean(applyLive),
      });
      outSlot.appendChild(el("div", { class: "grid-2", style: "margin-top:12px" },
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: "Office Router Peer Config (wg0.conf)" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Copy wg0.conf", onclick: () => copyText(res.office_peer_conf, "wg0.conf") }),
          ),
          el("div", { class: "card-sub", text: `Vault secret path: ${res.vault_secret_path} · Local key fingerprint: ${res.local_fingerprint}` }),
          el("pre", { class: "code-box", text: res.office_peer_conf }),
        ),
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Vault-Backed Gateway Manifests (${res.manifests.length} objects${res.applied ? " · applied live" : ""})` }),
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml, "WireGuard manifests") }),
          ),
          el("div", { class: "card-sub", text: "Zero plaintext private keys: mounted via Vault ExternalSecret (0400) with strict NetworkPolicy." }),
          el("pre", { class: "code-box", text: res.yaml }),
        ),
      ));
      toast(res.applied ? `WireGuard gateway applied live (${res.applied_count} objects)` : "WireGuard site-to-site gateway compiled with zero CIDR overlap", "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "WireGuard Site-to-Site Tunnel Parameters" }),
      el("button", { class: "btn btn-sm", type: "button", text: "Generate Sample Peer Key", onclick: generateDemoPeerKey }),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Tunnel Name" }), nameIn),
      el("div", { class: "field" }, el("label", { text: "Project VPC CIDR" }), projCidrIn),
      el("div", { class: "field" }, el("label", { text: "Remote Office CIDRs (comma-separated)" }), remoteCidrsIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Peer Endpoint (host:port)" }), endpointIn),
      el("div", { class: "field" }, el("label", { text: "Tunnel /30 CIDR" }), tunnelCidrIn),
      el("div", { class: "field" }, el("label", { text: "Listen UDP Port" }), listenPortIn),
      el("div", { class: "field" }, el("label", { text: "MTU (1280-1420)" }), mtuIn),
    ),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Remote Peer X25519 Public Key (44-char base64)" }), peerKeyIn),
    el("div", { class: "page-actions" },
      el("button", { class: "btn btn-primary", type: "button", text: "Validate CIDRs & Compile WireGuard Gateway", onclick: () => compileVpn(false) }),
      el("button", { class: "btn", type: "button", text: "Compile & Apply Live (kubectl)", onclick: () => compileVpn(true) }),
    ),
  ), outSlot);
}

/* ---------- S3 Object Storage, Bucket Policies & Telemetry Drains ---------- */
async function renderStorageDrains(container) {
  container.appendChild(pageHeader(t("navStorageDrains"), t("storageDrainsDesc"), "storage-drains", [
    el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Create S3 Bucket", onclick: () => openCreateView("bucket") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [keysRes, drainsRes] = await Promise.all([
      apiGet(`${scopeBase()}/buckets/keys`).catch(() => ({ items: [] })),
      apiGet(`${scopeBase()}/drains`).catch(() => ({ items: [] })),
    ]);
    slot.textContent = "";
    const buckets = state.resources.filter((r) => r.kind === "bucket");
    const keys = keysRes.items || [];
    const drains = drainsRes.items || [];

    // 0. Sovereign S3 Storage Engines & Kubernetes COSI Substrate (ADR 0048)
    slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign S3 Engines & Kubernetes COSI Driver (ADR 0048)" }),
        el("div", { class: "page-actions" },
          cellPill("BucketClass: swirl-s3-standard", "ok"),
          el("button", { class: "btn btn-sm", type: "button", text: "Open Module Catalog", onclick: () => navigate("apps") }),
        ),
      ),
      buildTable(["Engine", "Licence", "Provisioning Mode", "Role"], [
        [el("strong", { text: "Garage S3 (v2.6.0)" }), cellPill("AGPL-3.0-only (EU)"), cellMono("cosi-garage-provisioner (BucketClaim)"), "Default lightweight sovereign S3"],
        [el("strong", { text: "SeaweedFS (v4.59)" }), cellPill("Apache-2.0", "ok"), cellMono("objectStorage.seaweedfs.enabled"), "Commercial multi-tenant S3 alternative"],
      ]),
    ));

    // 1. Project S3 Buckets & Scoped Keys
    const secretBanner = el("div");
    const bNameIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets`, placeholder: "bucket-name" });
    const permSel = el("select", null,
      el("option", { value: "read-write", text: "read-write" }),
      el("option", { value: "read-only", text: "read-only" }),
    );
    const keyErr = el("div");
    const keysCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Project-Scoped S3 Access Keys (${keys.length})` }),
        el("span", { class: "pill pill-info", text: `${buckets.length} Active S3 Buckets` }),
      ),
      secretBanner,
      keyErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket Name" }), bNameIn),
        el("div", { class: "field" }, el("label", { text: "Permissions" }), permSel),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Mint S3 Access Key",
            onclick: async () => {
              keyErr.textContent = "";
              secretBanner.textContent = "";
              try {
                const issued = await apiRequest("POST", `${scopeBase()}/buckets/keys`, {
                  bucket_name: bNameIn.value.trim(),
                  permissions: permSel.value,
                });
                secretBanner.appendChild(el("div", { class: "secret-once" },
                  el("strong", { text: "Copy your S3 Secret Access Key now — it is hashed (SHA-256) and never shown again:" }),
                  el("div", { class: "mono", style: "margin-top:6px", text: `AWS_ACCESS_KEY_ID=${issued.key.access_key_id}\nAWS_SECRET_ACCESS_KEY=${issued.secret_access_key}` }),
                  el("button", { class: "btn btn-sm", style: "margin-top:8px", type: "button", text: "Copy Credentials", onclick: () => copyText(`AWS_ACCESS_KEY_ID=${issued.key.access_key_id}\nAWS_SECRET_ACCESS_KEY=${issued.secret_access_key}`, "S3 credentials") }),
                ));
                toast(`Minted S3 key ${issued.key.access_key_id}`, "ok");
                const refreshed = await apiGet(`${scopeBase()}/buckets/keys`).catch(() => ({ items: [] }));
                keysTblSlot.textContent = "";
                paintKeysTable(refreshed.items || []);
              } catch (e) { keyErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
    );
    const keysTblSlot = el("div");
    function paintKeysTable(rows) {
      keysTblSlot.textContent = "";
      if (!rows.length) {
        keysTblSlot.appendChild(el("div", { class: "card-sub", text: "No S3 access keys minted for this project yet." }));
        return;
      }
      keysTblSlot.appendChild(buildTable(["Access Key ID", "Bucket", "Permissions", "Status", "Created", "Action"],
        rows.map((k) => [
          cellMono(k.access_key_id),
          cellMono(k.bucket_name),
          k.permissions,
          statusPill(k.revoked_at ? "revoked" : "active"),
          formatDate(k.created_at),
          k.revoked_at ? cellMono("—") : el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: t("revoke"),
            onclick: async () => {
              try {
                await apiRequest("POST", `${scopeBase()}/buckets/keys/${encodeURIComponent(k.id)}/revoke`, {});
                toast(`Revoked S3 key ${k.access_key_id}`, "warn");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
      ));
    }
    paintKeysTable(keys);
    keysCard.appendChild(keysTblSlot);

    // 2. TLS-Only Bucket Policy & Lifecycle Compiler
    const polBucketIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets` });
    const pubReadCb = el("input", { type: "checkbox" });
    const expireDaysIn = el("input", { type: "number", value: "90" });
    const polOut = el("div");
    const policyCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "TLS-Only Bucket Policy & Lifecycle Compiler" }),
        cellPill("DenyInsecureTransport Enforced", "ok"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket Name" }), polBucketIn),
        el("div", { class: "field" }, el("label", { text: "Auto-Expire Objects After (days)" }), expireDaysIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, pubReadCb, el("span", { text: "Allow explicit anonymous s3:GetObject (public static assets only)" })),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Policy & Lifecycle JSON",
        onclick: async () => {
          polOut.textContent = "";
          try {
            const res = await apiRequest("POST", `${scopeBase()}/buckets/policy`, {
              bucket_name: polBucketIn.value.trim(),
              public_read: pubReadCb.checked,
              lifecycle_rules: [{ id: "expire-old", prefix: "", expiration_days: Number(expireDaysIn.value) || 90, abort_incomplete_multipart_days: 7 }],
            });
            const txt = JSON.stringify({ policy: res.policy, lifecycle: res.lifecycle }, null, 2);
            polOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(txt, "Bucket policy JSON") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: txt }),
            ));
          } catch (e) { polOut.appendChild(renderActionableError(e)); }
        },
      }),
      polOut,
    );

    // 3. Namespace-Isolated Telemetry Drains
    const dNameIn = el("input", { type: "text", value: "siem-logs" });
    const dTypeSel = el("select", null,
      ...["otlp-http", "syslog-tls", "loki", "http-json"].map((x) => el("option", { value: x, text: x })),
    );
    const dUrlIn = el("input", { type: "text", value: "https://siem.example.eu/v1/logs" });
    const dAllowIn = el("input", { type: "text", value: "siem.example.eu" });
    const dErr = el("div");
    const drainsCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Namespace-Isolated Telemetry Drains (${drains.length})` }),
        cellPill("TLS-Only · Vault Credentials"),
      ),
      dErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Drain Name" }), dNameIn),
        el("div", { class: "field" }, el("label", { text: "Protocol" }), dTypeSel),
        el("div", { class: "field" }, el("label", { text: "Encrypted Endpoint URL" }), dUrlIn),
        el("div", { class: "field" }, el("label", { text: "Allowed Egress Hosts (comma)" }), dAllowIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Register Telemetry Drain",
        onclick: async () => {
          dErr.textContent = "";
          try {
            const res = await apiRequest("POST", `${scopeBase()}/drains`, {
              name: dNameIn.value.trim(),
              drain_type: dTypeSel.value,
              endpoint_url: dUrlIn.value.trim(),
              allowed_egress_hosts: dAllowIn.value.split(",").map((s) => s.trim()).filter(Boolean),
              signals: ["logs", "metrics"],
            });
            toast(`Drain ${res.drain.name} created`, "ok");
            renderView();
          } catch (e) { dErr.appendChild(renderActionableError(e)); }
        },
      }),
      drains.length ? el("div", { style: "margin-top:12px" }, buildTable(["Name", "Type", "Endpoint", "Signals", "Vault Secret", "Manifests"],
        drains.map((d) => [
          el("strong", { text: d.name }),
          cellMono(d.drain_type),
          cellMono(d.endpoint_url),
          (d.signals || []).join(", "),
          cellMono(d.vault_secret_path),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "View YAML",
            onclick: async () => {
              try {
                const m = await apiGet(`${scopeBase()}/drains/${encodeURIComponent(d.id)}/manifests`);
                const drainBtns = [
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(m.yaml, "Drain manifests") }),
                ];
                if (state.me && state.me.live_k8s) {
                  drainBtns.push(el("button", {
                    class: "btn btn-sm btn-primary",
                    type: "button",
                    text: "Apply Live (apps-int)",
                    onclick: async () => {
                      try {
                        const ap = await apiRequest("POST", "/v1/live/apply/log-drain", {
                          namespace: "apps-int",
                          manifest: { metadata: { name: d.name }, spec: { endpoint_url: d.endpoint_url, drain_type: d.drain_type }, yaml: m.yaml },
                        });
                        toast(`${ap.action} live log drain ${ap.namespace}/${ap.name}`, "ok");
                        closeModal();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }));
                }
                if (state.me && state.me.live_gitlab) {
                  drainBtns.push(el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Open GitOps MR",
                    onclick: async () => {
                      try {
                        const mr = await apiRequest("POST", "/v1/live/gitlab/observability-mr", { kind: "log-drain", name: d.name, yaml: m.yaml });
                        toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }));
                }
                drainBtns.push(el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }));
                openModal(`Drain Manifests: ${d.name}`, el("pre", { class: "code-box", text: m.yaml }), drainBtns);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
      )) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No external telemetry drains configured for this project." }),
    );

    slot.appendChild(keysCard);
    slot.appendChild(policyCard);

    // 2b. Ransomware-Resilient WORM / S3 Object-Lock Policy Compiler
    const wBktIn = el("input", { type: "text", value: `${state.org}-worm-backups` });
    const wDaysIn = el("input", { type: "number", value: "35", min: "30" });
    const wLegalCb = el("input", { type: "checkbox" });
    wLegalCb.addEventListener("change", () => { if (wLegalCb.checked && Number(wDaysIn.value) < 3650) wDaysIn.value = "3650"; });
    const wOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Ransomware-Resilient WORM / S3 Object-Lock Policy Compiler" }),
        cellPill("COMPLIANCE Mode · Append-Only Writer · L123-22 Ready", "ok"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Off-Site Backup Bucket" }), wBktIn),
        el("div", { class: "field" }, el("label", { text: "Retention Days (>=30 operational / >=3650 legal)" }), wDaysIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, wLegalCb, el("span", { text: "French Code de commerce art. L123-22 10-year legal archive (3650d minimum)" })),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile WORM Object-Lock & Append-Only Writer Policy",
        onclick: async () => {
          wOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/buckets/worm`, {
              bucket_name: wBktIn.value.trim(),
              retention_days: Number(wDaysIn.value),
              legal_archive: wLegalCb.checked,
            });
            const txt = JSON.stringify(r, null, 2);
            wOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy WORM Policy JSON", onclick: () => copyText(txt, "WORM policy JSON") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: txt }),
            ));
          } catch (e) { wOut.appendChild(renderActionableError(e)); }
        },
      }),
      wOut,
    ));

    slot.appendChild(drainsCard);

    // 4. SigV4 Presigned S3 URL Minter & Tunable Tenant Alert Thresholds
    const psBktIn = el("input", { type: "text", value: (buckets[0] && buckets[0].name) || `${state.project}-assets` });
    const psKeyIn = el("input", { type: "text", value: "exports/report-2026.csv" });
    const psMethSel = el("select", null, el("option", { value: "GET", text: "GET (download)" }), el("option", { value: "PUT", text: "PUT (upload)" }));
    const psExpIn = el("input", { type: "number", value: "900", min: "60", max: "604800" });
    const psAkIn = el("input", { type: "text", placeholder: "SWIRL... access key ID" });
    const psSkIn = el("input", { type: "password", placeholder: "Secret access key (never stored)" });
    const psOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "SigV4 Presigned S3 Object URL Minter" }),
        cellPill("HTTPS-Only · Max 7 Days (604800s)"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Bucket" }), psBktIn),
        el("div", { class: "field" }, el("label", { text: "Object Key" }), psKeyIn),
        el("div", { class: "field" }, el("label", { text: "Method" }), psMethSel),
        el("div", { class: "field" }, el("label", { text: "Expiry (seconds)" }), psExpIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Access Key ID" }), psAkIn),
        el("div", { class: "field" }, el("label", { text: "Secret Access Key" }), psSkIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Mint SigV4 Presigned URL",
        onclick: async () => {
          psOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/buckets/presign`, {
              bucket_name: psBktIn.value.trim(), object_key: psKeyIn.value.trim(),
              method: psMethSel.value, expires_seconds: Number(psExpIn.value) || 900,
              access_key_id: psAkIn.value.trim(), secret_access_key: psSkIn.value,
            });
            psOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy URL", onclick: () => copyText(r.url, "Presigned URL") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: r.url }),
            ));
          } catch (e) { psOut.appendChild(renderActionableError(e)); }
        },
      }),
      psOut,
    ));

    const alCpuIn = el("input", { type: "number", value: "0.10", step: "0.01" });
    const alVolIn = el("input", { type: "number", value: "0.85", step: "0.05" });
    const alPgIn = el("input", { type: "number", value: "30", step: "5" });
    const alBktIn = el("input", { type: "number", value: "0.85", step: "0.05" });
    const alOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Tunable Tenant-Scoped PrometheusRule Alert Thresholds" }),
        el("span", { class: "pill pill-ok", text: `Namespace-Pinned: tenant-${state.org}-${state.project}` }),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "VM CPU Steal Ratio (0.02..0.50)" }), alCpuIn),
        el("div", { class: "field" }, el("label", { text: "Volume Used Ratio (0.50..0.95)" }), alVolIn),
        el("div", { class: "field" }, el("label", { text: "PostgreSQL Lag (5..300s)" }), alPgIn),
        el("div", { class: "field" }, el("label", { text: "S3 Quota Ratio (0.50..0.98)" }), alBktIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Namespace-Isolated PrometheusRule",
        onclick: async () => {
          alOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/alerts/compile`, {
              thresholds: {
                vm_cpu_steal_ratio: Number(alCpuIn.value),
                volume_used_ratio: Number(alVolIn.value),
                postgres_lag_seconds: Number(alPgIn.value),
                bucket_used_ratio: Number(alBktIn.value),
              },
            });
            alOut.appendChild(el("div", { style: "margin-top:10px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy PrometheusRule YAML", onclick: () => copyText(r.yaml, "PrometheusRule YAML") }),
              el("pre", { class: "code-box", style: "margin-top:6px", text: r.yaml }),
            ));
          } catch (e) { alOut.appendChild(renderActionableError(e)); }
        },
      }),
      alOut,
    ));

    // 5. Shared RWX File Volume Claim Compiler (Longhorn RWX / External NAS NFS)
    const rwxNameIn = el("input", { type: "text", value: `${state.project}-shared-media`, placeholder: "shared-media" });
    const rwxSizeIn = el("input", { type: "number", value: "25", min: "5", max: "2000" });
    const rwxScSel = el("select", null,
      el("option", { value: "longhorn-rwx", text: "longhorn-rwx (NFSv4 Share Manager + Longhorn backup)" }),
      el("option", { value: "nas-nfs", text: "nas-nfs (External NAS NFSv4)" }),
    );
    const rwxOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Shared ReadWriteMany (RWX) File Volume Manager" }),
        cellPill("Quota-Checked · Multi-Replica POSIX"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Volume Claim Name" }), rwxNameIn),
        el("div", { class: "field" }, el("label", { text: "Size (GiB)" }), rwxSizeIn),
        el("div", { class: "field" }, el("label", { text: "RWX StorageClass" }), rwxScSel),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Compile Quota-Checked RWX PVC",
        onclick: async () => {
          rwxOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/volumes/shared-rwx`, {
              name: rwxNameIn.value.trim(),
              size_gib: Number(rwxSizeIn.value) || 25,
              storage_class: rwxScSel.value,
            });
            rwxOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Protocol: ${r.protocol}` }),
                el("span", { class: "pill pill-info", text: `Quota After: ${r.quotaAfterGiB} / ${r.quotaLimitGiB} GiB` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy PVC YAML", onclick: () => copyText(r.yaml, "RWX PVC YAML") }),
              ),
              el("div", { class: "card-sub", style: "margin-bottom:6px", text: r.advisory }),
              renderCodeBox(r.yaml, "yaml"),
            ));
          } catch (e) { rwxOut.appendChild(renderActionableError(e)); }
        },
      }),
      rwxOut,
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- VMware vSphere / RVTools Migration Studio ---------- */
function renderVmwareMigration(container) {
  container.appendChild(pageHeader(t("navVmware"), t("vmwareDesc"), "vmware", []));
  const sampleCsv = [
    "VM,OS,CPUs,Memory,DisksGiB,firmware,network,has_snapshots,has_rdm",
    "erp-app-01,Ubuntu 24.04 LTS,4,8192,80;200,efi,corp-vlan,false,false",
    "ad-dc-01,Windows Server 2022,4,16384,120,efi,corp-vlan,true,false",
    "legacy-san-db,RHEL 9,8,32768,100;500,efi,db-vlan,false,true",
  ].join("\n");
  const csvIn = el("textarea", { rows: "7" });
  csvIn.value = sampleCsv;
  const nsIn = el("input", { type: "text", value: `tenant-${state.org}-${state.project}` });
  const vcUrlIn = el("input", { type: "text", placeholder: "https://vcenter.corp.example (optional for CDI VDDK)" });
  const vcSecIn = el("input", { type: "text", placeholder: "vcenter-creds (optional Secret ref)" });
  const vcThumbIn = el("input", { type: "text", placeholder: "AA:BB:CC:... (optional SHA-1 thumbprint)" });
  const errSlot = el("div");
  const outSlot = el("div");

  async function runPlan(applyLive) {
    errSlot.textContent = "";
    outSlot.textContent = "";
    try {
      const res = await apiRequest("POST", "/migrations/vmware/plan", {
        org_id: state.org,
        project_id: state.project,
        csv_text: csvIn.value,
        namespace: nsIn.value.trim() || `tenant-${state.org}-${state.project}`,
        vcenter_url: vcUrlIn.value.trim() || undefined,
        vcenter_secret_ref: vcSecIn.value.trim() || undefined,
        vcenter_thumbprint: vcThumbIn.value.trim() || undefined,
        apply: Boolean(applyLive),
      });
      outSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Total VMs" }), el("div", { class: "kpi-value", text: String(res.vm_count) }), el("div", { class: "kpi-meta", text: `${res.linux_vm_count} Linux · ${res.windows_vm_count} Windows` })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Fixed Migration Quote" }), el("div", { class: "kpi-value", text: formatEur(res.fixed_migration_fee_eur) }), el("div", { class: "kpi-meta", text: `150 ${res.currency || activeCurrency()} Linux / 250 ${res.currency || activeCurrency()} Windows` })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Swirl Monthly Hosting" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: formatEur(res.monthly_hosting_eur) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Blockers / Warnings" }), el("div", { class: "kpi-value", text: `${(res.blockers || []).length} / ${(res.warnings || []).length}` })),
      ));
      if ((res.blockers || []).length || (res.warnings || []).length) {
        outSlot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Pre-Migration Audit Findings" })),
          ...(res.blockers || []).map((b) => el("div", { class: "err-callout", style: "margin-bottom:8px" }, el("div", { class: "err-title", text: "Blocker (must resolve before cut-over)" }), el("div", { text: b }))),
          ...(res.warnings || []).map((w) => el("div", { class: "secret-once", style: "margin-bottom:8px" }, el("strong", { text: "Warning: " }), el("span", { text: w }))),
        ));
      }
      outSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "VM Size Mapping & Fixed Quote" })),
        buildTable(["VM", "Guest OS", "Source", "Swirl Size", `Hosting ${res.currency || activeCurrency()}/mo`, "Migration Fee"],
          (res.vms || []).map((v) => [
            el("strong", { text: v.name }),
            el("span", { class: `pill ${v.os_family === "windows" ? "pill-warn" : "pill-info"}`, text: `${v.os_family}: ${v.guest_os}` }),
            `${v.source_vcpus}c / ${Math.round(v.source_memory_mib / 1024)}G / [${v.source_disks_gib.join("+")}G]`,
            cellMono(v.target_size),
            formatEur(v.monthly_hosting_eur),
            formatEur(v.fixed_migration_fee_eur),
          ])),
      ));
      outSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Generated KubeVirt VirtualMachine & CDI DataVolume YAML${res.applied ? ` (${res.applied_count} applied live)` : ""}` }),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(res.yaml || "", "KubeVirt migration YAML") }),
            el("button", { class: "btn btn-sm", type: "button", text: "Download YAML", onclick: () => downloadFile(`${state.org}-vmware-kubevirt.yaml`, res.yaml || "", "text/yaml") }),
          ),
        ),
        el("pre", { class: "code-box", text: res.yaml || "" }),
      ));
      toast(res.applied ? `Applied ${res.applied_count} CDI/KubeVirt migration objects live` : `Planned migration for ${res.vm_count} VMware VMs`, "ok");
    } catch (e) { errSlot.appendChild(renderActionableError(e)); }
  }

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "RVTools / vSphere Inventory Input (CSV)" }),
      cellPill("Linux + Windows VirtIO/UEFI/TPM 2.0"),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Target Kubernetes Namespace" }), nsIn),
      el("div", { class: "field" }, el("label", { text: "vCenter HTTPS URL (optional)" }), vcUrlIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "vCenter Credentials Secret Ref" }), vcSecIn),
      el("div", { class: "field" }, el("label", { text: "vCenter TLS Thumbprint" }), vcThumbIn),
    ),
    el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "RVTools CSV Rows" }), csvIn),
    el("div", { class: "page-actions" },
      el("button", { class: "btn btn-primary", type: "button", text: "Analyze Estate & Generate KubeVirt Manifests", onclick: () => runPlan(false) }),
      el("button", { class: "btn", type: "button", text: "Apply CDI/KubeVirt Live (kubectl)", onclick: () => runPlan(true) }),
    ),
  ), outSlot);
}

/* ---------- Organization Governance & EU Data Act Zero-Fee Exit Hub ---------- */
async function renderOrgExit(container) {
  container.appendChild(pageHeader(t("navOrgExit"), t("orgExitDesc"), "org-exit", [
    (state.me && state.me.live_k8s) ? el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "EU Data Act Exit Proof (.md)",
      onclick: async () => {
        const eSlot = el("div", { class: "card-sub", text: "Generating SHA-256 EU Data Act live exit & portability proof…" });
        let cachedMd = "";
        openModal("Swirl Cloud — EU Data Act Live Exit & Portability Checklist", eSlot, [
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-eu-data-act-exit-proof.md", cachedMd, "text/markdown"); } }),
          el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/exit/checklist");
          cachedMd = res.markdown || "";
          const sm = res.summary || {};
          eSlot.textContent = "";
          eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Portability Readiness", `${sm.readinessPct ?? 0}%`, `${sm.passed || 0} / ${sm.total || 0} controls passing`),
            kpiCard("Proof SHA-256", (res.integritySha256 || "").slice(0, 12), "EU Reg. 2023/2854"),
          ));
          eSlot.appendChild(buildTable(["Portability Control", "Status", "Live Evidence"], (res.checks || []).map((c) => [
            el("strong", { text: c.control }),
            el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : "pill-warn"}`, text: c.status.toUpperCase() }),
            el("span", { class: "mono", style: "font-size:12px", text: c.evidence }),
          ])));
        } catch (e) {
          eSlot.textContent = "";
          eSlot.appendChild(renderActionableError(e));
        }
      },
    }) : null,
  ].filter(Boolean)));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [orgQuotas, orgPolicy] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/quotas`).catch(() => null),
      apiGet(`/orgs/${encodeURIComponent(state.org)}/policy`).catch(() => null),
    ]);
    slot.textContent = "";

    if (orgQuotas) {
      const u = orgQuotas.used || {};
      slot.appendChild(el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: `Org ${state.org} Active Spend` }), el("div", { class: "kpi-value", text: formatEur(u.monthly_eur) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Total vCPU" }), el("div", { class: "kpi-value", text: String(u.vcpu ?? 0) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Total RAM (MiB)" }), el("div", { class: "kpi-value", text: String(u.memory_mib ?? 0) })),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Org Storage (GiB)" }), el("div", { class: "kpi-value", text: String(u.volume_gib ?? 0) })),
      ));
    }

    // Org Policy & Kill-Switch Card
    const polErr = el("div");
    const orgCeilIn = el("input", { type: "number", value: String((orgPolicy && orgPolicy.monthly_ceiling_eur) ?? 2000) });
    const dualIn = el("input", { type: "number", value: String((orgPolicy && orgPolicy.dual_approval_threshold_eur) ?? 250) });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Organization Order Policy & Kill-Switch (${state.org})` }),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Suspend Org",
            onclick: () => openConfirmModal(
              `Suspend Organization ${state.org}`,
              `Type "${state.org}" to trigger the abuse kill-switch (stops workloads and revokes org keys).`,
              state.org,
              async () => {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/suspend`, { reason: "console operator kill-switch" });
                toast(`Organization ${state.org} SUSPENDED`, "warn");
                renderView();
              },
            ),
          }),
          el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: "Unsuspend Org",
            onclick: async () => {
              try {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/unsuspend`, { reason: "console operator lift" });
                toast(`Organization ${state.org} unsuspended`, "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ),
      ),
      polErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: `Org Monthly Spending Ceiling (${activeCurrency()})` }), orgCeilIn),
        el("div", { class: "field" }, el("label", { text: `Dual-Approval Order Threshold (${activeCurrency()})` }), dualIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Org Policy",
        onclick: async () => {
          polErr.textContent = "";
          try {
            await apiRequest("PUT", `/orgs/${encodeURIComponent(state.org)}/policy`, {
              monthly_ceiling_eur: Number(orgCeilIn.value),
              dual_approval_threshold_eur: Number(dualIn.value),
            });
            toast("Organization policy updated", "ok");
          } catch (e) { polErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    // EU Data Act Zero-Fee Exit Generator
    const noticeIn = el("input", { type: "number", value: "30", min: "1", max: "60" });
    const transIn = el("input", { type: "number", value: "30", min: "30", max: "210" });
    const retIn = el("input", { type: "number", value: "30", min: "30" });
    const exitErr = el("div");
    const exitOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "EU Data Act Zero-Fee Exit & Switching Pack (Reg. EU 2023/2854)" }),
        el("span", { class: "pill pill-ok", text: `${activeCurrency()} 0.00 Switching & Egress Fee` }),
      ),
      exitErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Notice Period (<=60d)" }), noticeIn),
        el("div", { class: "field" }, el("label", { text: "Transition Window (>=30d)" }), transIn),
        el("div", { class: "field" }, el("label", { text: "Post-Exit Retrieval (>=30d)" }), retIn),
      ),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Generate SHA-256 Exit Schedule & OpenTofu Export",
        onclick: async () => {
          exitErr.textContent = "";
          exitOut.textContent = "";
          try {
            const res = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/data-act/exit`, {
              notice_days: Number(noticeIn.value),
              transition_days: Number(transIn.value),
              post_exit_retrieval_days: Number(retIn.value),
              switching_fee_eur: 0.0,
              egress_fee_eur: 0.0,
              project_id: state.project,
            });
            const sch = res.schedule;
            exitOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:10px" },
                el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Download Exit Schedule JSON", onclick: () => downloadFile(`${state.org}-data-act-exit.json`, JSON.stringify(res, null, 2), "application/json") }),
                el("button", {
                  class: "btn btn-sm btn-primary",
                  type: "button",
                  text: "Download Signed Exit Bundle (.tar.gz)",
                  onclick: async () => {
                    try {
                      const headers = { "Content-Type": "application/json" };
                      if (state.token) headers.Authorization = "Bearer " + state.token;
                      const r = await fetch(`${API_BASE}/orgs/${encodeURIComponent(state.org)}/data-act/exit-bundle`, {
                        method: "POST",
                        headers,
                        credentials: "same-origin",
                        body: JSON.stringify({
                          notice_days: Number(noticeIn.value),
                          transition_days: Number(transIn.value),
                          post_exit_retrieval_days: Number(retIn.value),
                          switching_fee_eur: 0.0,
                          egress_fee_eur: 0.0,
                          project_id: state.project,
                        }),
                      });
                      if (!r.ok) throw new Error((await r.text()) || `HTTP ${r.status}`);
                      const blob = await r.blob();
                      const url = URL.createObjectURL(blob);
                      const a = el("a", { href: url, download: `swirl-exit-${state.org}.tar.gz` });
                      document.body.appendChild(a);
                      a.click();
                      a.remove();
                      URL.revokeObjectURL(url);
                      const sha = r.headers.get("X-Swirl-Exit-Sha256") || "";
                      toast(`Downloaded signed exit bundle${sha ? ` (SHA-256 ${sha.slice(0, 12)}…)` : ""}`, "ok");
                    } catch (e) { toast(e.message, "err"); }
                  },
                }),
                res.opentofu_hcl ? el("button", { class: "btn btn-sm", type: "button", text: "Download Full Org OpenTofu (.tf)", onclick: () => downloadFile(`${state.org}-exit.tf`, res.opentofu_hcl, "text/plain") }) : null,
                el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(sch.manifestSha256 || "").slice(0, 20)}...` }),
              ),
              el("div", { class: "card-sub", text: `Transition completes by ${sch.transitionCompletesBy} · Cryptographic erasure after ${sch.cryptographicErasureDate} · ${res.resource_count} exported resources` }),
              buildTable(["Data Class", "Open Standard Format"],
                (sch.exportableDataInventory || []).map((d) => [cellMono(d.id), d.format])),
            ));
            toast("EU Data Act zero-fee exit package generated", "ok");
          } catch (e) { exitErr.appendChild(renderActionableError(e)); }
        },
      }),
      exitOut,
    ));

    // Live 11-Domain Sovereign Exit Readiness Matrix (./install.sh --export)
    const expSlot = el("div", { class: "card-sub", text: t("loading") });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live 11-Domain Sovereign Exit Export Readiness (./install.sh --export)" }),
          el("div", { class: "card-sub", text: "Verifies live availability across all 11 Data Act sovereign export domains with mandatory customer-key encryption for Vault KV and offline SHA-256 manifest verification." }),
        ),
        cellPill("11-Domain Contract", "ok"),
      ),
      expSlot,
    ));
    apiGet("/v1/live/export/readiness").then((er) => {
      expSlot.textContent = "";
      expSlot.appendChild(el("div", { class: "page-actions", style: "margin-bottom:10px" },
        el("span", { class: `pill ${er.readyDomains === er.totalDomains ? "pill-ok" : "pill-info"}`, text: `${er.readyDomains}/${er.totalDomains} Domains Ready` }),
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Export CLI", onclick: () => copyText(er.cliCommand || "", "Export CLI command") }),
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Offline Verify CLI", onclick: () => copyText(er.verifyCommand || "", "Offline verify command") }),
      ));
      expSlot.appendChild(el("pre", { class: "code-box", style: "margin-bottom:10px", text: `${er.cliCommand}\n${er.verifyCommand}` }));
      expSlot.appendChild(buildTable(["Export Domain", "Status", "Live Cluster Evidence"], (er.domains || []).map((d) => [
        cellMono(d.domain, true),
        el("span", { class: `pill ${d.ready ? "pill-ok" : "pill-muted"}`, text: d.ready ? "Ready" : "Offline" }),
        d.liveEvidence || "—",
      ])));
    }).catch((e) => { expSlot.textContent = ""; expSlot.appendChild(renderActionableError(e)); });
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Hierarchical Config, Write-Only Secrets & Webhooks Studio ---------- */
async function renderConfigWebhooks(container) {
  container.appendChild(pageHeader(t("navConfigWebhooks"), t("configWebhooksDesc"), "config-webhooks", [
    (state.me && state.me.live_k8s) ? el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "ConfigMap Size & Leak Audit",
      onclick: async () => {
        const cSlot = el("div", { class: "card-sub", text: "Scanning ConfigMap etcd footprints (1 MiB ceiling) and secret-like key names…" });
        openModal("Live ConfigMap Size & Secret-Leak Hygiene Audit", cSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/configmaps/audit");
          const smC = res.summary || {};
          const cms = res.largestConfigMaps || [];
          const susp = res.suspiciousKeys || [];
          cSlot.textContent = "";
          cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("ConfigMaps Audited", String(smC.configMapsAudited || 0), `Largest: ${smC.largestSizeKiB ?? 0} KiB`),
            kpiCard("etcd Size Watch (>500 KiB)", String((smC.over500KiB || 0) + (smC.over750KiB || 0)), `${smC.over750KiB || 0} critical (>750 KiB)`),
            kpiCard("Suspicious Secret Keys", String(smC.suspiciousKeysCount || 0), "Key names only (values unread)"),
          ));
          if (susp.length) {
            cSlot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Flagged ${susp.length} key name(s) that may belong in Vault/ExternalSecrets instead of plaintext ConfigMaps.` }));
            cSlot.appendChild(buildTable(["Namespace", "ConfigMap", "Suspicious Key Name"], susp.slice(0, 20).map((s) => [s.namespace, cellMono(s.configMap), cellMono(s.key, true)])));
          }
          cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: "Largest ConfigMaps (vs 1,024 KiB etcd limit)" }));
          cSlot.appendChild(buildTable(["Namespace / Name", "Keys", "Size KiB", "etcd %", "Status"], cms.slice(0, 25).map((c) => [
            el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.name}` }),
            String(c.keysCount),
            el("span", { class: "mono", text: `${c.sizeKiB} KiB` }),
            `${c.etcdLimitPct}%`,
            el("span", { class: `pill ${c.status === "ok" ? "pill-ok" : (c.status === "watch" ? "pill-warn" : "pill-err")}`, text: c.status }),
          ])));
        } catch (e) {
          cSlot.textContent = "";
          cSlot.appendChild(renderActionableError(e));
        }
      },
    }) : null,
  ].filter(Boolean)));
  const envFilterSel = el("select", { style: "max-width:140px" },
    ...["int", "uat", "prod"].map((e) => el("option", { value: e, text: e })),
  );
  const appFilterIn = el("input", { type: "text", value: "", placeholder: "Optional app filter (e.g. web)", style: "max-width:200px" });
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);

  async function loadAll() {
    slot.textContent = t("loading");
    try {
      const envVal = envFilterSel.value || "int";
      const appVal = appFilterIn.value.trim();
      const qs = `?env=${encodeURIComponent(envVal)}${appVal ? `&app=${encodeURIComponent(appVal)}` : ""}`;
      const [cfg, wh] = await Promise.all([
        apiGet(`${scopeBase()}/config${qs}`),
        apiGet(`${scopeBase()}/webhooks`).catch(() => ({ items: [] })),
      ]);
      slot.textContent = "";

      // 0. Live HashiCorp Vault KV v2 Write-Only Application Secrets Backend
      const isLiveVault = Boolean(state.me && state.me.live_vault);
      if (isLiveVault) {
        const vAppIn = el("input", { type: "text", value: appVal || state.project || "shop", placeholder: "app slug (e.g. shop)" });
        const vEnvSel = el("select", null, ...["int", "uat", "prod", "preview"].map((x) => el("option", { value: x, text: x, selected: x === envVal ? "selected" : null })));
        const vSubIn = el("input", { type: "text", value: "app", placeholder: "subpath (default: app)" });
        const vKeyIn = el("input", { type: "text", placeholder: "SECRET_KEY_NAME" });
        const vValIn = el("input", { type: "password", placeholder: "Write-only value (cleared immediately after save)" });
        const vDotenvIn = el("textarea", { rows: "2", placeholder: "KEY_A=value1\nKEY_B=value2" });
        const vErr = el("div");
        const vMetaSlot = el("div", { class: "card-sub", style: "margin:8px 0", text: "Click Load Vault Metadata to inspect current version & managed key names (values are never readable)." });

        const loadVaultMeta = async () => {
          vErr.textContent = "";
          vMetaSlot.textContent = "Querying live HashiCorp Vault metadata…";
          try {
            const a = vAppIn.value.trim();
            const e = vEnvSel.value;
            const s = vSubIn.value.trim() || "app";
            const res = await apiGet(`/v1/live/vault/apps/${encodeURIComponent(a)}/${encodeURIComponent(e)}?subkey=${encodeURIComponent(s)}`);
            const m = res.metadata || {};
            vMetaSlot.textContent = "";
            if (!m.exists) {
              vMetaSlot.appendChild(el("div", { class: "callout info", text: `Path secret/apps/${a}/${e}/${s} does not exist yet in Vault. Existing subpaths in ${a}/${e}: ${(res.paths || []).join(", ") || "none"}.` }));
            } else {
              vMetaSlot.appendChild(el("div", { class: "callout ok" },
                el("strong", { text: `LIVE Vault secret/apps/${a}/${e}/${s} · v${m.currentVersion}` }),
                el("div", { text: `Updated: ${formatDate(m.updatedTime)} by ${m.updatedBy || "platform"} · Plaintext readable by Console: NO (write-only Vault policy)` }),
                el("div", { style: "margin-top:4px", text: `Managed key names: ${(m.managedKeys || []).join(", ") || "(written outside Console — key names not tracked in custom_metadata)"}` }),
              ));
            }
          } catch (err) { vMetaSlot.textContent = ""; vErr.appendChild(renderActionableError(err)); }
        };

        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live HashiCorp Vault KV v2 Backend (Write-Only)" }),
              el("div", { class: "card-sub", text: "Writes directly to in-cluster Vault secret/data/apps/<app>/<env>/<subkey> via projected Kubernetes JWT. External Secrets Operator syncs changes into pods; Console policy strictly denies plaintext reads." }),
            ),
            cellPill("LIVE VAULT · WRITE-ONLY", "ok"),
          ),
          vErr,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Application Slug" }), vAppIn),
            el("div", { class: "field" }, el("label", { text: "Environment" }), vEnvSel),
            el("div", { class: "field" }, el("label", { text: "Secret Subpath" }), vSubIn),
            el("div", { class: "field", style: "justify-content:flex-end" },
              el("button", { class: "btn btn-sm", type: "button", text: "Load Vault Metadata", onclick: loadVaultMeta }),
            ),
          ),
          vMetaSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Secret Key Name" }), vKeyIn),
            el("div", { class: "field" }, el("label", { text: "Secret Value (Write-Only)" }), vValIn),
          ),
          el("div", { class: "toolbar" },
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Write / Patch Key to Live Vault",
              onclick: async () => {
                vErr.textContent = "";
                try {
                  const k = vKeyIn.value.trim();
                  const v = vValIn.value;
                  const r = await apiRequest("POST", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}`, {
                    subkey: vSubIn.value.trim() || "app",
                    secrets: { [k]: v },
                    patch: true,
                  });
                  vValIn.value = "";
                  vKeyIn.value = "";
                  toast(`Wrote ${r.writtenKeys.join(", ")} to Vault ${r.path} (v${r.version})`, "ok");
                  loadVaultMeta();
                } catch (e) { vErr.appendChild(renderActionableError(e)); }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Vault Subpath",
              onclick: () => {
                const pathLabel = `apps/${vAppIn.value.trim()}/${vEnvSel.value}/${vSubIn.value.trim() || "app"}`;
                openModal(`Delete Vault Secret Path — ${pathLabel}`, el("div", null,
                  el("div", { class: "callout warn", text: `This permanently deletes Vault KV v2 metadata and all versions at secret/${pathLabel}.` }),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-danger",
                    type: "button",
                    text: "Confirm Delete in Live Vault",
                    onclick: async () => {
                      closeModal();
                      try {
                        await apiRequest("DELETE", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}/${encodeURIComponent(vSubIn.value.trim() || "app")}`);
                        toast(`Deleted Vault path secret/${pathLabel}`, "warn");
                        loadVaultMeta();
                      } catch (e) { vErr.appendChild(renderActionableError(e)); }
                    },
                  }),
                ]);
              },
            }),
          ),
          el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Bulk write .env secrets directly into Live Vault" }),
            el("div", { style: "margin-top:8px" },
              vDotenvIn,
              el("button", {
                class: "btn btn-sm",
                style: "margin-top:6px",
                type: "button",
                text: "Write .env Lines to Vault",
                onclick: async () => {
                  vErr.textContent = "";
                  try {
                    const r = await apiRequest("POST", `/v1/live/vault/apps/${encodeURIComponent(vAppIn.value.trim())}/${encodeURIComponent(vEnvSel.value)}`, {
                      subkey: vSubIn.value.trim() || "app",
                      dotenv_text: vDotenvIn.value,
                      patch: true,
                    });
                    vDotenvIn.value = "";
                    toast(`Wrote ${r.writtenKeys.length} secret(s) to Vault ${r.path} (v${r.version})`, "ok");
                    loadVaultMeta();
                  } catch (e) { vErr.appendChild(renderActionableError(e)); }
                },
              }),
            ),
          ),
        ));
      }

      // 0b. Live Application ConfigMaps (Non-Secret) Inspector & Audited Key Editor
      if (state.me && state.me.live_k8s) {
        const cmRes = await apiGet("/v1/live/configmaps").catch(() => ({ available: false, configMaps: [] }));
        if (cmRes && cmRes.available) {
          const cms = cmRes.configMaps || [];
          const cmNsSet = Array.from(new Set(cms.map((c) => c.namespace))).sort();
          const cmNsSel = el("select", { style: "max-width:160px" },
            el("option", { value: "", text: `All app namespaces (${cms.length})` }),
            ...cmNsSet.map((n) => el("option", { value: n, text: n })),
          );
          const cmSlot = el("div");
          function openCmModal(cm) {
            const keySel = el("input", { type: "text", class: "mono", placeholder: "KEY_NAME (non-secret)", value: (cm.keys && cm.keys[0]) || "" });
            const valIn = el("textarea", { rows: "4", class: "mono", value: (cm.keys && cm.keys[0] && cm.data) ? (cm.data[cm.keys[0]] || "") : "" });
            const diffPre = el("pre", { class: "code-box", style: "max-height:140px;overflow:auto;font-size:11.5px;margin-top:8px" });
            const cmErr = el("div");
            function paintDiff() {
              const k = keySel.value.trim();
              if (!k) { diffPre.textContent = "# Enter a key name to preview the change"; return; }
              const existed = Boolean(cm.data && Object.prototype.hasOwnProperty.call(cm.data, k));
              const oldVal = existed ? String(cm.data[k] || "") : "";
              const newVal = valIn.value;
              const secWarn = /(password|passwd|secret|private[_-]?key|api[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)/i.test(k);
              const lines = [
                `# Diff preview for ${cm.namespace}/${cm.name} [${k}]`,
                secWarn ? "! WARNING: Key name resembles a secret and will be blocked by the server (use Vault KV v2)." : "",
                existed ? `- ${k} = ${oldVal.slice(0, 140)}` : `# (new key ${k})`,
                `+ ${k} = ${newVal.slice(0, 140)}`,
              ].filter(Boolean);
              diffPre.textContent = lines.join("\n");
            }
            keySel.addEventListener("input", paintDiff);
            valIn.addEventListener("input", paintDiff);
            paintDiff();
            const previewTbl = buildTable(["Key", "Current Value (Click to edit)"], (cm.keys || []).map((k) => [
              cellMono(k, true),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: String((cm.data && cm.data[k]) || "").slice(0, 60) || "(empty)",
                onclick: () => { keySel.value = k; valIn.value = (cm.data && cm.data[k]) || ""; paintDiff(); },
              }),
            ]));
            openModal(`Live ConfigMap — ${cm.namespace}/${cm.name}`, el("div", null,
              cmErr,
              el("div", { class: "callout info", style: "margin-bottom:10px", text: "Non-secret configuration only — keys/values resembling passwords, tokens, or private keys are automatically blocked (use Write-Only Vault KV v2 above)." }),
              el("div", { style: "max-height:200px;overflow:auto;margin-bottom:10px" }, previewTbl),
              el("div", { class: "field" }, el("label", { text: "Key Name" }), keySel),
              el("div", { class: "field" }, el("label", { text: "New Value" }), valIn),
              diffPre,
            ), [
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: "Delete Key",
                onclick: async () => {
                  cmErr.textContent = "";
                  const k = keySel.value.trim();
                  if (!k) return;
                  try {
                    const r = await apiRequest("PATCH", `/v1/live/configmaps/${encodeURIComponent(cm.namespace)}/${encodeURIComponent(cm.name)}`, { data: { [k]: null } });
                    closeModal();
                    toast(`Deleted key ${k} from ${r.namespace}/${r.name}`, "warn");
                    loadAll();
                  } catch (e) { cmErr.appendChild(renderActionableError(e)); }
                },
              }),
              el("button", {
                class: "btn btn-primary",
                type: "button",
                text: "Save Non-Secret Key Live",
                onclick: async () => {
                  cmErr.textContent = "";
                  const k = keySel.value.trim();
                  if (!k) return;
                  try {
                    const r = await apiRequest("PATCH", `/v1/live/configmaps/${encodeURIComponent(cm.namespace)}/${encodeURIComponent(cm.name)}`, { data: { [k]: valIn.value } });
                    closeModal();
                    toast(`Patched live ConfigMap ${r.namespace}/${r.name} (${r.updatedKeys.join(", ")})`, "ok");
                    loadAll();
                  } catch (e) { cmErr.appendChild(renderActionableError(e)); }
                },
              }),
            ]);
          }
          function paintCms() {
            const nf = cmNsSel.value;
            const rows = cms.filter((c) => !nf || c.namespace === nf);
            cmSlot.textContent = "";
            cmSlot.appendChild(rows.length ? buildTable(["Namespace", "ConfigMap", "Keys", "Action"], rows.map((c) => [
              el("span", { class: "pill pill-muted", text: c.namespace }),
              cellMono(c.name, true),
              el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, (c.keys || []).slice(0, 6).map((k) => el("span", { class: "pill pill-info mono", text: k }))),
              el("button", { class: "btn btn-sm", type: "button", text: "Inspect / Edit", onclick: () => openCmModal(c) }),
            ])) : el("div", { class: "card-sub", text: "No application ConfigMaps found in this namespace." }));
          }
          cmNsSel.addEventListener("change", paintCms);
          paintCms();
          async function openCmDriftModal() {
            const holder = el("div", { class: "card-sub", text: "Comparing non-secret ConfigMap keys and values across apps-int, apps-uat, apps (prod), and corp…" });
            let cachedDiff = null;
            openModal("Live Multi-Environment ConfigMap Drift Matrix (INT / UAT / PROD)", holder, [
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export Drift CSV",
                onclick: () => {
                  if (!cachedDiff) return;
                  const rows = [];
                  for (const f of (cachedDiff.families || [])) {
                    for (const d of (f.diffs || [])) {
                      rows.push([f.family, (f.environments || []).join("/"), d.key, d.kind, (d.missingIn || []).join(";"), (d.values || {}).int ?? "", (d.values || {}).uat ?? "", (d.values || {}).prod ?? ""]);
                    }
                  }
                  downloadCsv("swirl-configmap-drift.csv", ["Family", "Envs", "Key", "DiffKind", "MissingIn", "INT", "UAT", "PROD"], rows);
                },
              }),
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
            ]);
            try {
              const df = await apiGet("/v1/live/configmaps/diff");
              cachedDiff = df;
              const sm = df.summary || {};
              const fams = df.families || [];
              holder.textContent = "";
              holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                kpiCard("ConfigMap Families", String(sm.familiesTotal || 0), `${sm.multiEnvFamilies || 0} multi-env`),
                kpiCard("Drifted Families", String(sm.driftedFamilies || 0), `${sm.inSyncFamilies || 0} in-sync`),
                kpiCard("Missing Keys", String(sm.missingKeyCount || 0), "Present in some envs only"),
                kpiCard("Value Differences", String(sm.valueDiffCount || 0), "Different non-secret values"),
              ));
              holder.appendChild(fams.length ? buildTable(["ConfigMap Family", "Envs", "Status", "Keys / In-Sync", "Key Diffs"], fams.map((f) => [
                cellMono(f.family, true),
                cellMono((f.environments || []).join(" · ")),
                el("span", { class: `pill ${f.status === "drift" ? "pill-warn" : (f.status === "in-sync" ? "pill-ok" : "pill-muted")}`, text: f.status }),
                `${f.inSyncKeys} / ${f.totalKeys}`,
                (f.diffs || []).length ? el("details", null,
                  el("summary", { style: "cursor:pointer;font-size:12px;font-weight:600;color:var(--warn)", text: `Inspect ${f.diffs.length} diff(s)` }),
                  el("div", { style: "margin-top:6px" }, buildTable(["Key", "Kind", "Values / Missing"], f.diffs.slice(0, 20).map((d) => [
                    el("strong", { class: "mono", style: "font-size:11px", text: d.key }),
                    el("span", { class: `pill ${d.kind === "missing" ? "pill-err" : "pill-warn"}`, text: d.kind }),
                    el("div", { class: "mono", style: "font-size:11px;word-break:break-word" },
                      d.missingIn && d.missingIn.length ? el("div", { style: "color:var(--err)", text: `Missing in: ${d.missingIn.join(", ")}` }) : null,
                      ...Object.entries(d.values || {}).map(([ek, ev]) => el("div", { text: `${ek}: ${String(ev).slice(0, 80)}` })),
                    ),
                  ]))),
                ) : cellPill("Clean", "ok"),
              ])) : el("div", { class: "card-sub", text: "No application ConfigMaps found." }));
            } catch (e) {
              holder.textContent = "";
              holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to diff ConfigMaps" }));
            }
          }
          slot.appendChild(el("div", { class: "card" },
            el("div", { class: "card-header" },
              el("div", null,
                el("h3", { class: "card-title", text: `Live Application ConfigMaps — Non-Secret (${cms.length})` }),
                el("div", { class: "card-sub", text: "Inspect and patch non-secret runtime keys across apps/apps-int/apps-uat/corp (infra excluded; built-in credential leak guard)." }),
              ),
              el("div", { class: "page-actions" },
                cmNsSel,
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Env Drift Diff", onclick: openCmDriftModal }),
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Export CSV",
                  onclick: () => downloadCsv("swirl-app-configmaps.csv", ["Namespace", "ConfigMap", "KeyCount", "Keys"], cms.map((c) => [c.namespace, c.name, c.keyCount, (c.keys || []).join(";")])),
                }),
              ),
            ),
            cmSlot,
          ));
        }
      }

      // 1. Hierarchical Config & Write-Only Secrets Card
      const cErr = el("div");
      const scopeSel = el("select", null,
        el("option", { value: "project", text: "project (all envs)" }),
        el("option", { value: "environment", text: "environment (overrides project)", selected: "selected" }),
        el("option", { value: "application", text: "application (overrides env)" }),
      );
      const envIn = el("input", { type: "text", value: envVal, placeholder: "int / uat / prod" });
      const appIn = el("input", { type: "text", value: appVal, placeholder: "app name (for application scope)" });
      const keyIn = el("input", { type: "text", placeholder: "UPPER_SNAKE_CASE (e.g. LOG_LEVEL or API_TOKEN)" });
      const valIn = el("input", { type: "text", placeholder: "Value (auto-masked if secret)" });
      const secCb = el("input", { type: "checkbox" });
      const dotenvIn = el("textarea", { rows: "3", placeholder: "LOG_LEVEL=info\nSTRIPE_API_KEY=sk_live_example" });

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Hierarchical Config & Write-Only Secrets (${state.org}/${state.project})` }),
            el("div", { class: "card-sub", text: `Resolved checksum (${envVal}): ${cfg.checksum} · Narrowest scope wins (project < environment < application)` }),
          ),
          el("div", { class: "check-row" }, envFilterSel, appFilterIn, el("button", { class: "btn btn-sm", type: "button", text: "Resolve", onclick: loadAll })),
        ),
        cErr,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Scope" }), scopeSel),
          el("div", { class: "field" }, el("label", { text: "Environment" }), envIn),
          el("div", { class: "field" }, el("label", { text: "App (if app scope)" }), appIn),
        ),
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Key (UPPER_SNAKE_CASE)" }), keyIn),
          el("div", { class: "field" }, el("label", { text: "Value" }), valIn),
        ),
        el("div", { class: "toolbar" },
          el("label", { class: "check-row" }, secCb, el("span", { text: "Write-only secret (stored as SHA-256 only, never shown again)" })),
          el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            text: "Save Config Entry",
            onclick: async () => {
              cErr.textContent = "";
              try {
                await apiRequest("POST", `${scopeBase()}/config`, {
                  scope: scopeSel.value,
                  env: envIn.value.trim(),
                  app: appIn.value.trim(),
                  key: keyIn.value.trim(),
                  value: valIn.value,
                  is_secret: secCb.checked,
                });
                toast(`Saved ${keyIn.value.trim()}`, "ok");
                loadAll();
              } catch (e) { cErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
        el("details", { style: "margin-bottom:12px" },
          el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Bulk import .env snippet into selected scope" }),
          el("div", { style: "margin-top:8px" },
            dotenvIn,
            el("button", {
              class: "btn btn-sm",
              style: "margin-top:6px",
              type: "button",
              text: "Import .env Lines",
              onclick: async () => {
                cErr.textContent = "";
                try {
                  const res = await apiRequest("POST", `${scopeBase()}/config`, {
                    dotenv_text: dotenvIn.value,
                    scope: scopeSel.value,
                    env: envIn.value.trim() || envVal,
                    app: appIn.value.trim(),
                  });
                  toast(`Imported ${res.count} entries`, "ok");
                  loadAll();
                } catch (e) { cErr.appendChild(renderActionableError(e)); }
              },
            }),
          ),
        ),
        (cfg.resolved || []).length ? buildTable(["Key", "Effective Value", "Winning Scope", "Type", "Updated By", "Action"],
          cfg.resolved.map((e) => [
            cellMono(e.key),
            cellMono(e.value),
            el("span", { class: "pill pill-info", text: `${e.scope}${e.env ? `:${e.env}` : ""}${e.app ? `/${e.app}` : ""}` }),
            el("span", { class: `pill ${e.is_secret ? "pill-warn" : "pill-muted"}`, text: e.is_secret ? "Write-Only Secret" : "Plain" }),
            e.updated_by,
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: t("delete"),
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `${scopeBase()}/config/${encodeURIComponent(e.id)}`);
                  toast(`Deleted ${e.key}`, "warn");
                  loadAll();
                } catch (err) { toast(err.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No config keys or write-only secrets set for this project yet." }),
      ));

      // 2. Signed HMAC-SHA256 Deployment Webhooks Card
      const wErr = el("div");
      const wNameIn = el("input", { type: "text", value: "chat-deploys" });
      const wUrlIn = el("input", { type: "text", value: "https://hooks.example.eu/swirl-deploys" });
      const wSecIn = el("input", { type: "password", placeholder: "Signing secret (>=16 chars, stored hashed)" });
      const items = wh.items || [];
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Signed HMAC-SHA256 Deployment Webhooks (${items.length})` }),
          cellPill("Anti-SSRF · X-Swirl-Signature-256", "ok"),
        ),
        wErr,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Webhook Name" }), wNameIn),
          el("div", { class: "field" }, el("label", { text: "HTTPS Destination URL" }), wUrlIn),
          el("div", { class: "field" }, el("label", { text: "HMAC Signing Secret (>=16 chars)" }), wSecIn),
        ),
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Add Deployment Webhook",
          onclick: async () => {
            wErr.textContent = "";
            try {
              await apiRequest("POST", `${scopeBase()}/webhooks`, {
                name: wNameIn.value.trim(),
                url: wUrlIn.value.trim(),
                secret: wSecIn.value,
                environments: ["int", "uat", "prod"],
              });
              toast(`Added webhook ${wNameIn.value.trim()}`, "ok");
              loadAll();
            } catch (e) { wErr.appendChild(renderActionableError(e)); }
          },
        }),
        items.length ? el("div", { style: "margin-top:12px" }, buildTable(["Name", "HTTPS URL", "Events", "Secret Digest", "Actions"],
          items.map((w) => [
            el("strong", { text: w.name }),
            cellMono(w.url),
            `${(w.events || []).length} events`,
            el("span", { class: "mono", text: `${w.secret_sha256_prefix}...` }),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Dry-Run Preview",
                onclick: async () => {
                  try {
                    const p = await apiRequest("POST", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/test`, {});
                    openModal(`Signed Test-Ping Preview: ${w.name}`, el("pre", { class: "code-box", text: JSON.stringify(p, null, 2) }), [
                      el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(JSON.stringify(p, null, 2), "Signed webhook payload") }),
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: "Send Live POST",
                onclick: async () => {
                  try {
                    const res = await apiRequest("POST", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/test`, { live: true });
                    const d = res.delivery || {};
                    toast(d.ok ? `Delivered HTTP ${d.http_status} in ${d.duration_ms}ms` : `Delivery failed (HTTP ${d.http_status}): ${d.error}`, d.ok ? "ok" : "warn");
                    openModal(`Live Webhook Delivery Result: ${w.name}`, el("pre", { class: "code-box", text: JSON.stringify(d, null, 2) }), [
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Deliveries",
                onclick: async () => {
                  try {
                    const h = await apiGet(`${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/deliveries`);
                    const rows = h.items || [];
                    openModal(`Webhook Delivery History: ${w.name}`, rows.length ? buildTable(
                      ["Time", "Event", "Status", "Latency", "Error"],
                      rows.map((d) => [
                        formatDate(d.created_at),
                        cellMono(d.event),
                        el("span", { class: `pill ${d.ok ? "pill-ok" : "pill-err"}`, text: d.http_status ? `HTTP ${d.http_status}` : "ERR" }),
                        `${d.duration_ms} ms`,
                        d.error || "—",
                      ]),
                    ) : el("div", { class: "card-sub", text: "No live webhook deliveries recorded yet." }), [
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Retries",
                onclick: async () => {
                  try {
                    const r = await apiGet(`${scopeBase()}/webhooks/${encodeURIComponent(w.id)}/retries`);
                    const q = r.items || [];
                    openModal(`Exponential-Backoff Retry Queue: ${w.name}`, q.length ? buildTable(
                      ["Status", "Event", "Attempts", "Next Attempt", "Last Error"],
                      q.map((x) => [
                        el("span", { class: `pill ${x.status === "delivered" ? "pill-ok" : (x.status === "dead_letter" ? "pill-err" : "pill-warn")}`, text: x.status }),
                        cellMono(x.event),
                        `${x.attempts}/${x.max_attempts}`,
                        formatDate(x.next_attempt_at),
                        x.last_error || "—",
                      ]),
                    ) : el("div", { class: "card-sub", text: "No pending or historical retries for this webhook." }), [
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Process Due Retries Now",
                        onclick: async () => {
                          try {
                            const p = await apiRequest("POST", `${scopeBase()}/webhooks/process-retries`, { force: true });
                            toast(`Processed ${p.processed}: ${p.succeeded} ok, ${p.rescheduled} rescheduled, ${p.dead_lettered} dead-letter`, "ok");
                            closeModal();
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }),
                      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                    ]);
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: t("delete"),
                onclick: async () => {
                  try {
                    await apiRequest("DELETE", `${scopeBase()}/webhooks/${encodeURIComponent(w.id)}`);
                    toast(`Deleted webhook ${w.name}`, "warn");
                    loadAll();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No deployment webhooks configured yet." }),
      ));
    } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
  }
  loadAll();
}

/* ---------- Zero-Trust Support Access, HYOK KMS & Auditor's Room Studio ---------- */
async function renderSecurityTrust(container) {
  container.appendChild(pageHeader(t("navSecurityTrust"), t("securityTrustDesc"), "security-trust", [
    el("button", { class: "btn btn-sm", type: "button", text: "Download Diagnostic Snapshot (SHA-256)", onclick: () => downloadLiveDiagnosticsSnapshot() }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [supRes, hyokRes, certRes, hardRes, imgRes, postRes] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/support-access`).catch(() => ({ items: [] })),
      apiGet(`/orgs/${encodeURIComponent(state.org)}/hyok`).catch(() => ({ binding: null })),
      apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/security/hardening").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/images").catch(() => ({ available: false, summary: {} })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, hardware: {} })),
    ]);
    slot.textContent = "";

    if ((certRes && certRes.available) || (hardRes && hardRes.available) || (imgRes && imgRes.available)) {
      const cs = (certRes && certRes.summary) || {};
      const hs = (hardRes && hardRes.summary) || {};
      const isum = (imgRes && imgRes.summary) || {};
      const hw = (postRes && postRes.hardware) || {};
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Sovereign Security & Cryptographic Trust Scorecard" }),
            el("div", { class: "card-sub", text: "Continuously verified from live Kubernetes specs, TLS probes, K3s PKI, and bare-metal host scanners (zero Secret access)." }),
          ),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "CVEs & Supply Chain", onclick: () => { state.liveTab = "cves"; navigate("live-cluster"); } }),
            el("button", { class: "btn btn-sm", type: "button", text: "TLS & PKI Certs", onclick: () => { state.liveTab = "routing"; navigate("live-cluster"); } }),
          ),
        ),
        el("div", { class: "kpi-grid" },
          kpiCard("HTTPS TLS 1.3", `${cs.tls13Count || 0} / ${cs.httpsTotal || 0}`, cs.minHttpsDays != null ? `Earliest cert: ${cs.minHttpsDays}d · ${cs.k3sTotal || 0} K3s PKI` : "TLS probe telemetry"),
          kpiCard("PSS-Restricted Score", hs.complianceScorePct != null ? `${hs.complianceScorePct}%` : "—", `${hs.fullyHardened || 0}/${hs.totalWorkloads || 0} workloads hardened`),
          kpiCard("Image Digest Pinning", isum.uniqueImages ? `${isum.digestPinned || 0} / ${isum.uniqueImages}` : "—", `${isum.sovereignRegistry || 0} sovereign · ${isum.tagOnly || 0} tag-only`),
          kpiCard("Host Hardening", hw.lynisHardeningIndex != null ? `Lynis ${Math.round(hw.lynisHardeningIndex)}/100` : "—", `${hw.hostFirewallActive ? "Firewall Active" : "FW check"} · ${hw.crowdsecDecisions || 0} IPS`),
        ),
      ));

      const hardList = (hardRes && hardRes.workloads) || [];
      if (hardList.length) {
        let hMode = "gaps";
        const hNsSet = Array.from(new Set(hardList.map((w) => w.namespace))).sort();
        const hNsSel = el("select", { style: "max-width:160px" },
          el("option", { value: "", text: `All namespaces (${hardList.length})` }),
          ...hNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const hPills = el("div", { class: "filter-pills" });
        const hTblSlot = el("div");
        function paintHardening() {
          const nf = hNsSel.value;
          const vis = hardList.filter((w) => {
            if (nf && w.namespace !== nf) return false;
            if (hMode === "gaps") return !w.hardened;
            if (hMode === "ok") return Boolean(w.hardened);
            return true;
          });
          hPills.textContent = "";
          for (const [id, lbl] of [["gaps", `With Gaps (${hs.withGaps || 0})`], ["ok", `Hardened (${hs.fullyHardened || 0})`], ["all", `All (${hardList.length})`]]) {
            hPills.appendChild(el("button", {
              class: `filter-pill${hMode === id ? " active" : ""}`,
              type: "button",
              text: lbl,
              onclick: () => { hMode = id; paintHardening(); },
            }));
          }
          hTblSlot.textContent = "";
          hTblSlot.appendChild(vis.length ? buildTable(
            ["Namespace", "Workload", "Containers", "Posture", "Specific Hardening Gaps", "Inspect"],
            vis.slice(0, 50).map((w) => [
              el("span", { class: "pill pill-muted mono", text: w.namespace }),
              el("div", null, cellMono(w.name, true), el("div", { class: "card-sub", text: w.kind })),
              String(w.containerCount || 0),
              el("span", { class: `pill ${w.hardened ? "pill-ok" : "pill-warn"}`, text: w.hardened ? "PSS Restricted" : `${w.gapCount} gap(s)` }),
              w.hardened
                ? el("span", { class: "card-sub", text: "NonRoot · RO-FS · Drop ALL · Seccomp · Limits" })
                : el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, ...(w.gaps || []).slice(0, 6).map((g) => el("span", { class: "pill pill-muted mono", style: "font-size:11px", text: g }))),
              ["Deployment", "StatefulSet", "DaemonSet"].includes(w.kind)
                ? el("button", { class: "btn btn-sm", type: "button", text: "Spec", onclick: () => openLiveWorkloadDetailModal(w.namespace, w.kind.toLowerCase(), w.name) })
                : "—",
            ]),
          ) : el("div", { class: "card-sub", text: "No workloads match the selected PSS filter." }));
        }
        hNsSel.addEventListener("change", paintHardening);
        paintHardening();
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Kubernetes Pod Security Standards (PSS) Hardening Drilldown (${hs.complianceScorePct ?? 0}%)` }),
              el("div", { class: "card-sub", text: `NonRoot gaps: ${hs.nonRootGaps || 0} · RO-FS gaps: ${hs.readOnlyFsGaps || 0} · Privileged: ${hs.privilegedCount || 0} · Seccomp gaps: ${hs.seccompGaps || 0}` }),
            ),
            el("div", { class: "page-actions" },
              hPills,
              hNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export PSS CSV",
                onclick: () => downloadCsv("swirl-pss-hardening-audit.csv", ["Namespace", "Kind", "Workload", "Containers", "Hardened", "GapCount", "Gaps"], hardList.map((w) => [w.namespace, w.kind, w.name, w.containerCount, w.hardened ? "yes" : "no", w.gapCount, (w.gaps || []).join(";")])),
              }),
            ),
          ),
          hTblSlot,
        ));
      }
    }

    // 1. Customer-Approved Time-Limited Support Access (<=8h)
    const grants = supRes.items || [];
    const sErr = el("div");
    const engIn = el("input", { type: "text", placeholder: "engineer@support.example.eu" });
    const tktIn = el("input", { type: "text", value: "ZAM-2026-1042" });
    const scopeSel = el("select", null,
      el("option", { value: "read-only-diagnostics", text: "read-only-diagnostics" }),
      el("option", { value: "cluster-maintenance", text: "cluster-maintenance" }),
      el("option", { value: "database-recovery", text: "database-recovery" }),
    );
    const ttlIn = el("input", { type: "number", value: "120", min: "15", max: "480" });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Customer-Approved Support Access Grants (${grants.length})` }),
        cellPill("<=8h TTL · Vault/HYOK Excluded · No Self-Approve", "ok"),
      ),
      sErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Vendor Engineer" }), engIn),
        el("div", { class: "field" }, el("label", { text: "Support Ticket Ref" }), tktIn),
        el("div", { class: "field" }, el("label", { text: "Allowed Scope" }), scopeSel),
        el("div", { class: "field" }, el("label", { text: "TTL Minutes (15-480)" }), ttlIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Log Support Access Request",
        onclick: async () => {
          sErr.textContent = "";
          try {
            await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access`, {
              vendor_engineer: engIn.value.trim(),
              ticket_ref: tktIn.value.trim(),
              scope: scopeSel.value,
              ttl_minutes: Number(ttlIn.value) || 120,
            });
            toast("Support access request logged (awaiting customer-admin approval)", "ok");
            renderView();
          } catch (e) { sErr.appendChild(renderActionableError(e)); }
        },
      }),
      grants.length ? el("div", { style: "margin-top:12px" }, buildTable(["Ticket", "Engineer", "Scope", "TTL", "Status", "Expires", "Actions"],
        grants.map((g) => [
          cellMono(g.ticket_ref),
          g.vendor_engineer,
          cellMono(g.scope),
          `${g.ttl_minutes}m`,
          statusPill(g.status),
          g.expires_at ? formatDate(g.expires_at) : "—",
          el("div", { class: "page-actions" },
            g.status === "pending_customer_approval" ? el("button", {
              class: "btn btn-sm btn-ok",
              type: "button",
              text: t("approve"),
              onclick: async () => {
                try {
                  await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access/${encodeURIComponent(g.id)}/approve`, {});
                  toast(`Approved support grant ${g.ticket_ref}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : null,
            g.status !== "revoked" ? el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: t("revoke"),
              onclick: async () => {
                try {
                  await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/support-access/${encodeURIComponent(g.id)}/revoke`, {});
                  toast(`Revoked support grant ${g.ticket_ref}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : null,
          ),
        ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No vendor support sessions requested for this organization." }),
    ));

    // 2. HYOK External Customer KMS Binding & Kill-Switch (Live Vault Transit backed)
    const bind = hyokRes.binding;
    const liveVk = hyokRes.live_vault_key;
    const hErr = el("div");
    const provSel = el("select", null,
      ...["vault", "openbao", "hsm-kmip"].map((p) => el("option", { value: p, text: p, selected: bind && bind.provider_type === p ? "selected" : null })),
    );
    const kmsUrlIn = el("input", { type: "text", value: (bind && bind.kms_endpoint) || "https://kms.customer.example.eu/v1/transit" });
    const keyRefIn = el("input", { type: "text", value: (bind && bind.key_ref) || `kek-${state.org}-prod` });
    const vkBanner = liveVk && liveVk.available && liveVk.exists
      ? el("div", {
          class: `callout ${liveVk.cryptographicallyLocked ? "err" : "ok"}`,
          style: "margin-bottom:10px",
          text: liveVk.cryptographicallyLocked
            ? `LIVE Vault Transit ${liveVk.keyName}: CRYPTOGRAPHICALLY LOCKED (latest=v${liveVk.latestVersion}, min_decryption_version=v${liveVk.minDecryptionVersion}, exportable=${liveVk.exportable}). Prior ciphertexts are undecryptable until restored.`
            : `LIVE Vault Transit ${liveVk.keyName}: ACTIVE (latest=v${liveVk.latestVersion}, min_decryption_version=v${liveVk.minDecryptionVersion}, type=${liveVk.type || "aes256-gcm96"}, exportable=${liveVk.exportable}).`,
        })
      : null;
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title" }, el("span", { text: `HYOK External KMS Custody (${state.org})` }), bind ? statusPill(bind.status) : el("span", { class: "pill pill-muted", text: "Platform Vault Managed" })),
        bind ? el("div", { class: "page-actions" },
          bind.status === "active" ? el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Trigger HYOK Kill-Switch (Withdraw Key)",
            onclick: () => openConfirmModal(
              `Withdraw HYOK Key for ${state.org}`,
              `Type "${bind.key_ref}" to trigger the real Vault Transit kill-switch (rotates hyok-${state.org} and raises min_decryption_version so prior ciphertexts cannot decrypt until restored).`,
              bind.key_ref,
              async () => {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/hyok/withdraw`, { reason: "customer kill-switch" });
                toast("HYOK key WITHDRAWN — live Vault Transit kill-switch active", "warn");
                renderView();
              },
            ),
          }) : el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: "Restore HYOK Key",
            onclick: async () => {
              try {
                await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/hyok/restore`, { reason: "customer restore" });
                toast("HYOK Vault Transit key restored (min_decryption_version=1)", "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ) : null,
      ),
      vkBanner,
      hErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "External KMS Provider" }), provSel),
        el("div", { class: "field" }, el("label", { text: "Customer KMS HTTPS Endpoint" }), kmsUrlIn),
        el("div", { class: "field" }, el("label", { text: "Customer KEK Key Reference" }), keyRefIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: bind ? "Update HYOK KMS Binding" : "Bind Customer External KMS (HYOK)",
        onclick: async () => {
          hErr.textContent = "";
          try {
            await apiRequest("PUT", `/orgs/${encodeURIComponent(state.org)}/hyok`, {
              provider_type: provSel.value,
              kms_endpoint: kmsUrlIn.value.trim(),
              key_ref: keyRefIn.value.trim(),
            });
            toast("HYOK KMS binding saved", "ok");
            renderView();
          } catch (e) { hErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    // 3. Read-Only Auditor's Room Bundle Generator
    const audOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Read-Only Auditor's Room Evidence Pack (ISO 27001 / NIS2 / DORA)" }),
        cellPill("SHA-256 Sealed Bundle"),
      ),
      el("div", { class: "card-sub", style: "margin-bottom:10px", text: "Evaluates policy acceptance rates, JML leaver revocation SLAs, supplier & risk registers alongside all 27 controls and live Prometheus proof scores." }),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Generate Read-Only Auditor's Room Bundle",
        onclick: async () => {
          audOut.textContent = t("loading");
          try {
            const b = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room`, {});
            audOut.textContent = "";
            const findings = (b.governance && b.governance.findings) || [];
            audOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:10px" },
                el("span", { class: `pill ${findings.length ? "pill-warn" : "pill-ok"}`, text: findings.length ? `${findings.length} Governance Findings` : "0 Governance Findings (Audit Ready)" }),
                el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Download Auditor's Room JSON", onclick: () => downloadFile(`${state.org}-auditor-room.json`, JSON.stringify(b, null, 2), "application/json") }),
                el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(b.manifestSha256 || "").slice(0, 20)}...` }),
              ),
              el("div", { class: "card-sub", text: `${b.control_count} mapped controls · Live Prometheus proof included: ${b.live_compliance && b.live_compliance.available ? "Yes" : "Static fallback"}` }),
            ));
            toast("Auditor's Room evidence bundle generated", "ok");
          } catch (e) { audOut.textContent = ""; audOut.appendChild(renderActionableError(e)); }
        },
      }),
      audOut,
    ));

    // 3b. Live Token-Scoped Read-Only Auditor's Room Portal & Persistent Q&A
    const audTokSlot = el("div", { class: "card-sub", text: t("loading") });
    const aLblIn = el("input", { type: "text", placeholder: "e.g. ISO 27001 Stage-2 Audit (2026)" });
    const aMailIn = el("input", { type: "email", placeholder: "auditor@firm.example" });
    const aTtlIn = el("input", { type: "number", value: "14", min: "1", max: "30" });
    const aErr = el("div");
    async function loadAuditorRoomLive() {
      try {
        const [tokRes, qaRes] = await Promise.all([
          apiGet(`/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens`),
          apiGet(`/orgs/${encodeURIComponent(state.org)}/auditor-room/qa`),
        ]);
        const toks = tokRes.items || [];
        const qas = qaRes.items || [];
        audTokSlot.textContent = "";
        audTokSlot.appendChild(toks.length ? buildTable(["Label", "Auditor", "Status", "Expires", "Action"], toks.map((tk) => [
          el("strong", { text: tk.label }),
          tk.auditor_email,
          el("span", { class: `pill ${tk.status === "active" ? "pill-ok" : "pill-muted"}`, text: tk.status }),
          formatDate(tk.expires_at),
          tk.status === "active" ? el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Revoke",
            onclick: async () => {
              try {
                await apiRequest("DELETE", `/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens/${encodeURIComponent(tk.id)}`);
                toast(`Revoked auditor token ${tk.label}`, "warn");
                loadAuditorRoomLive();
              } catch (e) { toast(e.message, "err"); }
            },
          }) : el("span", { class: "card-sub", text: "—" }),
        ])) : el("div", { class: "card-sub", text: "No external Auditor's Room access tokens issued yet." }));

        if (qas.length) {
          audTokSlot.appendChild(el("h4", { style: "margin:14px 0 8px", text: `Auditor Q&A Thread (${qas.length})` }));
          audTokSlot.appendChild(buildTable(["Asked By", "Question", "Answer", "Action"], qas.map((q) => [
            q.asked_by,
            q.question,
            q.answer ? el("span", { text: `${q.answer} (${q.answered_by})` }) : cellPill("Awaiting Answer", "warn"),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: q.answer ? "Edit Answer" : "Answer",
              onclick: () => {
                const ansIn = el("textarea", { rows: "3", placeholder: "Type evidence-backed answer..." });
                ansIn.value = q.answer || "";
                openModal("Answer Auditor Question", el("div", null,
                  el("div", { class: "callout info", style: "margin-bottom:8px", text: `${q.asked_by}: ${q.question}` }),
                  ansIn,
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Save Answer",
                    onclick: async () => {
                      try {
                        await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room/qa/${encodeURIComponent(q.id)}/answer`, { answer: ansIn.value.trim() });
                        closeModal();
                        toast("Saved Auditor's Room answer", "ok");
                        loadAuditorRoomLive();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }),
          ])));
        }
      } catch (e) { audTokSlot.textContent = ""; audTokSlot.appendChild(renderActionableError(e)); }
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Token-Scoped Auditor's Room Portal & Q&A" }),
          el("div", { class: "card-sub", text: "Issue time-limited read-only tokens (swirl_aud_*) granting external auditors strictly scoped access to /v1/auditor-portal/<token> and persistent Q&A." }),
        ),
        cellPill("LIVE · SHA-256 HASHED", "ok"),
      ),
      aErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Audit Label" }), aLblIn),
        el("div", { class: "field" }, el("label", { text: "Auditor Email" }), aMailIn),
        el("div", { class: "field" }, el("label", { text: "TTL Days (1-30)" }), aTtlIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        style: "margin-bottom:12px",
        type: "button",
        text: "Issue Read-Only Auditor Token",
        onclick: async () => {
          aErr.textContent = "";
          try {
            const res = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/auditor-room/tokens`, {
              label: aLblIn.value.trim(),
              auditor_email: aMailIn.value.trim(),
              ttl_days: Number(aTtlIn.value) || 14,
            });
            const tk = res.token;
            openModal("Read-Only Auditor's Room Token (Shown Once)", el("div", null,
              el("div", { class: "callout ok", style: "margin-bottom:8px", text: `Expires ${formatDate(tk.expires_at)}. Only the SHA-256 hash is stored — copy the portal path now.` }),
              el("pre", { class: "code-box", text: `${window.location.origin}${tk.portal_path}` }),
            ), [
              el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Portal URL", onclick: () => copyText(`${window.location.origin}${tk.portal_path}`, "Auditor Portal URL") }),
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
            ]);
            loadAuditorRoomLive();
          } catch (e) { aErr.appendChild(renderActionableError(e)); }
        },
      }),
      audTokSlot,
    ));
    loadAuditorRoomLive();

    // 4. Joiner / Mover / Leaver (JML) ISO 27001 A.5.18 Identity Lifecycle Planner
    const jmlEvSel = el("select", null,
      el("option", { value: "joiner", text: "Joiner (Onboard across 6 systems)" }),
      el("option", { value: "mover", text: "Mover (Minimal group diff on role change)" }),
      el("option", { value: "leaver", text: "Leaver (Offboard, revoke keys & transfer ownership)" }),
    );
    const jmlEmailIn = el("input", { type: "text", value: "claire.martin@example.eu" });
    const jmlRoleSel = el("select", null, ...["engineer", "operations", "sales", "finance", "auditor"].map((r) => el("option", { value: r, text: r })));
    const jmlNewRoleSel = el("select", null, ...["operations", "engineer", "sales", "finance", "auditor"].map((r) => el("option", { value: r, text: r })));
    const jmlSuccIn = el("input", { type: "text", value: "lead@example.eu", placeholder: "Successor email (required for Leaver)" });
    const jmlOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Joiner / Mover / Leaver (JML) Identity Lifecycle Planner" }),
        cellPill("ISO 27001 A.5.18 · 6 Systems · SHA-256 Sealed"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Lifecycle Event" }), jmlEvSel),
        el("div", { class: "field" }, el("label", { text: "Employee Email" }), jmlEmailIn),
        el("div", { class: "field" }, el("label", { text: "Role (or Old Role)" }), jmlRoleSel),
        el("div", { class: "field" }, el("label", { text: "New Role (Mover)" }), jmlNewRoleSel),
      ),
      el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Successor Email (for Leaver ownership transfer)" }), jmlSuccIn),
      el("div", { class: "page-actions" },
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Generate Audited JML Action Plan",
          onclick: async () => {
            jmlOut.textContent = "";
            try {
              const ev = jmlEvSel.value;
              const body = { event: ev, employee_id: "EMP-204", email: jmlEmailIn.value.trim() };
              if (ev === "joiner") body.role = jmlRoleSel.value;
              if (ev === "mover") { body.old_role = jmlRoleSel.value; body.new_role = jmlNewRoleSel.value; }
              if (ev === "leaver") { body.owned_projects = [state.project]; body.successor_email = jmlSuccIn.value.trim(); body.active_sessions = 2; }
              const r = await apiRequest("POST", `/orgs/${encodeURIComponent(state.org)}/jml/plan`, body);
              jmlOut.appendChild(el("div", { style: "margin-top:10px" },
                el("div", { class: "page-actions", style: "margin-bottom:6px" },
                  el("span", { class: "pill pill-ok", text: `${(r.actions || []).length} Deterministic System Actions` }),
                  el("span", { class: "mono", style: "color:var(--muted)", text: `SHA-256: ${String(r.record_sha256 || "").slice(0, 16)}...` }),
                ),
                el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
              ));
              toast(`Generated JML ${ev} plan`, "ok");
            } catch (e) { jmlOut.appendChild(renderActionableError(e)); }
          },
        }),
        (state.me && state.me.live_keycloak) ? el("button", {
          class: "btn btn-sm btn-danger",
          type: "button",
          text: "Execute Live Keycloak Offboarding",
          onclick: () => {
            const target = jmlEmailIn.value.trim();
            const confIn = el("input", { type: "text", placeholder: target });
            openModal(`Confirm Live JML Leaver Revocation — ${target}`, el("div", null,
              el("div", { class: "callout err", style: "margin-bottom:10px", text: `This IMMEDIATELY disables ${target} in live Keycloak, removes all realm group memberships, terminates active SSO sessions, audits/revokes GitLab group membership, and revokes Console SSH/API keys.` }),
              el("div", { class: "field" }, el("label", { text: `Type ${target} to confirm` }), confIn),
            ), [
              el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
              el("button", {
                class: "btn btn-danger",
                type: "button",
                text: "Offboard Live Now",
                onclick: async () => {
                  try {
                    const res = await apiRequest("POST", "/v1/live/jml/offboard", { email: target, confirm_email: confIn.value.trim() });
                    closeModal();
                    jmlOut.textContent = "";
                    jmlOut.appendChild(el("pre", { class: "code-box", style: "margin-top:10px", text: JSON.stringify(res, null, 2) }));
                    toast(`Offboarded ${target} in live Keycloak`, "warn");
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ]);
          },
        }) : null,
      ),
      jmlOut,
    ));

    // 5. Live Vault Credential Rotation Hygiene (Metadata Only, Zero Secret Values)
    const credRes = await apiGet("/v1/live/vault/credential-ages").catch(() => ({ available: false, secrets: [], summary: {} }));
    if (credRes && credRes.available && (credRes.secrets || []).length) {
      const cSum = credRes.summary || {};
      const cList = credRes.secrets || [];
      const cSearch = el("input", { type: "search", placeholder: "Filter Vault path…", style: "max-width:220px" });
      const cSlot = el("div");
      function paintCreds() {
        const q = cSearch.value.trim().toLowerCase();
        const rows = cList.filter((s) => !q || s.path.toLowerCase().includes(q));
        cSlot.textContent = "";
        cSlot.appendChild(buildTable(["Vault Path (Metadata Only)", "Version", "Last Rotated", "Age", "Status"], rows.map((s) => [
          cellMono(s.path),
          s.version != null ? `v${s.version}` : "—",
          s.lastRotatedIso ? formatDate(s.lastRotatedIso) : "—",
          s.ageDays != null ? `${s.ageDays}d` : "—",
          el("span", {
            class: `pill ${s.status === "fresh" ? "pill-ok" : (s.status === "aging" ? "pill-warn" : "pill-err")}`,
            text: s.status === "fresh" ? "Fresh (<90d)" : (s.status === "aging" ? "Aging (90-300d)" : "Rotation Due"),
          }),
        ])));
      }
      cSearch.addEventListener("input", paintCreds);
      paintCreds();
      slot.appendChild(el("details", { class: "card" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Vault Credential Rotation Hygiene (${cSum.total || cList.length} secrets · oldest ${cSum.oldestDays ?? "—"}d)` }),
            el("div", { class: "card-sub", text: `Live Prometheus credential-age metadata (zero secret values ever read): ${cSum.fresh || 0} fresh · ${cSum.aging || 0} aging · ${cSum.rotationDue || 0} rotation due.` }),
          ),
          el("span", { class: `pill ${(cSum.rotationDue || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (cSum.rotationDue || 0) === 0 ? "All Within Policy" : `${cSum.rotationDue} Due` }),
        ),
        el("div", { style: "margin:8px 0" }, cSearch),
        cSlot,
      ));
    }
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

/* ---------- Dev Workspaces, Gateway Edge Rules & Scheduled CronJobs Studio ---------- */
function renderDevStudio(container) {
  container.appendChild(pageHeader(t("navDevStudio"), t("devStudioDesc"), "overview", []));
  const tabs = [
    ["workspaces", "Cloud Dev Workspaces (code-server)"],
    ["edge", "Gateway Edge Rules (Traefik)"],
    ["jobs", "Scheduled CronJobs & Alerts"],
    ["clones", "GDPR Env Clone Planner"],
    ["exec", "Audited Pod Shell / Logs & Prod JIT"],
    ["runners", "Disposable CI Runners & Debug SSH"],
    ["api-explorer", "Live OpenAPI Explorer"],
  ];
  container.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px" }, tabs.map(([id, lbl]) =>
    el("button", {
      class: `filter-pill${state.devTab === id ? " active" : ""}`,
      type: "button",
      text: lbl,
      onclick: () => { state.devTab = id; renderView(); },
    })
  )));

  const errSlot = el("div");
  const outSlot = el("div");

  if (state.devTab === "workspaces") {
    const devIn = el("input", { type: "text", value: ((state.me && state.me.actor) || "dev").split("@")[0].replace(/[^a-z0-9-]/gi, "-").toLowerCase() });
    const repoIn = el("input", { type: "text", value: "https://git.example.eu/acme/storefront.git" });
    const sizeSel = el("select", null,
      el("option", { value: "small", text: "small (2 vCPU / 4 GiB / 20 GiB)" }),
      el("option", { value: "medium", text: "medium (4 vCPU / 8 GiB / 50 GiB)", selected: "selected" }),
      el("option", { value: "large", text: "large (8 vCPU / 16 GiB / 100 GiB)" }),
    );
    const idleIn = el("input", { type: "number", value: "30", min: "5", max: "480" });
    const runWorkspace = async (applyLive) => {
      errSlot.textContent = "";
      outSlot.textContent = "";
      try {
        const r = await apiRequest("POST", `${scopeBase()}/workspaces/compile`, {
          developer: devIn.value.trim(),
          repo_url: repoIn.value.trim(),
          size: sizeSel.value,
          idle_timeout_minutes: Number(idleIn.value) || 30,
          apply: Boolean(applyLive),
        });
        outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Workspace Manifests (${r.manifests.length} objects${r.applied ? " · applied live" : ""})` }),
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "Workspace manifests") }),
          ),
          el("pre", { class: "code-box", text: r.yaml }),
        ));
        toast(r.applied ? `Cloud Dev Workspace applied live (${r.applied_count} objects)` : "Cloud Dev Workspace manifests compiled", "ok");
      } catch (e) { errSlot.appendChild(renderActionableError(e)); }
    };
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "PSS-Restricted Cloud Dev Workspace Compiler" }),
        cellPill("Keycloak OIDC · Idle Auto-Stop", "ok"),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Developer Slug" }), devIn),
        el("div", { class: "field" }, el("label", { text: "Workspace Size" }), sizeSel),
        el("div", { class: "field" }, el("label", { text: "Idle Auto-Stop (minutes)" }), idleIn),
      ),
      el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Git Repository HTTPS URL" }), repoIn),
      el("div", { class: "page-actions" },
        el("button", { class: "btn btn-primary", type: "button", text: "Compile Dev Workspace Manifests", onclick: () => runWorkspace(false) }),
        el("button", { class: "btn", type: "button", text: "Compile & Apply Live (kubectl)", onclick: () => runWorkspace(true) }),
      ),
    ), outSlot);
    return;
  }

  if (state.devTab === "edge") {
    const appIn = el("input", { type: "text", value: `${state.project}-web` });
    const envSel = el("select", null, ...["prod", "uat", "int", "preview"].map((x) => el("option", { value: x, text: x })));
    const nsSel = el("select", null, ...["apps-int", "apps-uat", "apps", "corp"].map((x) => el("option", { value: x, text: x })));
    const ipIn = el("input", { type: "text", value: "198.51.100.0/24", placeholder: "Optional CIDRs (comma-separated)" });
    const avgIn = el("input", { type: "number", value: "100" });
    const burstIn = el("input", { type: "number", value: "200" });
    const staffCb = el("input", { type: "checkbox" });
    const liveSlot = el("div");
    const isLive = Boolean(state.me && state.me.live_k8s);
    const loadManagedMiddlewares = async () => {
      if (!isLive) return;
      liveSlot.textContent = "";
      try {
        const res = await apiRequest("GET", `/v1/live/apply/middleware?namespace=${encodeURIComponent(nsSel.value)}`);
        const items = res.items || [];
        liveSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Live Console-Managed Traefik Middlewares in ${nsSel.value} (${items.length})` }),
            cellPill("LIVE K3s", "ok"),
          ),
          items.length ? buildTable(["Name", "Spec Keys", "Created", "Actions"], items.map((m) => [
            cellMono(m.name),
            (m.specKeys || []).join(", ") || "—",
            formatDate(m.createdAt),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Live",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/apply/middleware/${encodeURIComponent(m.namespace)}/${encodeURIComponent(m.name)}`);
                  toast(`Deleted live Middleware ${m.namespace}/${m.name}`, "ok");
                  loadManagedMiddlewares();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: `No console-managed Traefik Middlewares in ${nsSel.value} yet.` }),
        ));
      } catch (e) { liveSlot.appendChild(renderActionableError(e)); }
    };
    nsSel.onchange = loadManagedMiddlewares;
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Declarative Traefik Gateway Edge Rules" }),
        el("span", { class: isLive ? "pill pill-ok" : "pill pill-info", text: isLive ? "Live K3s Apply Enabled" : "Previews Default to Staff-Only" }),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App Name" }), appIn),
        el("div", { class: "field" }, el("label", { text: "Environment" }), envSel),
        el("div", { class: "field" }, el("label", { text: "Live Cluster Namespace" }), nsSel),
        el("div", { class: "field" }, el("label", { text: "IP Allowlist CIDRs" }), ipIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Rate Limit Average (/s)" }), avgIn),
        el("div", { class: "field" }, el("label", { text: "Rate Limit Burst" }), burstIn),
      ),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, staffCb, el("span", { text: "Require Keycloak staff sign-in gate (oauth2-proxy-staff)" })),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Compile Traefik Middlewares",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const cidrs = ipIn.value.split(",").map((s) => s.trim()).filter(Boolean);
            const r = await apiRequest("POST", `${scopeBase()}/edge-rules/compile`, {
              app_name: appIn.value.trim(),
              namespace: nsSel.value,
              env: envSel.value,
              ip_allowlist: cidrs.length ? cidrs : null,
              rate_limit: { average: Number(avgIn.value) || 100, burst: Number(burstIn.value) || 200, period: "1s" },
              staff_gate: staffCb.checked ? true : null,
            });
            const middlewares = (r.manifests || []).filter((d) => d && d.kind === "Middleware");
            const actions = [
              el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "Edge rules YAML") }),
            ];
            if (isLive && middlewares.length) {
              actions.push(el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: `Apply ${middlewares.length} Live to ${nsSel.value}`,
                onclick: async () => {
                  try {
                    const results = [];
                    for (const mw of middlewares) {
                      const applied = await apiRequest("POST", "/v1/live/apply/middleware", { namespace: nsSel.value, manifest: mw });
                      results.push(`${applied.action} ${applied.namespace}/${applied.name}`);
                    }
                    toast(`Applied live: ${results.join(", ")}`, "ok");
                    loadManagedMiddlewares();
                  } catch (e) { toast(e.message, "err"); }
                },
              }));
            }
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Traefik Edge Middlewares (${(r.manifests || []).length} objects)` }),
                el("div", { class: "row-actions" }, ...actions),
              ),
              el("pre", { class: "code-box", text: r.yaml || JSON.stringify(r, null, 2) }),
            ));
            toast("Gateway edge rules compiled", "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot, liveSlot);
    loadManagedMiddlewares();
    return;
  }

  // Tab 4: GDPR-Safe Temporary Environment Clone Planner
  if (state.devTab === "clones") {
    const srcSel = el("select", null, ...["uat", "int", "prod"].map((x) => el("option", { value: x, text: x })));
    const cnameIn = el("input", { type: "text", value: "mr-42" });
    const ttlIn = el("input", { type: "number", value: "7", min: "1", max: "30" });
    const anonIn = el("input", { type: "text", placeholder: "Required if cloning from prod (e.g. sql/anonymize-pii.sql)" });
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "GDPR-Safe Expiring Environment Clone Planner" }),
        cellPill("Strips Prod Domains & Secrets · PII Anonymization Guard", "ok"),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Source Environment" }), srcSel),
        el("div", { class: "field" }, el("label", { text: "Clone Name" }), cnameIn),
        el("div", { class: "field" }, el("label", { text: "TTL Days (1-30)" }), ttlIn),
      ),
      el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Anonymization SQL Path (GDPR Art. 5(1)(c) — mandatory for prod)" }), anonIn),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Build Environment Clone Plan",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/clones/plan`, {
              source_env: srcSel.value,
              clone_name: cnameIn.value.trim(),
              ttl_days: Number(ttlIn.value) || 7,
              anonymize_sql_path: anonIn.value.trim() || null,
            });
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Clone Plan: ${r.target_namespace} (expires ${r.expires_at})` }),
                cellPill(r.clone_hostname),
              ),
              el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
            ));
            toast("Environment clone plan generated", "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot);
    return;
  }

  // Tab 5: Audited Pod Logs / Shell / Port-Forward & Production JIT Broker
  if (state.devTab === "exec") {
    const actSel = el("select", null, ...["logs", "shell", "port-forward"].map((x) => el("option", { value: x, text: x })));
    const envSel = el("select", null, ...["int", "uat", "preview", "prod"].map((x) => el("option", { value: x, text: x })));
    const tgtIn = el("input", { type: "text", value: `${state.project}-web` });
    const dbCb = el("input", { type: "checkbox" });
    const persCb = el("input", { type: "checkbox" });
    const granteeIn = el("input", { type: "text", placeholder: "developer@example.eu (must differ from approver)" });
    const reasonIn = el("input", { type: "text", value: "Investigate prod latency spike (INC-402)" });
    const jitTtlIn = el("input", { type: "number", value: "60", min: "5", max: "240" });
    let lastJitGrant = null;
    const jitOut = el("div");

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "1. Issue Production JIT Break-Glass Grant (<=240 min)" }),
        cellPill("No Self-Approval · Audited", "warn"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Grantee Identity" }), granteeIn),
        el("div", { class: "field" }, el("label", { text: "Reason / Incident ID" }), reasonIn),
        el("div", { class: "field" }, el("label", { text: "TTL Minutes (5-240)" }), jitTtlIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Issue Prod JIT Grant",
        onclick: async () => {
          jitOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/exec/jit-grant`, {
              grantee: granteeIn.value.trim(),
              reason: reasonIn.value.trim(),
              ttl_minutes: Number(jitTtlIn.value) || 60,
            });
            lastJitGrant = r.grant;
            jitOut.appendChild(el("div", { class: "callout ok", style: "margin-top:10px", text: `Issued JIT Grant ${r.grant.grant_id} for ${r.grant.grantee} until ${r.grant.expires_at}` }));
            toast(`Issued prod JIT grant ${r.grant.grant_id}`, "ok");
          } catch (e) { jitOut.appendChild(renderActionableError(e)); }
        },
      }),
      jitOut,
    ));

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "2. Open Audited Pod Session (Zero Standing kubectl)" }),
        cellPill("Every Session Logged to audit_events", "ok"),
      ),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Action" }), actSel),
        el("div", { class: "field" }, el("label", { text: "Environment" }), envSel),
        el("div", { class: "field" }, el("label", { text: "Target App / DB" }), tgtIn),
      ),
      el("div", { class: "check-row", style: "margin-bottom:10px" },
        el("label", { class: "check-row" }, dbCb, el("span", { text: "Target is a database" })),
        el("label", { class: "check-row" }, persCb, el("span", { text: "Using personal short-lived DB login" })),
      ),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Authorize Session & Generate CLI Command",
        onclick: async () => {
          errSlot.textContent = "";
          outSlot.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/exec/session`, {
              action: actSel.value,
              env: envSel.value,
              target: tgtIn.value.trim(),
              is_database: dbCb.checked,
              personal_db_login: persCb.checked,
              jit_grant: envSel.value === "prod" ? lastJitGrant : null,
            });
            outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
              el("div", { class: "card-header" },
                el("h3", { class: "card-title", text: `Session Authorized: ${r.session.session_id}` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Command", onclick: () => copyText(r.cli, "Session CLI") }),
              ),
              el("pre", { class: "code-box", text: r.cli }),
            ));
            toast(`Authorized ${r.session.action} session ${r.session.session_id}`, "ok");
          } catch (e) { errSlot.appendChild(renderActionableError(e)); }
        },
      }),
    ), outSlot);
    return;
  }

  // Tab 7: Live Zero-CDN Interactive OpenAPI Explorer
  if (state.devTab === "api-explorer") {
    const expCard = el("div", { class: "card", text: t("loading") });
    container.appendChild(expCard);
    apiGet("/openapi.json").then((spec) => {
      expCard.textContent = "";
      const paths = (spec && spec.paths) || {};
      const entries = [];
      for (const [p, ops] of Object.entries(paths)) {
        for (const [m, meta] of Object.entries(ops || {})) {
          entries.push({ method: m.toUpperCase(), path: p, summary: (meta && meta.summary) || "" });
        }
      }
      entries.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
      const mSel = el("select", { style: "max-width:120px" },
        el("option", { value: "", text: `All (${entries.length})` }),
        ...["GET", "POST", "PATCH", "PUT", "DELETE"].map((mm) => el("option", { value: mm, text: mm })),
      );
      const qIn = el("input", { type: "search", placeholder: "Search path or summary (e.g. /v1/live/)…", style: "max-width:260px" });
      let domFilter = "all";
      const domPills = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
      const tblSlot = el("div");
      const mPill = (m) => m === "GET" ? "pill-ok" : (m === "DELETE" ? "pill-err" : "pill-info");

      function openTryGetModal(pathTemplate) {
        const paramNames = Array.from(pathTemplate.matchAll(/\{([^}]+)\}/g)).map((m) => m[1]);
        const paramInputs = {};
        const paramRow = el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px" });
        for (const pn of paramNames) {
          const defVal = pn === "namespace" ? "apps" : "";
          const inp = el("input", { type: "text", class: "mono", placeholder: pn, value: defVal, style: "max-width:160px" });
          paramInputs[pn] = inp;
          paramRow.appendChild(el("label", { style: "display:flex;flex-direction:column;font-size:11px;gap:2px" }, pn, inp));
        }
        const metaBar = el("div", { class: "card-sub mono", style: "margin-bottom:6px", text: "Ready" });
        const resSlot = el("pre", { class: "code-box", style: "max-height:55vh;overflow:auto", text: paramNames.length ? "Fill path parameter(s) above and click Run GET." : "Executing live GET…" });
        async function execGet() {
          let resolved = pathTemplate;
          for (const pn of paramNames) {
            const v = (paramInputs[pn].value || "").trim();
            if (!v) { metaBar.textContent = `Missing required parameter: ${pn}`; return; }
            resolved = resolved.replace(`{${pn}}`, encodeURIComponent(v));
          }
          metaBar.textContent = `GET ${resolved} …`;
          resSlot.textContent = "Executing live GET…";
          const t0 = performance.now();
          try {
            const out = await apiGet(resolved);
            const txt = JSON.stringify(out, null, 2);
            const ms = Math.round(performance.now() - t0);
            metaBar.textContent = `HTTP 200 · ${ms} ms · ${(txt.length / 1024).toFixed(1)} KiB · ${resolved}`;
            resSlot.textContent = txt;
          } catch (err) {
            const ms = Math.round(performance.now() - t0);
            metaBar.textContent = `HTTP ${err.status || "error"} · ${ms} ms · ${resolved}`;
            resSlot.textContent = `HTTP ${err.status || "error"}: ${err.message}`;
          }
        }
        const modalBody = el("div", null,
          paramNames.length ? el("div", { style: "display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap" }, paramRow, el("button", { class: "btn btn-sm btn-primary", type: "button", style: "margin-bottom:10px", text: "Run GET", onclick: execGet })) : null,
          metaBar,
          resSlot,
        );
        openModal(`Live API Explorer — GET ${pathTemplate}`, modalBody, [
          el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(resSlot.textContent, pathTemplate) }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        if (!paramNames.length) execGet();
      }

      function paintApi() {
        const mf = mSel.value;
        const q = qIn.value.trim().toLowerCase();
        domPills.textContent = "";
        for (const [did, dlbl] of [
          ["all", `All (${entries.length})`],
          ["live", `Live Ops (${entries.filter((e) => e.path.startsWith("/v1/live/")).length})`],
          ["security", "Security / IAM / Vault"],
          ["compliance", "Compliance / Audit"],
          ["mutations", "Mutations (POST/PATCH/DEL)"],
        ]) {
          domPills.appendChild(el("button", {
            class: `filter-pill${domFilter === did ? " active" : ""}`,
            type: "button",
            text: dlbl,
            onclick: () => { domFilter = did; paintApi(); },
          }));
        }
        const rows = entries.filter((e) => {
          if (mf && e.method !== mf) return false;
          if (domFilter === "live" && !e.path.startsWith("/v1/live/")) return false;
          if (domFilter === "security" && !/(iam|vault|security|cert|networkpolic|routing\/check)/i.test(e.path)) return false;
          if (domFilter === "compliance" && !/(compliance|audit|oscal|transparency|dr\/|postmortem)/i.test(e.path)) return false;
          if (domFilter === "mutations" && e.method === "GET") return false;
          if (q && !`${e.method} ${e.path} ${e.summary}`.toLowerCase().includes(q)) return false;
          return true;
        });
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["Method", "Endpoint Path", "Summary", "Try / Copy"], rows.slice(0, 150).map((e) => {
          const curlCmd = `curl -sS -H "Accept: application/json" -X ${e.method} "${window.location.origin}${e.path}"`;
          return [
            el("span", { class: `pill ${mPill(e.method)} mono`, text: e.method }),
            el("strong", { class: "mono", style: "font-size:12px", text: e.path }),
            el("span", { style: "font-size:12.5px", text: e.summary }),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Copy curl", onclick: () => copyText(curlCmd, e.path) }),
              e.method === "GET" ? el("button", {
                class: "btn btn-sm btn-primary",
                type: "button",
                text: e.path.includes("{") ? "Try Params" : "Try GET",
                onclick: () => openTryGetModal(e.path),
              }) : null,
            ),
          ];
        })) : el("div", { class: "card-sub", text: "No matching OpenAPI endpoints." }));
      }
      mSel.addEventListener("change", paintApi);
      qIn.addEventListener("input", paintApi);
      paintApi();
      expCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Control Plane OpenAPI Explorer (${Object.keys(paths).length} paths · ${entries.length} operations)` }),
          el("div", { class: "card-sub", text: "Zero-CDN interactive API catalog generated live from /v1/openapi.json. Execute parameterless or parameterized GET endpoints live with response latency timing." }),
        ),
        el("div", { class: "page-actions" },
          mSel,
          qIn,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-openapi-endpoints.csv", ["Method", "Path", "Summary"], entries.map((e) => [e.method, e.path, e.summary])),
          }),
          el("button", { class: "btn btn-sm", type: "button", text: "Download openapi.json", onclick: () => downloadFile("swirl-cloud-openapi.json", JSON.stringify(spec, null, 2), "application/json") }),
        ),
      ));
      expCard.appendChild(domPills);
      expCard.appendChild(tblSlot);
    }).catch((err) => { expCard.textContent = ""; expCard.appendChild(renderActionableError(err)); });
    return;
  }

  // Tab 6: Disposable KubeVirt CI Runners & Audited Debug SSH
  if (state.devTab === "runners") {
    const lblIn = el("input", { type: "text", value: "swirl-2x8-arm64" });
    const runners = state.resources.filter((r) => r.kind === "runner");
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Disposable KubeVirt CI Runners (${runners.length}) & GitHub runs-on Resolver` }),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm", type: "button", text: "Copy Runner Broker + Cache v2 CLI", onclick: () => copyText("python3 scripts/cloud-runner-broker.py --webhook-secret \"$GITHUB_WEBHOOK_SECRET\" --port 8095", "Runner Broker CLI") }),
          el("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Launch CI Runner", onclick: () => openCreateView("runner") }),
        ),
      ),
      el("div", { class: "callout ok", style: "margin-bottom:10px", text: "Ubicloud GitHub Actions Parity: HMAC-SHA256 workflow_job webhook spawns ephemeral KubeVirt VMs per job and serves local actions/cache v2 with LRU eviction (scripts/cloud-runner-broker.py)." }),
      errSlot,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Test GitHub Actions runs-on Label (e.g. swirl-2x8-arm64)" }), lblIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Resolve Runner Size & Arch",
            onclick: async () => {
              errSlot.textContent = "";
              outSlot.textContent = "";
              try {
                const r = await apiRequest("POST", `${scopeBase()}/runners/parse-label`, { label: lblIn.value.trim() });
                outSlot.appendChild(el("div", { class: "callout ok", style: "margin-top:10px", text: `Mapped ${r.label} -> size=${r.size}, arch=${r.arch}, ${r.vcpu} vCPU / ${Math.round(r.memoryMiB / 1024)} GiB RAM` }));
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
      outSlot,
      runners.length ? el("div", { style: "margin-top:12px" }, buildTable(["Runner", "Size", "Region", "State", "Debug SSH"],
        runners.map((rn) => [
          el("strong", { text: rn.name }),
          cellMono(rn.size),
          rn.region,
          statusPill(rn.actual_state),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Grant 30m Debug SSH",
            onclick: async () => {
              try {
                const g = await apiRequest("POST", `${scopeBase()}/runners/${encodeURIComponent(rn.id)}/debug-ssh`, { ttl_minutes: 30 });
                openModal(`Audited CI Runner Debug SSH — ${rn.name}`, el("div", null,
                  el("div", { class: "callout ok", text: `Session ${g.grant.session_id} expires ${formatDate(g.grant.expires_at)} (logged to audit_events)` }),
                  el("pre", { class: "code-box", text: g.grant.command_hint }),
                ), [
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy SSH Command", onclick: () => copyText(g.grant.command_hint, "SSH debug command") }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]))) : el("div", { class: "card-sub", style: "margin-top:10px", text: "No disposable CI runners provisioned in this project yet." }),
    ));
    return;
  }

  // Tab 3: Scheduled CronJobs
  const jAppIn = el("input", { type: "text", value: `${state.project}-web` });
  const jNsSel = el("select", null, ...["apps-int", "apps-uat", "apps", "corp"].map((x) => el("option", { value: x, text: x })));
  const jNameIn = el("input", { type: "text", value: "nightly-cleanup" });
  const jSchedIn = el("input", { type: "text", value: "0 3 * * *" });
  const jTzIn = el("input", { type: "text", value: "Europe/Paris" });
  const jImgIn = el("input", { type: "text", value: "ghcr.io/swirl-cloud/worker:1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000001000" });
  const jCmdIn = el("input", { type: "text", value: "/bin/sh -c 'echo nightly maintenance'" });
  const isLive = Boolean(state.me && state.me.live_k8s);
  const liveJobsSlot = el("div");
  const loadManagedCronJobs = async () => {
    if (!isLive) return;
    liveJobsSlot.textContent = "";
    try {
      const res = await apiRequest("GET", `/v1/live/apply/cronjob?namespace=${encodeURIComponent(jNsSel.value)}`);
      const items = res.items || [];
      liveJobsSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live Console-Managed CronJobs in ${jNsSel.value} (${items.length})` }),
          cellPill("LIVE K3s", "ok"),
        ),
        items.length ? buildTable(["CronJob", "Schedule", "Last Schedule", "Actions"], items.map((j) => [
          cellMono(j.name),
          cellMono(j.schedule),
          j.lastScheduleTime ? formatDate(j.lastScheduleTime) : "Not yet run",
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Delete Live",
            onclick: async () => {
              try {
                await apiRequest("DELETE", `/v1/live/apply/cronjob/${encodeURIComponent(j.namespace)}/${encodeURIComponent(j.name)}`);
                toast(`Deleted live CronJob ${j.namespace}/${j.name}`, "ok");
                loadManagedCronJobs();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ])) : el("div", { class: "card-sub", text: `No console-managed CronJobs in ${jNsSel.value} yet.` }),
      ));
    } catch (e) { liveJobsSlot.appendChild(renderActionableError(e)); }
  };
  jNsSel.onchange = loadManagedCronJobs;
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Hardened Scheduled CronJob + Missed-Run Alert Compiler" }),
      cellPill(isLive ? "Digest-Pinned · PSS Restricted · Live K3s Apply" : "Digest-Pinned · PSS Restricted", "ok"),
    ),
    errSlot,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "App Name" }), jAppIn),
      el("div", { class: "field" }, el("label", { text: "Live Namespace" }), jNsSel),
      el("div", { class: "field" }, el("label", { text: "Job Name" }), jNameIn),
      el("div", { class: "field" }, el("label", { text: "5-Field Cron" }), jSchedIn),
      el("div", { class: "field" }, el("label", { text: "IANA Timezone" }), jTzIn),
    ),
    el("div", { class: "field", style: "margin-bottom:8px" }, el("label", { text: "Digest-Pinned Image (@sha256:...)" }), jImgIn),
    el("div", { class: "field", style: "margin-bottom:12px" }, el("label", { text: "Command" }), jCmdIn),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "Compile CronJob & PrometheusRule",
      onclick: async () => {
        errSlot.textContent = "";
        outSlot.textContent = "";
        try {
          const r = await apiRequest("POST", `${scopeBase()}/jobs/compile`, {
            app_name: jAppIn.value.trim(),
            namespace: jNsSel.value,
            job_name: jNameIn.value.trim(),
            schedule: jSchedIn.value.trim(),
            timezone: jTzIn.value.trim(),
            image: jImgIn.value.trim(),
            command: jCmdIn.value.trim().split(/\s+/),
          });
          const cronDoc = (r.manifests || []).find((d) => d && d.kind === "CronJob");
          const alertDoc = (r.manifests || []).find((d) => d && d.kind === "PrometheusRule");
          const actions = [
            el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "CronJob YAML") }),
          ];
          if (isLive && cronDoc) {
            actions.push(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Apply CronJob Live to ${jNsSel.value}`,
              onclick: async () => {
                try {
                  const applied = await apiRequest("POST", "/v1/live/apply/cronjob", { namespace: jNsSel.value, manifest: cronDoc });
                  toast(`${applied.action} live CronJob ${applied.namespace}/${applied.name}`, "ok");
                  loadManagedCronJobs();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (isLive && alertDoc) {
            actions.push(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: `Apply Alert Rule Live`,
              onclick: async () => {
                try {
                  const applied = await apiRequest("POST", "/v1/live/apply/alert-rule", {
                    namespace: jNsSel.value,
                    manifest: { metadata: alertDoc.metadata || { name: jNameIn.value.trim() }, spec: alertDoc.spec || alertDoc },
                  });
                  toast(`${applied.action} live alert rule ${applied.namespace}/${applied.name}`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (state.me && state.me.live_gitlab && alertDoc) {
            actions.push(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Open Alert GitOps MR",
              onclick: async () => {
                try {
                  const mr = await apiRequest("POST", "/v1/live/gitlab/observability-mr", {
                    kind: "alert-rule",
                    name: `${jAppIn.value.trim()}-${jNameIn.value.trim()}`.toLowerCase(),
                    yaml: r.yaml,
                  });
                  toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          outSlot.appendChild(el("div", { class: "card", style: "margin-top:12px" },
            el("div", { class: "card-header" },
              el("h3", { class: "card-title", text: `CronJob + Alert Manifests (${r.manifests.length} objects)` }),
              el("div", { class: "row-actions" }, ...actions),
            ),
            el("pre", { class: "code-box", text: r.yaml }),
          ));
          toast("Scheduled CronJob & PrometheusRule compiled", "ok");
        } catch (e) { errSlot.appendChild(renderActionableError(e)); }
      },
    }),
  ), outSlot, liveJobsSlot);
  loadManagedCronJobs();
}

/* ---------- MSP / Reseller Partner White-Label & Fleet Health Studio ---------- */
function renderPartnerStudio(container) {
  container.appendChild(pageHeader(t("navPartner"), t("partnerDesc"), "overview", []));

  // 1. White-Label Partner Branding & WCAG AA Validator
  const bNameIn = el("input", { type: "text", value: "Nordic Sovereign Cloud" });
  const slugIn = el("input", { type: "text", value: "nordic-cloud" });
  const domIn = el("input", { type: "text", value: "cloud.nordic.example" });
  const emailIn = el("input", { type: "text", value: "noc@nordic.example" });
  const primIn = el("input", { type: "text", value: "#1B4332" });
  const accIn = el("input", { type: "text", value: "#6A33A6" });
  const marginIn = el("input", { type: "number", value: "25", min: "0", max: "80" });
  const bErr = el("div");
  const bOut = el("div");

  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "White-Label Partner Branding & WCAG AA Contrast Compiler" }),
      cellPill("WCAG AA >=4.5:1 · SVG XSS Guard", "ok"),
    ),
    bErr,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Partner Brand Name" }), bNameIn),
      el("div", { class: "field" }, el("label", { text: "Partner Slug" }), slugIn),
      el("div", { class: "field" }, el("label", { text: "Portal Domain" }), domIn),
      el("div", { class: "field" }, el("label", { text: "Support Email" }), emailIn),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Primary Color (#RRGGBB)" }), primIn),
      el("div", { class: "field" }, el("label", { text: "Accent Color (#RRGGBB)" }), accIn),
      el("div", { class: "field" }, el("label", { text: "Reseller Margin (%)" }), marginIn),
    ),
    el("div", { class: "page-actions" },
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Validate Contrast & Compile Partner Theme",
        onclick: async () => {
          bErr.textContent = "";
          bOut.textContent = "";
          try {
            const res = await apiRequest("POST", "/partner/branding/compile", {
              brandName: bNameIn.value.trim(),
              slug: slugIn.value.trim(),
              domain: domIn.value.trim(),
              supportEmail: emailIn.value.trim(),
              primaryColor: primIn.value.trim(),
              accentColor: accIn.value.trim(),
              marginPct: Number(marginIn.value),
              languages: ["en"],
            });
            bOut.appendChild(el("div", { style: "margin-top:12px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Primary WCAG Contrast: ${res.contrast && res.contrast.primary ? res.contrast.primary.ratio : "?"}:1` }),
                el("span", { class: "pill pill-ok", text: `Accent WCAG Contrast: ${res.contrast && res.contrast.accent ? res.contrast.accent.ratio : "?"}:1` }),
                el("span", { class: "pill pill-info", text: `Reseller Margin: ${res.marginPct}%` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Partner CSS", onclick: () => copyText(res.portalCss || "", "Partner CSS") }),
              ),
              el("pre", { class: "code-box", text: res.portalCss || JSON.stringify(res, null, 2) }),
            ));
            toast("Partner theme passed WCAG AA & SVG security checks", "ok");
          } catch (e) { bErr.appendChild(renderActionableError(e)); }
        },
      }),
      el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Apply Live to Console",
        onclick: async () => {
          bErr.textContent = "";
          try {
            const applied = await apiRequest("PUT", "/partner/branding/apply", {
              brandName: bNameIn.value.trim(),
              slug: slugIn.value.trim(),
              domain: domIn.value.trim(),
              supportEmail: emailIn.value.trim(),
              primaryColor: primIn.value.trim(),
              accentColor: accIn.value.trim(),
              marginPct: Number(marginIn.value),
              languages: ["en"],
            });
            applyRuntimeBrandingToDom(applied);
            const kcNote = (applied.keycloak_theme_sync && applied.keycloak_theme_sync.synced) ? " + Keycloak login theme synced" : "";
            toast(`Applied live white-label theme: ${applied.brandName}${kcNote}`, "ok");
          } catch (e) { bErr.appendChild(renderActionableError(e)); }
        },
      }),
      el("button", {
        class: "btn btn-sm btn-danger",
        type: "button",
        text: "Reset Default Theme",
        onclick: async () => {
          try {
            const rst = await apiRequest("DELETE", "/partner/branding/apply", {});
            applyRuntimeBrandingToDom({ active: false });
            const kcNote = (rst.keycloak_theme_sync && rst.keycloak_theme_sync.synced) ? " + Keycloak login theme reset" : "";
            toast(`Reset Console theme to Swirl Cloud defaults${kcNote}`, "warn");
          } catch (e) { toast(e.message, "err"); }
        },
      }),
    ),
    bOut,
  ));

  // 2. Zero-PII Multi-Cluster Partner Fleet Health & Signed Heartbeat Enrollment
  const pidIn = el("input", { type: "text", value: "nordic-msp", style: "max-width:200px" });
  const instIn = el("input", { type: "text", value: "eu-west-cust-01", placeholder: "installation-id", style: "max-width:200px" });
  const fOut = el("div", { class: "card-sub", text: "Enroll a customer cluster to mint its HMAC-SHA256 heartbeat secret (/v1/fleet/heartbeat), or inspect partner fleet health (/v1/fleet/health)." });
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Zero-PII Multi-Cluster Partner Fleet Health & Enrollment" }),
      el("div", { class: "check-row" },
        pidIn,
        instIn,
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Enroll Cluster",
          onclick: async () => {
            try {
              const enr = await apiRequest("POST", "/fleet/enroll", { installation_id: instIn.value.trim(), partner_id: pidIn.value.trim() });
              openModal(`Enrolled Fleet Cluster — ${enr.installation_id}`, el("div", null,
                el("div", { class: "callout ok", style: "margin-bottom:8px", text: "HMAC-SHA256 heartbeat signing secret (shown once). Send signed zero-PII JSON POSTs to /v1/fleet/heartbeat with X-Swirl-Installation-Id & X-Swirl-Signature-256." }),
                el("pre", { class: "code-box", text: JSON.stringify(enr, null, 2) }),
              ), [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Secret", onclick: () => copyText(enr.hmac_secret, "Fleet HMAC secret") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { toast(e.message, "err"); }
          },
        }),
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Inspect Fleet",
          onclick: async () => {
            fOut.textContent = t("loading");
            try {
              const r = await apiGet(`/fleet/health?partner_id=${encodeURIComponent(pidIn.value.trim())}`);
              fOut.textContent = "";
              fOut.appendChild(el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }));
            } catch (e) { fOut.textContent = ""; fOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ),
    fOut,
  ));
}

/* ---------- Real-Time SSE Project Event Stream ---------- */
function connectProjectStream() {
  if (state.sseSource) {
    try { state.sseSource.close(); } catch (_) { /* ignore */ }
    state.sseSource = null;
  }
  state.sseConnected = false;
  if (typeof EventSource === "undefined" || state.token) return;
  try {
    const src = new EventSource(`${API_BASE}${scopeBase()}/stream`);
    state.sseSource = src;
    src.addEventListener("snapshot", () => {
      state.sseConnected = true;
    });
    src.addEventListener("update", async (ev) => {
      state.sseConnected = true;
      try {
        const d = JSON.parse(ev.data || "{}");
        toast(`Live update (${d.latest_action || "state changed"})`, "ok");
      } catch (_) { /* ignore */ }
      await refreshCoreData();
      if (["overview", "resources", "topology"].includes(state.view)) renderView();
    });
    src.onerror = () => { state.sseConnected = false; };
  } catch (_) { state.sseConnected = false; }
}

