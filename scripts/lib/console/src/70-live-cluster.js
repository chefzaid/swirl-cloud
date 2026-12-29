async function renderLiveCluster(container) {
  state.liveTab = state.liveTab || "workloads";
  container.appendChild(pageHeader(t("navLiveCluster"), t("liveClusterDesc"), "overview", [
    buildAutoRefreshControl(),
    el("button", { class: "btn btn-sm", type: "button", text: t("refresh"), onclick: () => renderView() }),
  ]));

  const tabs = [
    { id: "apps360", label: "Applications (360°)" },
    { id: "workloads", label: "Workloads & Pod Logs" },
    { id: "cronjobs", label: "CronJobs" },
    { id: "routing", label: "Networking, Ingresses & TLS" },
    { id: "alerts", label: "Alerts & PromQL" },
    { id: "cves", label: "Security CVEs & Hardening" },
    { id: "datastores", label: "Datastores & Storage" },
    { id: "pipelines", label: "GitLab CI & Registry" },
    { id: "argocd", label: "Argo CD GitOps Fleet" },
    { id: "backups", label: "Longhorn Backups & Snapshots" },
    { id: "db-access", label: "DB Access (Vault)" },
    { id: "nodes", label: "Nodes, ExternalSecrets & Events" },
  ];
  container.appendChild(el("div", { class: "tabs" }, tabs.map((tb) => el("button", {
    class: `tab-btn${state.liveTab === tb.id ? " active" : ""}`,
    type: "button",
    text: tb.label,
    onclick: () => { state.liveTab = tb.id; syncUrlHash(); renderView(); },
  }))));

  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);

  try {
    const [summary, workloads, argo, backups] = await Promise.all([
      apiGet("/live/cluster/summary").catch(() => ({ available: false })),
      apiGet("/live/workloads").catch(() => ({ available: false, deployments: [], pods: [] })),
      apiGet("/live/argocd/applications").catch(() => ({ available: false, applications: [] })),
      apiGet("/live/backups").catch(() => ({ available: false, backupVolumes: [], snapshots: [], pvcs: [] })),
    ]);
    slot.textContent = "";

    if (!summary.available) {
      slot.appendChild(el("div", { class: "callout warn" },
        el("div", { class: "callout-title", text: "In-cluster Kubernetes API credentials not mounted" }),
        el("div", { text: summary.reason || "Deploy cloud-control-plane with ServiceAccount token mounted to enable live cluster operations." }),
      ));
      return;
    }

    const c = summary.counts || {};
    slot.appendChild(el("div", { class: "kpi-grid" },
      kpiCard("Cluster Nodes", `${c.nodesReady || 0} / ${c.nodesTotal || 0}`, (summary.nodes || []).map((n) => n.kubeletVersion).filter(Boolean)[0] || "K3s"),
      kpiCard("Deployments Ready", `${c.deploymentsReady || 0} / ${c.deploymentsTotal || 0}`, `${c.podsRunning || 0} / ${c.podsTotal || 0} pods running`),
      kpiCard("Argo CD Apps", `${(argo.applications || []).filter((a) => a.syncStatus === "Synced" && a.healthStatus === "Healthy").length} / ${(argo.applications || []).length}`, "Synced & Healthy"),
      kpiCard("ExternalSecrets", `${c.externalSecretsReady || 0} / ${c.externalSecretsTotal || 0}`, `${(backups.backupVolumes || []).length} Longhorn backups`),
    ));

    if (state.liveTab === "apps360") {
      const [a360, envMat, appTrf] = await Promise.all([
        apiGet("/v1/live/apps").catch(() => ({ available: false, summary: {}, applications: [] })),
        apiGet("/v1/live/apps/environments").catch(() => ({ available: false, summary: {}, families: [] })),
        apiGet("/v1/live/routing/traffic?window=1h").catch(() => ({ available: false, services: [] })),
      ]);
      const trfByNs = new Map();
      for (const sv of ((appTrf && appTrf.services) || [])) {
        const k = `${sv.namespace || ""}/${sv.serviceName || ""}`;
        trfByNs.set(k, sv);
      }
      if (!a360.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: "Live Application 360° catalog requires in-cluster Kubernetes & Argo CD access." })));
        return;
      }
      if (envMat && envMat.available && (envMat.families || []).length) {
        const ms = envMat.summary || {};
        const renderEnvCell = (cell) => {
          if (!cell) return el("span", { style: "color:var(--muted)", text: "—" });
          const ok = cell.syncStatus === "Synced" && cell.healthStatus === "Healthy";
          const tagsTxt = (cell.imageTags || []).slice(0, 2).join(", ");
          return el("div", { style: "display:flex;flex-direction:column;gap:3px" },
            el("div", { style: "display:flex;gap:4px;align-items:center;flex-wrap:wrap" },
              el("span", { class: `pill ${ok ? "pill-ok" : "pill-warn"}`, text: `${cell.podsReady}/${cell.podsTotal} · ${cell.syncStatus}` }),
              el("span", { class: "mono", style: "font-size:11px;color:var(--muted)", text: `rev ${cell.revision || "?"}` }),
            ),
            tagsTxt ? el("div", { class: "mono", style: "font-size:11px;color:var(--muted)", text: tagsTxt }) : null,
            el("div", { style: "display:flex;gap:4px;margin-top:2px" },
              el("button", { class: "btn btn-sm", type: "button", text: "Timeline", onclick: () => openLiveAppTimelineModal(cell.appName) }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Sync",
                onclick: async () => {
                  try {
                    await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(cell.appName)}/sync`, { sync: true });
                    toast(`Triggered live Argo CD sync on ${cell.appName}`, "ok");
                    renderView();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          );
        };
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Multi-Environment Promotion & Drift Matrix (${ms.familiesTotal || 0} app families)` }),
              el("div", { class: "card-sub", text: `${ms.multiEnvFamilies || 0} multi-env · ${ms.inSyncMultiEnv || 0} in-sync · ${ms.driftedFamilies || 0} with promotion/tag drift across int -> uat -> prod` }),
            ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Env Parity Audit",
              onclick: async () => {
                const eSlot = el("div", { class: "card-sub", text: "Comparing Deployments across apps-int, apps-uat, and apps (prod)…" });
                openModal("Live Multi-Environment Deployment Parity Audit", eSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/apps/parity");
                  const sm = res.summary || {};
                  const fams = res.families || [];
                  eSlot.textContent = "";
                  eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("App Families", String(sm.familiesTotal || 0), `${sm.fullThreeTierParity || 0} full 3-tier parity`),
                    kpiCard("Tag Drift / Unstaged Prod", `${sm.tagDriftCount || 0} / ${sm.prodWithoutStaging || 0}`, "Across int / uat / prod"),
                  ));
                  const fmtTier = (tObj) => tObj ? `${tObj.ready}/${tObj.replicas} (${tObj.tag})` : "—";
                  eSlot.appendChild(buildTable(["Deployment", "int", "uat", "prod", "Parity"], fams.map((f) => [
                    cellMono(f.name, true),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.int) }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.uat) }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: fmtTier(f.prod) }),
                    el("span", { class: `pill ${f.prodWithoutStaging ? "pill-err" : (f.tagDrift ? "pill-warn" : "pill-ok")}`, text: f.prodWithoutStaging ? "No Staging" : (f.tagDrift ? "Tag Drift" : "Aligned") }),
                  ])));
                } catch (e) {
                  eSlot.textContent = "";
                  eSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Non-Prod Sleep/Wake…",
              onclick: () => {
                const nsSel = el("select", null,
                  el("option", { value: "apps-int", text: "apps-int (Integration)" }),
                  el("option", { value: "apps-uat", text: "apps-uat (UAT)" }),
                );
                const actSel = el("select", null,
                  el("option", { value: "sleep", text: "Sleep Environment (scale all Deployments -> 0)" }),
                  el("option", { value: "wake", text: "Wake Environment (scale all Deployments -> 1)" }),
                );
                const errEl = el("div");
                openModal("Non-Production Environment Sleep / Wake", el("div", null,
                  errEl,
                  el("div", { class: "callout info", style: "margin-bottom:10px", text: "Audited batch power control for non-production namespaces (apps-int / apps-uat). Production (apps/corp) and infra are strictly protected." }),
                  el("div", { class: "form-row" },
                    el("div", { class: "field" }, el("label", { text: "Target Non-Prod Namespace" }), nsSel),
                    el("div", { class: "field" }, el("label", { text: "Power Action" }), actSel),
                  ),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Apply Power Action",
                    onclick: async () => {
                      errEl.textContent = "";
                      try {
                        const r = await apiRequest("POST", "/v1/live/apps/sleep-env", { namespace: nsSel.value, action: actSel.value });
                        closeModal();
                        toast(`${r.action.toUpperCase()} applied to ${r.scaledCount} Deployment(s) in ${r.namespace}`, "ok");
                        renderView();
                      } catch (e) { errEl.appendChild(renderActionableError(e)); }
                    },
                  }),
                ]);
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Matrix CSV",
              onclick: () => downloadCsv(
                "swirl-env-promotion-matrix.csv",
                ["Family", "Parity", "INT_Rev", "INT_Tags", "UAT_Rev", "UAT_Tags", "PROD_Rev", "PROD_Tags", "CORP_Rev", "DriftReasons"],
                (envMat.families || []).map((f) => {
                  const e = f.environments || {};
                  return [
                    f.family, f.parity,
                    e.int ? e.int.revision : "", e.int ? (e.int.imageTags || []).join(";") : "",
                    e.uat ? e.uat.revision : "", e.uat ? (e.uat.imageTags || []).join(";") : "",
                    e.prod ? e.prod.revision : "", e.prod ? (e.prod.imageTags || []).join(";") : "",
                    e.corp ? e.corp.revision : "", (f.driftReasons || []).join(" | "),
                  ];
                }),
              ),
            }),
          ),
          ),
          buildTable(
            ["Application Family", "INT (apps-int)", "UAT (apps-uat)", "PROD (apps)", "CORP", "Parity / Drift"],
            (envMat.families || []).map((f) => {
              const e = f.environments || {};
              const pillCls = f.parity === "drift" ? "pill-warn" : (f.parity === "in-sync" ? "pill-ok" : "pill-muted");
              const parityLbl = f.parity === "drift" ? "Promotion Drift" : (f.parity === "in-sync" ? "In-Sync" : "Single Env");
              return [
                cellMono(f.family, true),
                renderEnvCell(e.int),
                renderEnvCell(e.uat),
                renderEnvCell(e.prod),
                renderEnvCell(e.corp),
                el("div", { style: "display:flex;flex-direction:column;gap:4px" },
                  el("span", { class: `pill ${pillCls}`, text: parityLbl }),
                  ...(f.driftReasons || []).slice(0, 2).map((r) => el("span", { class: "mono", style: "font-size:11px;color:var(--muted)", text: r })),
                ),
              ];
            }),
          ),
        ));
      }
      const sm = a360.summary || {};
      const list = a360.applications || [];
      const envSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: `All envs (${list.length})` }),
        el("option", { value: "prod", text: "Production" }),
        el("option", { value: "uat", text: "UAT" }),
        el("option", { value: "int", text: "Integration" }),
        el("option", { value: "corp", text: "Corp" }),
      );
      const qIn = el("input", { type: "search", placeholder: "Search applications or URLs…", style: "max-width:240px" });
      const cardsGrid = el("div", { class: "grid-2" });
      function paintApps360() {
        const ef = envSel.value;
        const q = qIn.value.trim().toLowerCase();
        const rows = list.filter((a) => (!ef || a.environment === ef) && (!q || `${a.name} ${a.namespace} ${(a.urls || []).join(" ")}`.toLowerCase().includes(q)));
        cardsGrid.textContent = "";
        if (!rows.length) {
          cardsGrid.appendChild(el("div", { class: "card-sub", text: "No deployed applications match the current filter." }));
          return;
        }
        for (const a of rows) {
          const isSynced = a.syncStatus === "Synced" && a.healthStatus === "Healthy";
          const primaryUrl = (a.urls && a.urls[0]) || "";
          const firstPod = (a.pods && a.pods[0]) || null;
          const firstDep = (a.deployments && a.deployments[0]) || null;
          const cardActions = el("div", { class: "page-actions", style: "margin-top:10px;flex-wrap:wrap" });
          if (primaryUrl && /^https:\/\//.test(primaryUrl)) {
            cardActions.appendChild(el("a", { class: "btn btn-sm btn-primary", href: primaryUrl, target: "_blank", rel: "noopener noreferrer", text: "Open App ↗" }));
          }
          if (firstPod) {
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Live Logs", onclick: () => openLivePodLogsModal(firstPod) }));
          }
          if (firstDep) {
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "All Pods Logs", onclick: () => openLiveDeploymentLogsModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Error Patterns", onclick: () => openLiveDeploymentErrorsModal(firstDep.namespace, firstDep.name) }));
            cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Inspect Spec", onclick: () => openLiveWorkloadDetailModal(firstDep.namespace, "deployment", firstDep.name) }));
          }
          cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Timeline", onclick: () => openLiveAppTimelineModal(a.name) }));
          cardActions.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Argo CD Tree", onclick: () => openLiveArgocdDetailsModal(a.name) }));
          cardActions.appendChild(el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Sync GitOps",
            onclick: async () => {
              try {
                await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/sync`, { sync: true });
                toast(`Triggered live Argo CD sync on ${a.name}`, "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          }));
          cardsGrid.appendChild(el("div", { class: "card", style: "margin-bottom:0" },
            el("div", { class: "card-header" },
              el("div", null,
                el("h3", { class: "card-title", text: a.name }),
                el("div", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: `${a.namespace} · rev ${a.revision || "?"} · ${a.managedResourcesTotal || 0} K8s resources` }),
              ),
              el("div", { style: "display:flex;gap:5px;flex-wrap:wrap" },
                el("span", { class: `pill ${a.environment === "prod" ? "pill-info" : "pill-muted"}`, text: a.environment.toUpperCase() }),
                (() => {
                  let rpsSum = 0; let err5 = 0; let p95Max = null; let matched = false;
                  const depNames = new Set((a.deployments || []).map((d) => d.name));
                  for (const sv of ((appTrf && appTrf.services) || [])) {
                    if (sv.namespace === a.namespace && (depNames.has(sv.serviceName) || String(sv.serviceName || "").includes(String(a.name || "").replace(/-(int|uat|prod)$/, "")))) {
                      matched = true;
                      rpsSum += Number(sv.rps5m || 0);
                      err5 += Number(sv.count5xx || 0);
                      if (sv.p95LatencyMs != null) p95Max = p95Max == null ? sv.p95LatencyMs : Math.max(p95Max, sv.p95LatencyMs);
                    }
                  }
                  if (!matched) return null;
                  return el("span", {
                    class: `pill ${err5 > 0 ? "pill-err" : "pill-muted"} mono`,
                    text: `${rpsSum.toFixed(2)}/s${p95Max != null ? ` · P95 ${Math.round(p95Max)}ms` : ""}${err5 > 0 ? ` · ${err5}×5xx` : ""}`,
                  });
                })(),
                el("span", { class: `pill ${isSynced ? "pill-ok" : "pill-warn"}`, text: `${a.syncStatus} / ${a.healthStatus}` }),
                a.slo6hPct != null ? el("span", { class: `pill ${a.slo6hPct >= 99.5 ? "pill-ok" : "pill-warn"}`, text: `${a.slo6hPct}% SLO` }) : null,
              ),
            ),
            el("div", { class: "mono", style: "font-size:12px;margin-bottom:8px;color:var(--muted)" },
              `Pods: ${a.podsReady}/${a.podsTotal} Ready (${a.restartsTotal || 0} restarts) · CPU: ${a.cpuMillicores != null ? `${a.cpuMillicores}m` : "—"} · RAM: ${a.memoryMiB != null ? `${a.memoryMiB} MiB` : "—"} · Vault ES: ${a.externalSecretsReady}/${a.externalSecretsTotal}`,
            ),
            (a.urls && a.urls.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px" },
              ...a.urls.map((u) => /^https:\/\//.test(String(u || ""))
                ? el("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: "pill pill-muted mono", text: u.replace("https://", "") })
                : el("span", { class: "pill pill-muted mono", text: String(u || "") })),
            ) : null,
            (a.deployments && a.deployments.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
              ...a.deployments.map((d) => el("span", { class: `pill ${d.readyReplicas >= d.replicas && d.replicas > 0 ? "pill-ok" : "pill-warn"} mono`, text: `${d.name} (${d.readyReplicas}/${d.replicas})` })),
            ) : null,
            cardActions,
          ));
        }
      }
      envSel.addEventListener("change", paintApps360);
      qIn.addEventListener("input", paintApps360);
      paintApps360();
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Deployed Applications 360° (${sm.totalApps || 0} apps)` }),
            el("div", { class: "card-sub", text: `${sm.healthyApps || 0}/${sm.totalApps || 0} Synced & Healthy · ${sm.totalPodsReady || 0}/${sm.totalPods || 0} pods ready · ${sm.totalCpuMillicores != null ? `${sm.totalCpuMillicores}m CPU · ${sm.totalMemoryMiB} MiB RAM` : "Live Argo CD + K8s + Prometheus join"}` }),
          ),
          el("div", { class: "page-actions" },
            envSel,
            qIn,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-apps-360.csv", ["Application", "Environment", "Namespace", "Sync", "Health", "Revision", "PodsReady", "PodsTotal", "CpuMillicores", "MemoryMiB", "Slo6hPct", "URLs"], list.map((a) => [a.name, a.environment, a.namespace, a.syncStatus, a.healthStatus, a.revision, a.podsReady, a.podsTotal, a.cpuMillicores ?? "", a.memoryMiB ?? "", a.slo6hPct ?? "", (a.urls || []).join(";")])),
            }),
          ),
        ),
        cardsGrid,
      ));
      return;
    }

    if (state.liveTab === "workloads") {
      const [rstRes, thrRes, schRes, ageRes, stRes] = await Promise.all([
        apiGet("/v1/live/workloads/restarts").catch(() => ({ available: false, summary: {}, items: [] })),
        apiGet("/v1/live/workloads/throttling").catch(() => ({ available: false, summary: {}, items: [] })),
        apiGet("/v1/live/workloads/scheduling").catch(() => ({ available: false, summary: {}, pendingPods: [], bestEffortPods: [] })),
        apiGet("/v1/live/workloads/age-audit").catch(() => ({ available: false, summary: {}, oldestPods: [] })),
        apiGet("/v1/live/workloads/stuck-pods").catch(() => ({ available: false, summary: {}, pods: [] })),
      ]);
      if (schRes && schRes.available && schRes.summary) {
        const ss = schRes.summary;
        const ag = (ageRes && ageRes.summary) || {};
        const stSm = (stRes && stRes.summary) || {};
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("QoS Guaranteed / Burstable", `${ss.guaranteedPods || 0} / ${ss.burstablePods || 0}`, `${ss.activePods || 0} active pods (${ss.bestEffortPods || 0} BestEffort)`),
          kpiCard("Pending / Unscheduled", String(ss.pendingPods || 0), (schRes.pendingPods || []).map((p) => `${p.namespace}/${p.pod}`).slice(0, 2).join(", ") || "All pods scheduled"),
          kpiCard("Pod Runtime Age", `Avg ${ag.avgAgeDays ?? 0}d · Max ${ag.maxAgeDays ?? 0}d`, `${ag.under24h || 0} <24h · ${ag.staleOver30d || 0} stale >30d`),
          kpiCard("Stuck / Evicted Pods", String(stSm.stuckTotal || 0), stSm.stuckTotal ? `${stSm.critical || 0} critical · ${stSm.staleCompleted || 0} stale completed` : "Zero stuck or evicted pods"),
        ));
      }
      if (stRes && stRes.available && (stRes.pods || []).length) {
        const stSm = stRes.summary || {};
        const stPods = stRes.pods || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Stuck / Evicted / Stale Pod Hygiene (${stSm.stuckTotal || stPods.length})` }),
              el("div", { class: "card-sub", text: `${stSm.critical || 0} critical · ${stSm.warning || 0} warning · ${stSm.staleCompleted || 0} stale Completed pods` }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-stuck-pods.csv", ["Namespace", "Pod", "Category", "Severity", "Reason", "Owner", "AgeMin", "Hint"], stPods.map((p) => [p.namespace, p.pod, p.category, p.severity, p.reason, p.ownerKind, p.ageMinutes, p.hint])),
            }),
          ),
          buildTable(["Namespace", "Pod", "Category", "Age", "Remediation Hint", "Action"], stPods.slice(0, 25).map((p) => [
            el("span", { class: "pill pill-muted mono", text: p.namespace }),
            el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
            el("span", { class: `pill ${p.severity === "critical" ? "pill-err" : (p.severity === "warning" ? "pill-warn" : "pill-info")}`, text: p.category }),
            `${p.ageMinutes}m`,
            el("span", { style: "font-size:12px;color:var(--muted)", text: p.hint }),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal({ namespace: p.namespace, name: p.pod, containers: [] }) }),
              p.canRecreate ? el("button", {
                class: "btn btn-sm btn-danger",
                type: "button",
                text: "Recreate",
                onclick: async () => {
                  try {
                    await apiRequest("DELETE", `/v1/live/pods/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.pod)}`);
                    toast(`Recreated stuck pod ${p.namespace}/${p.pod}`, "ok");
                    renderView();
                  } catch (e) { toast(e.message, "err"); }
                },
              }) : null,
            ),
          ])),
        ));
      }
      if (thrRes && thrRes.available && (thrRes.items || []).length) {
        const ts = thrRes.summary || {};
        const tItems = thrRes.items || [];
        const hotItems = tItems.filter((x) => x.severity !== "ok");
        const shownThr = hotItems.length ? hotItems : tItems.slice(0, 10);
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Container CPU CFS Throttling & Memory Pressure (${ts.containersObserved || tItems.length} containers)` }),
              el("div", { class: "card-sub", text: `CPU throttled >=10%: ${ts.throttledOver10Pct || 0} (peak ${ts.maxThrottlePct ?? 0}%) · Memory >=75% of limit: ${ts.memPressureOver75Pct || 0} (peak ${ts.maxMemPressurePct ?? 0}%)` }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${(ts.throttledOver25Pct || 0) + (ts.memPressureOver85Pct || 0) > 0 ? "pill-err" : ((ts.throttledOver10Pct || 0) + (ts.memPressureOver75Pct || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: hotItems.length ? `${hotItems.length} Hot Container(s)` : "No Severe Pressure" }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-container-throttling.csv", ["Namespace", "Pod", "Container", "CpuThrottlePct", "ThrottledSecPerMin", "MemoryMiB", "MemoryLimitMiB", "MemPressurePct", "Severity"], tItems.map((x) => [x.namespace, x.pod, x.container, x.cpuThrottlePct, x.throttledSecPerMin, x.memoryMiB, x.memoryLimitMiB ?? "", x.memoryPressurePct ?? "", x.severity])),
              }),
            ),
          ),
          buildTable(["Namespace", "Pod / Container", "CPU CFS Throttle (5m)", "Memory vs Limit", "Severity", "Charts"], shownThr.slice(0, 15).map((x) => {
            const pRef = { namespace: x.namespace, name: x.pod, containers: [x.container] };
            const sCls = x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-ok");
            return [
              el("span", { class: "pill pill-muted mono", text: x.namespace }),
              el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: x.pod }), el("div", { class: "mono card-sub", text: x.container })),
              el("span", { class: `pill ${x.cpuThrottlePct >= 25 ? "pill-err" : (x.cpuThrottlePct >= 10 ? "pill-warn" : "pill-ok")} mono`, text: `${x.cpuThrottlePct}% (${x.throttledSecPerMin}s/m)` }),
              el("span", { class: `pill ${x.memoryPressurePct != null && x.memoryPressurePct >= 85 ? "pill-err" : (x.memoryPressurePct != null && x.memoryPressurePct >= 75 ? "pill-warn" : "pill-muted")} mono`, text: x.memoryLimitMiB ? `${x.memoryMiB}/${x.memoryLimitMiB} MiB (${x.memoryPressurePct}%)` : `${x.memoryMiB} MiB (no limit)` }),
              el("span", { class: `pill ${sCls}`, text: x.severity }),
              el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => openLivePodDetailModal(pRef) }),
            ];
          })),
        ));
      }
      if (rstRes && rstRes.available && (rstRes.items || []).length) {
        const rs = rstRes.summary || {};
        const rItems = rstRes.items || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Container Restart & OOMKill Forensics (${rs.containersAffected || rItems.length} containers · ${rs.totalRestarts || 0} restarts)` }),
              el("div", { class: "card-sub", text: `OOMKilled: ${rs.oomKilledCount || 0} · CrashLoop/ImagePull: ${rs.crashLoopCount || 0} — inspect previous crash logs or pod memory charts directly.` }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-container-restarts.csv", ["Namespace", "Pod", "Container", "Restarts", "WaitingReason", "LastReason", "ExitCode", "OOMKilled", "LastFinishedAt"], rItems.map((x) => [x.namespace, x.pod, x.container, x.restarts, x.waitingReason, x.lastTerminatedReason, x.lastExitCode ?? "", x.oomKilled ? "yes" : "no", x.lastFinishedAt])),
            }),
          ),
          buildTable(["Namespace", "Pod / Container", "Restarts", "Root Cause / Exit Code", "Last Crash", "Inspect"], rItems.slice(0, 25).map((x) => {
            const pRef = { namespace: x.namespace, name: x.pod, containers: [x.container] };
            const pillCls = (x.oomKilled || x.crashLoop) ? "pill-err" : "pill-warn";
            const cause = x.waitingReason || x.lastTerminatedReason || "Restarted";
            return [
              el("span", { class: "pill pill-muted mono", text: x.namespace }),
              el("div", null, cellMono(x.pod, true), el("div", { class: "mono card-sub", text: x.container })),
              el("span", { class: `pill ${pillCls} mono`, text: String(x.restarts) }),
              el("span", { class: `pill ${pillCls} mono`, text: x.lastExitCode != null ? `${cause} (exit ${x.lastExitCode})` : cause }),
              formatDate(x.lastFinishedAt),
              el("div", { class: "page-actions" },
                el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal(pRef) }),
                el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => openLivePodDetailModal(pRef) }),
              ),
            ];
          })),
        ));
      }
      const deps = workloads.deployments || [];
      const stss = workloads.statefulSets || [];
      const dss = workloads.daemonSets || [];
      const pods = workloads.pods || [];
      const nsSet = Array.from(new Set([...deps.map((d) => d.namespace), ...stss.map((s) => s.namespace), ...dss.map((d) => d.namespace), ...pods.map((p) => p.namespace)])).sort();
      const nsSel = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All namespaces" }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const qIn = el("input", { type: "search", placeholder: "Filter workloads & pods…", style: "max-width:240px" });
      const podSortSel = el("select", { style: "max-width:165px" },
        el("option", { value: "name", text: "Sort: Namespace/Name" }),
        el("option", { value: "ram", text: "Sort: Highest RAM" }),
        el("option", { value: "cpu", text: "Sort: Highest CPU" }),
        el("option", { value: "restarts", text: "Sort: Most Restarts" }),
      );
      const depSlot = el("div");
      const stsSlot = el("div");
      const podSlot = el("div");

      function paintWorkloads() {
        const ns = nsSel.value;
        const q = qIn.value.trim().toLowerCase();
        const fDeps = deps.filter((d) => (!ns || d.namespace === ns) && (!q || `${d.namespace}/${d.name} ${(d.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fSts = stss.filter((s) => (!ns || s.namespace === ns) && (!q || `${s.namespace}/${s.name} ${(s.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fDs = dss.filter((d) => (!ns || d.namespace === ns) && (!q || `${d.namespace}/${d.name} ${(d.images || []).join(" ")}`.toLowerCase().includes(q)));
        const fPods = pods.filter((p) => (!ns || p.namespace === ns) && (!q || `${p.namespace}/${p.name} ${p.phase}`.toLowerCase().includes(q)));
        const sortBy = podSortSel.value;
        if (sortBy === "ram") fPods.sort((a, b) => (b.memoryMiB ?? -1) - (a.memoryMiB ?? -1));
        else if (sortBy === "cpu") fPods.sort((a, b) => (b.cpuMillicores ?? -1) - (a.cpuMillicores ?? -1));
        else if (sortBy === "restarts") fPods.sort((a, b) => (b.restarts || 0) - (a.restarts || 0));

        depSlot.textContent = "";
        depSlot.appendChild(buildTable(["Namespace", "Deployment", "Replicas", "Image", "Live Actions"], fDeps.map((d) => {
          const isSleeping = d.replicas === 0;
          const repPill = el("span", {
            class: `pill ${isSleeping ? "pill-muted" : (d.readyReplicas >= d.replicas ? "pill-ok" : "pill-warn")}`,
            text: isSleeping ? "0/0 (sleeping)" : `${d.readyReplicas}/${d.replicas}`,
          });
          const shortImg = (d.images && d.images[0] ? d.images[0].split("@")[0].split("/").slice(-2).join("/") : "—");
          const actions = el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(d.namespace, "deployment", d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(d.namespace, d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "All Logs", onclick: () => openLiveDeploymentLogsModal(d.namespace, d.name) }),
            el("button", { class: "btn btn-sm", type: "button", text: "Errors", onclick: () => openLiveDeploymentErrorsModal(d.namespace, d.name) }),
          );
          if (d.canRestart) {
            actions.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Restart",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/restart`, {});
                  toast(`Triggered live rollout restart on ${d.namespace}/${d.name}`, "ok");
                  openLiveRolloutWatchModal(d.namespace, d.name);
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (d.canSleep) {
            actions.appendChild(el("button", {
              class: `btn btn-sm ${isSleeping ? "btn-primary" : ""}`,
              type: "button",
              text: isSleeping ? "Wake (1)" : "Sleep (0)",
              onclick: async () => {
                const targetRep = isSleeping ? 1 : 0;
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/scale`, { replicas: targetRep });
                  toast(`Scaled ${d.namespace}/${d.name} to ${targetRep} replica(s)`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
            actions.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Scale…",
              onclick: () => {
                const repIn = el("input", { type: "number", min: "0", max: "5", value: String(d.replicas || 1) });
                openModal(`Scale Non-Prod Deployment — ${d.namespace}/${d.name}`, el("div", null,
                  el("div", { class: "callout info", style: "margin-bottom:10px", text: `Live horizontal scaling for ${d.namespace}/${d.name} (0..5 replicas). Production & infra namespaces remain protected.` }),
                  el("div", { class: "field" }, el("label", { text: "Target Replicas (0 = sleep, 1..5 = active)" }), repIn),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: "Apply Scale",
                    onclick: async () => {
                      try {
                        const targetRep = Math.max(0, Math.min(5, Number(repIn.value)));
                        await apiRequest("POST", `/live/workloads/${encodeURIComponent(d.namespace)}/${encodeURIComponent(d.name)}/scale`, { replicas: targetRep });
                        closeModal();
                        toast(`Scaled ${d.namespace}/${d.name} to ${targetRep} replica(s)`, "ok");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }));
          } else if (!d.canRestart) {
            actions.appendChild(el("span", { class: "pill pill-muted", text: "Protected (read-only)" }));
          }
          return [d.namespace, el("strong", { text: d.name }), repPill, cellMono(shortImg), actions];
        })));

        stsSlot.textContent = "";
        const combined = [
          ...fSts.map((s) => ({ kind: "StatefulSet", ns: s.namespace, name: s.name, ready: s.readyReplicas, total: s.replicas, img: (s.images && s.images[0]) || "" })),
          ...fDs.map((d) => ({ kind: "DaemonSet", ns: d.namespace, name: d.name, ready: d.ready, total: d.desired, img: (d.images && d.images[0]) || "" })),
        ];
        stsSlot.appendChild(combined.length ? buildTable(["Namespace", "Kind", "Name", "Ready", "Image", "Action"], combined.map((w) => [
          w.ns,
          cellPill(w.kind),
          el("strong", { text: w.name }),
          el("span", { class: `pill ${w.ready >= w.total && w.total > 0 ? "pill-ok" : "pill-warn"}`, text: `${w.ready}/${w.total}` }),
          cellMono(w.img ? w.img.split("@")[0].split("/").slice(-2).join("/") : "—"),
          el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(w.ns, w.kind.toLowerCase(), w.name) }),
        ])) : el("div", { class: "card-sub", text: "No matching StatefulSets or DaemonSets." }));

        podSlot.textContent = "";
        podSlot.appendChild(buildTable(["Namespace", "Pod", "Status", "Restarts", "Live CPU / RAM", "Logs / Exec"], fPods.map((p) => {
          const isMutablePod = ["apps", "apps-int", "apps-uat", "corp"].includes(p.namespace);
          const btns = el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLivePodDetailModal(p) }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Live Logs", onclick: () => openLivePodLogsModal(p) }),
          );
          if (isMutablePod) {
            btns.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Audited Exec",
              onclick: () => openLivePodExecModal(p),
            }));
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Recreate",
              onclick: () => {
                openModal(`Recreate Controller-Owned Pod — ${p.namespace}/${p.name}`, el("div", null,
                  el("div", { class: "callout warn", text: `Deletes pod ${p.namespace}/${p.name} so its owning ReplicaSet/StatefulSet immediately schedules a fresh replacement. Refused on standalone pods and protected infra namespaces.` }),
                ), [
                  el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
                  el("button", {
                    class: "btn btn-danger",
                    type: "button",
                    text: "Delete & Recreate Pod",
                    onclick: async () => {
                      try {
                        const r = await apiRequest("DELETE", `/v1/live/pods/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.name)}`);
                        closeModal();
                        toast(`Deleted ${r.namespace}/${r.pod} (controller ${r.ownerKind}/${r.ownerName} recreating)`, "warn");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                ]);
              },
            }));
          }
          const usageTxt = (p.cpuMillicores != null || p.memoryMiB != null)
            ? `${p.cpuMillicores != null ? `${p.cpuMillicores}m` : "—"} · ${p.memoryMiB != null ? `${p.memoryMiB} MiB` : "—"}`
            : ((p.containers || []).join(", ") || "—");
          const usageHot = (p.memoryMiB != null && p.memoryMiB >= 1536) || (p.cpuMillicores != null && p.cpuMillicores >= 1000);
          return [
            p.namespace,
            cellMono(p.name),
            el("span", { class: `pill ${p.ready ? "pill-ok" : (p.phase === "Succeeded" ? "pill-info" : "pill-warn")}`, text: p.ready ? "Ready" : p.phase }),
            el("span", { class: `pill ${p.restarts > 3 ? "pill-warn" : "pill-muted"}`, text: String(p.restarts) }),
            el("span", { class: `mono ${usageHot ? "pill pill-warn" : ""}`, text: usageTxt }),
            btns,
          ];
        })));
      }

      nsSel.addEventListener("change", paintWorkloads);
      qIn.addEventListener("input", paintWorkloads);
      podSortSel.addEventListener("change", paintWorkloads);
      paintWorkloads();

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Deployments (${deps.length})` }),
            el("div", { class: "card-sub", text: "Restart triggers a real rolling restart; Sleep/Wake scales non-prod (apps-int, apps-uat) Deployments live while prod & infra remain protected." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "24h Crash Rate",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Querying live 1h and 24h container restart velocity from Prometheus…" });
                openModal("Live 1h / 24h Active Container Crash-Rate Detector", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/crash-rate");
                  const sm = res.summary || {};
                  const rows = res.containers || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Crashing Now (1h)", String(sm.activeCrashing1h || 0), `${sm.restarted24h || 0} restarted in 24h`),
                    kpiCard("Total Restarts (24h)", String(sm.totalRestarts24h || 0), "Active container churn"),
                  ));
                  cSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "1h Restarts", "24h Restarts", "Severity"], rows.map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    cellMono(x.container),
                    String(x.restarts1h),
                    String(x.restarts24h),
                    el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-info")}`, text: x.severity }),
                  ])) : el("div", { class: "callout ok", text: "Zero container restarts recorded across the cluster in the past 24 hours." }));
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "CPU Limit Risk",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Comparing live 15m container CPU usage against configured CPU limits…" });
                openModal("Live Container CPU Limit & Throttling Risk Audit", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/cpu-limits");
                  const sm = res.summary || {};
                  const rows = res.containers || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Throttling Risk (>=75%)", String(sm.throttlingRiskCount || 0), `${sm.containersEvaluated || 0} containers`),
                    kpiCard("Peak Limit % / Over-Req", `${sm.maxLimitPct ?? 0}%`, `${sm.overRequestedCount || 0} over-requested`),
                  ));
                  cSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Used / Req / Lim", "Limit %", "Status"], rows.slice(0, 45).map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    cellMono(x.container),
                    `${x.usedCores} / ${x.reqCores} / ${x.limCores}`,
                    x.limitPct != null ? `${x.limitPct}%` : "—",
                    el("span", { class: `pill ${x.status === "throttling-risk" ? "pill-err" : (x.status === "over-requested" ? "pill-warn" : "pill-ok")}`, text: x.status }),
                  ])));
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Memory Leak Radar",
              onclick: async () => {
                const mSlot = el("div", { class: "card-sub", text: "Analyzing 6h container memory working-set growth slopes…" });
                openModal("Live 6h Container Memory Leak & OOM Slope Radar", mSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/memory-leaks");
                  const sm = res.summary || {};
                  const rows = res.suspects || [];
                  mSlot.textContent = "";
                  mSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Growing Containers (>2 MiB/h)", String(sm.suspectsCount || 0), `${sm.criticalCount || 0} critical · ${sm.warningCount || 0} warning`),
                    kpiCard("Steepest Slope", `+${sm.maxSlopeMiBPerHour ?? 0} MiB/h`, "6h linear derivative"),
                  ));
                  mSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "Slope (MiB/h)", "Current / Limit", "Est. OOM", "Severity"], rows.map((x) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                    cellMono(x.container),
                    el("strong", { class: "mono", text: `+${x.slopeMiBPerHour}` }),
                    `${x.currentMiB} / ${x.limitMiB ?? "∞"} MiB`,
                    x.estHoursToOom != null ? `${x.estHoursToOom}h` : "—",
                    el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : (x.severity === "warning" ? "pill-warn" : "pill-info")}`, text: x.severity }),
                  ])) : el("div", { class: "callout ok", text: "Zero containers exhibiting steady >2 MiB/h memory growth over the past 6 hours." }));
                } catch (e) {
                  mSlot.textContent = "";
                  mSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cold-Start Boot Times",
              onclick: async () => {
                const bSlot = el("div", { class: "card-sub", text: "Profiling PodScheduled -> Ready boot durations across running pods…" });
                openModal("Live Pod Cold-Start & Startup Duration Profiler", bSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/boot-times");
                  const sm = res.summary || {};
                  const podsB = res.slowestPods || [];
                  bSlot.textContent = "";
                  bSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Avg / P95 Boot", `${sm.avgBootSeconds ?? 0}s / ${sm.p95BootSeconds ?? 0}s`, `${sm.podsMeasured || 0} pods measured`),
                    kpiCard("Slowest / >60s", `${sm.maxBootSeconds ?? 0}s`, `${sm.slowOver60s || 0} pod(s) >60s`),
                  ));
                  bSlot.appendChild(buildTable(["Namespace", "Pod", "Boot Duration", "Speed"], podsB.map((p) => [
                    el("span", { class: "pill pill-muted mono", text: p.namespace }),
                    el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
                    el("span", { class: "mono", text: `${p.bootSeconds}s` }),
                    el("span", { class: `pill ${p.status === "fast" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])));
                } catch (e) {
                  bSlot.textContent = "";
                  bSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Limits & OOM-Bomb Audit",
              onclick: async () => {
                const lSlot = el("div", { class: "card-sub", text: "Auditing running containers for missing CPU/Memory limits and extreme burst ratios…" });
                openModal("Live Container Resource Limits & OOM-Bomb Audit", lSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/limits-audit");
                  lSlot.textContent = "";
                  const smL = res.summary || {};
                  const fRows = res.findings || [];
                  lSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Governance Score", `${smL.governanceScore ?? 100} / 100`, `${smL.fullyGoverned || 0} / ${smL.containersAudited || 0} clean`),
                    kpiCard("Unbounded Memory", String(smL.unboundedMemLimit || 0), "OOM-bomb risk"),
                    kpiCard("Missing CPU / RAM Req", `${smL.missingCpuRequest || 0} / ${smL.missingMemRequest || 0}`, `${smL.extremeBurstRatios || 0} extreme burst`),
                  ));
                  if (fRows.length) {
                    lSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-limits-audit.csv", ["Namespace", "Pod", "Container", "Severity", "CpuReq", "CpuLim", "MemReqMiB", "MemLimMiB", "Gaps"], fRows.map((x) => [x.namespace, x.pod, x.container, x.severity, x.cpuRequestCores, x.cpuLimitCores, x.memRequestMiB, x.memLimitMiB, (x.gaps || []).join(";")])),
                      }),
                    ));
                    lSlot.appendChild(buildTable(["Namespace / Pod", "Container", "CPU Req/Lim", "RAM Req/Lim", "Gaps"], fRows.slice(0, 60).map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${x.namespace}/${x.pod}` }),
                      cellMono(x.container),
                      el("span", { class: "mono", style: "font-size:12px", text: `${x.cpuRequestCores} / ${x.cpuLimitCores}` }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${x.memRequestMiB} / ${x.memLimitMiB} MiB` }),
                      el("span", { class: `pill ${x.severity === "critical" ? "pill-err" : "pill-warn"}`, text: (x.gaps || []).join(", ") }),
                    ])));
                  } else {
                    lSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — Every running container defines bounded CPU/Memory requests and limits." }));
                  }
                } catch (e) {
                  lSlot.textContent = "";
                  lSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rollout Health",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Auditing Deployment, StatefulSet, and DaemonSet rollout health across readable namespaces…" });
                openModal("Live Fleet Rollout Health & Stall Detector", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/rollouts-audit");
                  rSlot.textContent = "";
                  const smR = res.summary || {};
                  const rows = res.workloads || [];
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Fleet Ready", `${smR.readyPct ?? 100}%`, `${smR.healthy || 0} / ${smR.workloadsTotal || 0} healthy`),
                    kpiCard("Stalled / Progressing", `${smR.stalled || 0} / ${smR.progressing || 0}`, `${smR.scaledToZero || 0} scaled-to-zero`),
                  ));
                  rSlot.appendChild(buildTable(["Workload", "Desired / Updated / Ready", "Generation", "State", "Detail"], rows.slice(0, 60).map((w) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: `${w.namespace}/${w.name}` }), el("div", { class: "card-sub", text: w.kind })),
                    el("span", { class: "mono", text: `${w.desired} / ${w.updated} / ${w.ready}` }),
                    el("span", { class: "mono", text: `obs ${w.observedGeneration} / gen ${w.generation}` }),
                    el("span", { class: `pill ${w.state === "healthy" ? "pill-ok" : (w.state === "scaled-to-zero" ? "pill-muted" : (w.state === "progressing" ? "pill-warn" : "pill-err"))}`, text: w.state }),
                    w.reason || "—",
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Probe & Zero-Downtime Audit",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Auditing readiness/liveness/startup probes, preStop hooks, and single-replica production workloads…" });
                openModal("Live Workload Probe & Zero-Downtime Reliability Audit", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/probes-audit");
                  pSlot.textContent = "";
                  if (!res || !res.available) {
                    pSlot.appendChild(el("div", { class: "callout warn", text: "Probe audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.workloads || [];
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Avg Reliability Score", `${sm.avgReliabilityScore ?? 0} / 100`, `${sm.workloadsAudited || 0} workloads`),
                    kpiCard("Full Probe Coverage", `${sm.fullyProbeCovered || 0} / ${sm.workloadsAudited || 0}`, `Readiness + Liveness`),
                    kpiCard("Missing Readiness / Liveness", `${sm.missingReadiness || 0} / ${sm.missingLiveness || 0}`, `${sm.singleReplicaProd || 0} single-replica prod`),
                  ));
                  pSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-probes-audit.csv", ["Namespace", "Kind", "Name", "Replicas", "Readiness", "Liveness", "PreStop", "Score", "Gaps"], rows.map((w) => [w.namespace, w.kind, w.name, w.replicas, w.hasReadiness ? "yes" : "no", w.hasLiveness ? "yes" : "no", w.hasPreStop ? "yes" : "no", w.reliabilityScore, (w.gaps || []).join("; ")])),
                    }),
                  ));
                  pSlot.appendChild(buildTable(["Workload", "Score", "Readiness", "Liveness", "preStop", "Gaps"], rows.slice(0, 60).map((w) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: `${w.namespace}/${w.name}` }), el("div", { class: "card-sub", text: `${w.kind} · replicas=${w.replicas}` })),
                    el("span", { class: `pill ${w.reliabilityScore >= 85 ? "pill-ok" : (w.reliabilityScore >= 60 ? "pill-warn" : "pill-err")} mono`, text: String(w.reliabilityScore) }),
                    el("span", { class: `pill ${w.hasReadiness ? "pill-ok" : "pill-err"}`, text: w.hasReadiness ? "Yes" : "No" }),
                    el("span", { class: `pill ${w.hasLiveness ? "pill-ok" : "pill-warn"}`, text: w.hasLiveness ? "Yes" : "No" }),
                    el("span", { class: `pill ${w.hasPreStop ? "pill-ok" : "pill-muted"}`, text: w.hasPreStop ? "Yes" : "No" }),
                    el("span", { style: "font-size:11.5px;color:var(--muted)", text: (w.gaps || []).join(", ") || "Clean" }),
                  ])));
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            nsSel,
            qIn,
          ),
        ),
        depSlot,
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live StatefulSets & DaemonSets (${stss.length} StatefulSets · ${dss.length} DaemonSets)` }),
        ),
        stsSlot,
      ));
      const hotSlot = el("div");
      slot.appendChild(hotSlot);
      apiGet("/v1/live/workloads/hotspots").then((hs) => {
        if (!hs || !hs.available) return;
        const tm = hs.topMemory || [];
        const tc = hs.topCpu || [];
        hotSlot.appendChild(el("details", { class: "card" },
          el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Top CPU & RAM Pod Hotspots (Prometheus cAdvisor)` }),
              el("div", { class: "card-sub", text: tm.length ? `Top RAM: ${tm[0].namespace}/${tm[0].pod} (${tm[0].memoryMiB} MiB) · Top CPU: ${tc[0] ? `${tc[0].namespace}/${tc[0].pod} (${tc[0].cpuMillicores} m)` : "—"}` : "Live container metrics" }),
            ),
            cellPill("Expand Top 15"),
          ),
          el("div", { class: "grid-2" },
            el("div", null,
              el("div", { class: "card-sub", style: "margin-bottom:6px;font-weight:600", text: "Top Memory Working Set (MiB)" }),
              buildTable(["Namespace", "Pod", "RAM"], tm.slice(0, 10).map((r) => [r.namespace, cellMono(r.pod), `${r.memoryMiB} MiB`])),
            ),
            el("div", null,
              el("div", { class: "card-sub", style: "margin-bottom:6px;font-weight:600", text: "Top 5m CPU Usage (millicores)" }),
              buildTable(["Namespace", "Pod", "CPU"], tc.slice(0, 10).map((r) => [r.namespace, cellMono(r.pod), `${r.cpuMillicores} m`])),
            ),
          ),
        ));
      }).catch(() => {});

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live Running Pods & Log Streaming (${pods.length})` }),
          el("div", { class: "page-actions" },
            podSortSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-pods.csv", ["Namespace", "Pod", "Phase", "Ready", "Restarts", "CpuMillicores", "MemoryMiB", "Containers"], pods.map((p) => [p.namespace, p.name, p.phase, p.ready, p.restarts, p.cpuMillicores ?? "", p.memoryMiB ?? "", (p.containers || []).join(";")])),
            }),
          ),
        ),
        podSlot,
      ));
      return;
    }

    if (state.liveTab === "cronjobs") {
      const [cjRes, cjHealth] = await Promise.all([
        apiGet("/v1/live/cronjobs").catch(() => ({ available: false, cronJobs: [] })),
        apiGet("/v1/live/cronjobs/health").catch(() => ({ available: false, summary: {}, items: [] })),
      ]);
      const cjs = cjRes.cronJobs || [];
      const cjActive = cjs.filter((c) => !c.suspend).length;
      const cjFailed = cjs.filter((c) => c.lastJob && c.lastJob.status === "Failed").length;
      const chs = (cjHealth && cjHealth.summary) || {};
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("CronJobs Total", String(cjs.length), `${cjActive} active · ${cjs.length - cjActive} suspended`),
        kpiCard("SLA Healthy", String(chs.healthy ?? (cjActive - cjFailed)), `${chs.stale || 0} stale (>8d) · ${chs.neverRan || 0} never ran`),
        kpiCard("Failed Last Runs", String(cjFailed), cjFailed === 0 ? "All scheduled jobs healthy" : "Inspect failed Job logs below"),
        kpiCard("Recent Executions", String((cjRes.recentJobs || []).length), `${chs.activeRunning || 0} running now`),
      ));
      const badCjs = (cjHealth && cjHealth.items || []).filter((x) => x.slaStatus === "failed" || x.slaStatus === "stale");
      if (badCjs.length) {
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `CronJob SLA Attention: ${badCjs.map((x) => `${x.namespace}/${x.name} (${x.slaStatus})`).slice(0, 6).join(", ")}` }));
      }
      const cjNsSet = Array.from(new Set(cjs.map((c) => c.namespace).filter(Boolean))).sort();
      const cjNsSel = el("select", { style: "max-width:165px" },
        el("option", { value: "", text: `All namespaces (${cjs.length})` }),
        ...cjNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const cjSearch = el("input", { type: "search", placeholder: "Search CronJobs…", style: "max-width:200px" });
      const cjTblSlot = el("div");
      function paintCronJobs() {
        const nf = cjNsSel.value;
        const q = cjSearch.value.trim().toLowerCase();
        const vis = cjs.filter((cj) => (!nf || cj.namespace === nf) && (!q || `${cj.namespace} ${cj.name} ${cj.schedule}`.toLowerCase().includes(q)));
        cjTblSlot.textContent = "";
        cjTblSlot.appendChild(vis.length ? buildTable(["Namespace", "CronJob", "Schedule", "State", "Last Run", "Action"], vis.map((cj) => {
          const lj = cj.lastJob || {};
          const stText = lj.status || (cj.lastSuccessfulTime ? "Complete" : "Never");
          const stClass = stText === "Complete" ? "pill-ok" : (stText === "Active" ? "pill-info" : (stText === "Failed" ? "pill-err" : "pill-muted"));
          return [
            cj.namespace,
            cellMono(cj.name, true),
            el("code", { class: "mono", text: cj.schedule }),
            el("span", { class: `pill ${cj.suspend ? "pill-warn" : "pill-ok"}`, text: cj.suspend ? "Suspended" : "Active" }),
            el("div", null,
              el("span", { class: `pill ${stClass}`, text: stText }),
              cj.lastScheduleTime ? el("span", { class: "card-sub", style: "margin-left:6px", text: formatDate(cj.lastScheduleTime) }) : null,
            ),
            cj.canTrigger ? el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Run Now",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/cronjobs/${encodeURIComponent(cj.namespace)}/${encodeURIComponent(cj.name)}/trigger`, {});
                  toast(`Triggered live Job ${r.namespace}/${r.jobName}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }) : el("span", { class: "pill pill-muted", text: "Read-only" }),
          ];
        })) : el("div", { class: "card-sub", text: "No CronJobs match the current filter." }));
      }
      cjNsSel.addEventListener("change", paintCronJobs);
      cjSearch.addEventListener("input", paintCronJobs);
      paintCronJobs();
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes CronJobs (${cjs.length})` }),
            el("div", { class: "card-sub", text: "Inspect schedules, last Job outcome, and trigger an audited one-off run verbatim from the GitOps-managed CronJob template." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Schedule & Overlap Audit",
              onclick: async () => {
                const sSlot = el("div", { class: "card-sub", text: "Auditing CronJob schedules for overlapping triggers and concurrency policies…" });
                openModal("Live CronJob Schedule Collision & Concurrency Audit", sSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cronjobs/schedule");
                  const sm = res.summary || {};
                  const ovs = res.overlaps || [];
                  const rows = res.cronJobs || [];
                  sSlot.textContent = "";
                  sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active CronJobs", `${sm.activeCount || 0} / ${sm.cronJobsTotal || 0}`, `${sm.allowConcurrencyActive || 0} Allow concurrency`),
                    kpiCard("Overlapping Schedules", String(sm.overlappingSchedules || 0), "Identical cron expressions"),
                  ));
                  if (ovs.length) {
                    sSlot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Detected ${ovs.length} shared cron schedule(s): ${ovs.map((o) => `${o.schedule} (${o.count} jobs)`).join("; ")}` }));
                  }
                  sSlot.appendChild(buildTable(["Namespace / CronJob", "Schedule", "Concurrency", "History (OK/Fail)", "State"], rows.map((c) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.name}` }),
                    el("code", { class: "mono", text: c.schedule }),
                    el("span", { class: `pill ${c.concurrencyPolicy === "Forbid" ? "pill-ok" : "pill-muted"}`, text: c.concurrencyPolicy }),
                    `${c.successfulJobsHistoryLimit} / ${c.failedJobsHistoryLimit}`,
                    el("span", { class: `pill ${c.suspend ? "pill-warn" : "pill-ok"}`, text: c.suspend ? "Suspended" : "Active" }),
                  ])));
                } catch (e) {
                  sSlot.textContent = "";
                  sSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            cjNsSel,
            cjSearch,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-cronjobs.csv", ["Namespace", "Name", "Schedule", "Suspended", "LastSchedule", "LastStatus"], cjs.map((c) => [c.namespace, c.name, c.schedule, c.suspend ? "yes" : "no", c.lastScheduleTime || "", (c.lastJob && c.lastJob.status) || ""])),
            }),
          ),
        ),
        cjTblSlot,
      ));
      const rJobs = cjRes.recentJobs || [];
      if (rJobs.length) {
        const allPods = workloads.pods || [];
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Recent Kubernetes Job Executions (${rJobs.length})` }),
              el("div", { class: "card-sub", text: "Newest batch/v1 Jobs across readable namespaces with 1-click log inspection for retained Job pods." }),
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-jobs.csv", ["Namespace", "Job", "CronJob", "Status", "StartTime", "CompletionTime"], rJobs.map((j) => [j.namespace, j.name, j.cronJob, j.status, j.startTime, j.completionTime])),
            }),
          ),
          buildTable(["Namespace", "Job", "CronJob", "Status", "Started", "Completed", "Logs"], rJobs.slice(0, 30).map((j) => {
            const stCls = j.status === "Complete" ? "pill-ok" : (j.status === "Active" ? "pill-info" : (j.status === "Failed" ? "pill-err" : "pill-muted"));
            const jobPod = allPods.find((p) => p.namespace === j.namespace && p.name.startsWith(`${j.name}-`));
            return [
              j.namespace,
              cellMono(j.name, true),
              cellMono(j.cronJob || "standalone"),
              el("span", { class: `pill ${stCls}`, text: j.status }),
              formatDate(j.startTime),
              formatDate(j.completionTime),
              jobPod
                ? el("button", { class: "btn btn-sm", type: "button", text: "View Logs", onclick: () => openLivePodLogsModal(jobPod) })
                : el("span", { class: "card-sub", text: "TTL cleaned" }),
            ];
          })),
        ));
      }
      return;
    }

    if (state.liveTab === "routing") {
      const [rt, npRes, probeRes, certInv, trfRes] = await Promise.all([
        apiGet("/v1/live/routing").catch(() => ({ available: false, ingresses: [], certificates: [] })),
        apiGet("/v1/live/networkpolicies").catch(() => ({ available: false, namespaceSummary: [], policies: [] })),
        apiGet("/v1/live/probes").catch(() => ({ available: false, summary: {}, availabilityProbes: [], pageProbes: [], signinProbes: [] })),
        apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {}, httpsEndpoints: [], traefikCerts: [], k3sCerts: [] })),
        apiGet("/v1/live/routing/traffic?window=1h").catch(() => ({ available: false, summary: {}, services: [] })),
      ]);
      if (trfRes && trfRes.available) {
        const trfSlot = el("div", { class: "card", style: "margin-bottom:14px" });
        slot.appendChild(trfSlot);
        function paintTrafficCard(data) {
          const ts = (data && data.summary) || {};
          const svcs = (data && data.services) || [];
          const wSel = el("div", { class: "filter-pills" },
            ...["1h", "6h", "24h"].map((wopt) => el("button", {
              class: `filter-pill${(data.window || "1h") === wopt ? " active" : ""}`,
              type: "button",
              text: wopt,
              onclick: async () => {
                const next = await apiGet(`/v1/live/routing/traffic?window=${encodeURIComponent(wopt)}`).catch(() => null);
                if (next && next.available) paintTrafficCard(next);
              },
            })),
          );
          trfSlot.textContent = "";
          trfSlot.appendChild(el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Traefik Ingress HTTP Traffic & Error-Rate Analytics (${data.window || "1h"})` }),
              el("div", { class: "card-sub", text: `${ts.servicesObserved || 0} active backend services · live 5m RPS, HTTP status breakdown (2xx/3xx/4xx/5xx), and P95 latency ms.` }),
            ),
            el("div", { class: "page-actions" },
              wSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "24h Edge SLI",
                onclick: async () => {
                  const sSlot = el("div", { class: "card-sub", text: "Computing 24h Edge HTTP Availability SLI across all Traefik services…" });
                  openModal("Live 24h Edge HTTP Availability SLI (99.9% Target)", sSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/sli");
                    const sm = res.summary || {};
                    const rows = res.services || [];
                    sSlot.textContent = "";
                    sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Global 24h SLI", `${sm.globalSliPct ?? 100}%`, `${Number(sm.totalRequests24h || 0).toLocaleString()} reqs · ${sm.total5xx24h || 0} 5xx`),
                      kpiCard("Meeting 99.9% Target", `${sm.servicesMeeting999 || 0} / ${sm.servicesObserved || 0}`, "Traefik ingress services"),
                    ));
                    sSlot.appendChild(buildTable(["Traefik Service", "24h Reqs", "4xx", "5xx", "24h SLI %"], rows.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.service }),
                      Number(x.requests24h || 0).toLocaleString(),
                      String(x.errors4xx || 0),
                      String(x.errors5xx || 0),
                      el("span", { class: `pill ${x.meets999 ? "pill-ok" : "pill-warn"} mono`, text: `${x.sliPct}%` }),
                    ])));
                  } catch (e) {
                    sSlot.textContent = "";
                    sSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "TLS Compliance",
                onclick: async () => {
                  const tSlot = el("div", { class: "card-sub", text: "Auditing TLS 1.2/1.3 compliance across all monitored HTTPS endpoints…" });
                  openModal("Live HTTPS TLS 1.2/1.3 Compliance Audit", tSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/security/tls-compliance");
                    const sm = res.summary || {};
                    const rows = res.endpoints || [];
                    tSlot.textContent = "";
                    tSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("TLS Compliance", `${sm.compliancePct ?? 100}%`, `${sm.compliantCount || 0} / ${sm.endpointsTotal || 0} endpoints`),
                      kpiCard("TLS 1.3 / 1.2 / Legacy", `${sm.tls13Count || 0} / ${sm.tls12Count || 0} / ${sm.legacyTlsCount || 0}`, `Min cert: ${sm.minCertDaysRemaining ?? "—"}d`),
                    ));
                    tSlot.appendChild(buildTable(["Endpoint", "TLS Version", "Cert Runway", "Status"], rows.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.endpoint }),
                      el("span", { class: "pill pill-info mono", text: x.tlsVersion }),
                      x.certDaysRemaining != null ? `${x.certDaysRemaining}d` : "—",
                      el("span", { class: `pill ${x.status === "compliant" ? "pill-ok" : "pill-err"}`, text: x.status }),
                    ])));
                  } catch (e) {
                    tSlot.textContent = "";
                    tSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Orphan Routes",
                onclick: () => openRoutingOrphansModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "HTTP 4xx/5xx",
                onclick: () => openRoutingErrorsModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Net Top Talkers",
                onclick: () => openNetTopTalkersModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Service Exposure",
                onclick: () => openServiceExposureModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "DNS Audit",
                onclick: () => openDnsAuditModal(),
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Packet Drops",
                onclick: async () => {
                  const dSlot = el("div", { class: "card-sub", text: "Querying 24h Pod/CNI packet drops, RX/TX errors, and TCP retransmissions…" });
                  openModal("Live 24h Network Packet Drops & TCP Retransmissions", dSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/network/drops");
                    const sm = res.summary || {};
                    const rows = res.pods || [];
                    dSlot.textContent = "";
                    dSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("24h Drops / Errors", `${sm.totalDrops24h || 0} / ${sm.totalErrors24h || 0}`, `${sm.podsWithDropsOrErrors24h || 0} pod(s) affected`),
                      kpiCard("Host TCP Retrans/s", `${sm.hostTcpRetransPerSec ?? 0}/s`, `Status: ${sm.status || "healthy"}`),
                    ));
                    dSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "RX Drops", "TX Drops", "RX Errors", "TX Errors"], rows.map((p) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${p.namespace}/${p.pod}` }),
                      String(p.rxDropped24h), String(p.txDropped24h), String(p.rxErrors24h), String(p.txErrors24h),
                    ])) : el("div", { class: "callout ok", text: "Zero Pod/CNI packet drops or RX/TX interface errors in the last 24 hours." }));
                  } catch (e) {
                    dSlot.textContent = "";
                    dSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "TLS & Host Conflicts",
                onclick: async () => {
                  const tSlot = el("div", { class: "card-sub", text: "Scanning Ingresses for duplicate (host, path) collisions and non-ready cert-manager Certificates…" });
                  openModal("Live Ingress Host Conflict & TLS Certificate Readiness Audit", tSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/tls-audit");
                    const sm = res.summary || {};
                    const confs = res.conflicts || [];
                    const badC = res.notReadyCertificates || [];
                    tSlot.textContent = "";
                    tSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Host/Path Conflicts", String(sm.hostPathConflicts || 0), `${sm.uniqueHostPaths || 0} unique routes`),
                      kpiCard("cert-manager Ready", `${sm.certificatesReady || 0} / ${sm.certificatesTotal || 0}`, `${sm.certificatesNotReady || 0} not ready`),
                    ));
                    if (confs.length) {
                      tSlot.appendChild(buildTable(["Host", "Path", "Conflicting Ingresses"], confs.map((c) => [cellMono(c.host, true), c.path, (c.ingresses || []).join(", ")])));
                    } else if (!badC.length) {
                      tSlot.appendChild(el("div", { class: "callout ok", text: "Zero Ingress (host, path) collisions and all cert-manager Certificates are Ready." }));
                    }
                    if (badC.length) {
                      tSlot.appendChild(buildTable(["Namespace", "Certificate", "Status"], badC.map((c) => [c.namespace, cellMono(c.name, true), cellPill("NotReady", "err")])));
                    }
                  } catch (e) {
                    tSlot.textContent = "";
                    tSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Latency & Error Hotspots",
                onclick: async () => {
                  const sSlot = el("div", { class: "card-sub", text: "Querying Traefik P50/P95/P99 latency histograms and 4xx/5xx error hotspots…" });
                  openModal("Live Traefik Slowest Endpoints & Error Hotspots (1h)", sSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/slow-endpoints?window=1h");
                    sSlot.textContent = "";
                    if (!res || !res.available) {
                      sSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Latency telemetry unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const slow = res.slowest || [];
                    sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Services Observed", String(sm.servicesObserved || 0), `${sm.slowOver500Ms || 0} P95 >=500ms`),
                      kpiCard("1h Errors (5xx / 4xx)", `${sm.total5xx || 0} / ${sm.total4xx || 0}`, "Traefik ingress edge"),
                    ));
                    sSlot.appendChild(slow.length ? buildTable(["Traefik Service", "P50 ms", "P95 ms", "P99 ms", "4xx", "5xx"], slow.map((x) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: x.service }),
                      x.p50Ms != null ? `${x.p50Ms}` : "—",
                      el("span", { class: `pill ${x.p95Ms >= 500 ? "pill-warn" : "pill-ok"} mono`, text: `${x.p95Ms}` }),
                      x.p99Ms != null ? `${x.p99Ms}` : "—",
                      String(x.errors4xx || 0),
                      el("span", { class: `pill ${x.errors5xx > 0 ? "pill-err" : "pill-ok"} mono`, text: String(x.errors5xx || 0) }),
                    ])) : el("div", { class: "callout ok", text: "No Traefik latency histograms observed in the last hour." }));
                  } catch (e) {
                    sSlot.textContent = "";
                    sSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Edge Routing Audit",
                onclick: async () => {
                  const rSlot = el("div", { class: "card-sub", text: "Auditing every Kubernetes Ingress route for TLS, backing Service, and Ready Endpoints…" });
                  openModal("Live Edge Routing & Ingress Posture Audit", rSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/routing/audit");
                    rSlot.textContent = "";
                    if (!res || !res.available) {
                      rSlot.appendChild(el("div", { class: "callout warn", text: "Edge routing audit unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const routes = res.routes || [];
                    rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Edge Posture Score", `${sm.postureScore ?? 100}%`, `${sm.healthyRoutes || 0} / ${sm.routesTotal || 0} healthy`),
                      kpiCard("TLS Enabled", `${sm.tlsEnabledRoutes || 0} / ${sm.routesTotal || 0}`, `${sm.noTlsRoutes || 0} without TLS`),
                      kpiCard("Backend Issues", String((sm.missingServiceRoutes || 0) + (sm.zeroEndpointRoutes || 0)), `${sm.missingServiceRoutes || 0} missing · ${sm.zeroEndpointRoutes || 0} zero-EP`),
                    ));
                    rSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-routing-audit.csv", ["Namespace", "Ingress", "Host", "Path", "Service", "TLS", "ReadyEndpoints", "Status", "Issues"], routes.map((r) => [r.namespace, r.ingress, r.host, r.path, r.service, r.tls ? "yes" : "no", r.readyEndpoints, r.status, (r.issues || []).join(";")])),
                      }),
                    ));
                    rSlot.appendChild(buildTable(["Host / Path", "Namespace / Service", "TLS", "Endpoints", "Status", "Trace"], routes.slice(0, 60).map((r) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${r.host}${r.path}` }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${r.namespace}/${r.service}` }),
                      el("span", { class: `pill ${r.tls ? "pill-ok" : "pill-warn"}`, text: r.tls ? "TLS" : "HTTP" }),
                      el("span", { class: `pill ${r.readyEndpoints > 0 ? "pill-ok" : "pill-err"} mono`, text: String(r.readyEndpoints) }),
                      el("span", { class: `pill ${r.status === "healthy" ? "pill-ok" : (r.status === "warning" ? "pill-warn" : "pill-err")}`, text: r.status }),
                      el("button", { class: "btn btn-sm", type: "button", text: "Trace", onclick: () => openLiveRouteTraceModal(r.namespace, r.host, r.service) }),
                    ])));
                  } catch (e) {
                    rSlot.textContent = "";
                    rSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv(`swirl-traefik-traffic-${data.window || "1h"}.csv`, ["Namespace", "Service", "Port", "RPS5m", "Requests", "2xx", "3xx", "4xx", "5xx", "5xxPct", "P95LatencyMs"], svcs.map((s) => [s.namespace, s.serviceName, s.port, s.rps5m, s.requestsWindow, s.count2xx, s.count3xx, s.count4xx, s.count5xx, s.error5xxPct, s.p95LatencyMs ?? ""])),
              }),
            ),
          ));
          trfSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Ingress Throughput", `${ts.totalRps5m ?? 0} req/s`, `${ts.totalRequestsWindow || 0} requests (${data.window || "1h"})`),
            kpiCard("5xx Server Errors", String(ts.total5xx || 0), `${ts.error5xxPct ?? 0}% error rate`),
            kpiCard("4xx Client Errors", String(ts.total4xx || 0), "Auth / Not-Found / Rate-Limit"),
            kpiCard("Active Backends", String(ts.servicesObserved || 0), "Traefik Kubernetes Services"),
          ));
          trfSlot.appendChild(svcs.length ? buildTable(
            ["Namespace", "Backend Service", "5m RPS", `Requests (${data.window || "1h"})`, "2xx / 3xx", "4xx / 5xx", "P95 Latency", "Trace"],
            svcs.slice(0, 25).map((s) => [
              el("span", { class: "pill pill-muted mono", text: s.namespace || "—" }),
              el("strong", { class: "mono", text: `${s.serviceName}${s.port ? `:${s.port}` : ""}` }),
              el("span", { class: "mono", text: `${s.rps5m}/s` }),
              cellMono(String(s.requestsWindow)),
              el("span", { class: "mono", style: "font-size:12px", text: `${s.count2xx} / ${s.count3xx}` }),
              el("div", { style: "display:flex;gap:4px;align-items:center" },
                el("span", { class: `pill ${s.count4xx > 0 ? "pill-muted" : "pill-ok"} mono`, text: `4xx:${s.count4xx}` }),
                el("span", { class: `pill ${s.count5xx > 0 ? "pill-err" : "pill-ok"} mono`, text: `5xx:${s.count5xx}` }),
              ),
              el("span", { class: `pill ${s.p95LatencyMs != null && s.p95LatencyMs > 500 ? "pill-warn" : "pill-muted"} mono`, text: s.p95LatencyMs != null ? `${s.p95LatencyMs} ms` : "—" }),
              s.namespace && s.serviceName
                ? el("button", { class: "btn btn-sm", type: "button", text: "Trace", onclick: () => openLiveRouteTraceModal(s.namespace, "", s.serviceName) })
                : "—",
            ]),
          ) : el("div", { class: "card-sub", text: "No Traefik ingress traffic recorded in this window." }));
        }
        paintTrafficCard(trfRes);
      }
      const netTelCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(netTelCard);
      apiGet("/v1/live/network/telemetry").then((nt) => {
        if (!nt || !nt.available) return;
        const ns = nt.summary || {};
        const ifs = nt.interfaces || [];
        const nss = nt.namespaces || [];
        netTelCard.style.display = "";
        netTelCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Bare-Metal Network Interfaces, TCP Sockets & Namespace Pod Bandwidth" }),
            el("div", { class: "card-sub", text: `Host NICs: RX ${ns.totalRxMbps ?? 0} Mbps · TX ${ns.totalTxMbps ?? 0} Mbps · TCP Established: ${ns.tcpEstablished || 0} (TIME_WAIT: ${ns.tcpTimeWait || 0}) · Drops (1h): ${ns.totalDrops1h || 0}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-network-bandwidth.csv", ["Namespace", "RxKiBs", "TxKiBs", "TotalKiBs"], nss.map((x) => [x.namespace, x.rxKiBs, x.txKiBs, x.totalKiBs])),
          }),
        ));
        netTelCard.appendChild(el("div", { class: "grid-2" },
          el("div", null,
            el("h4", { style: "margin:0 0 6px", text: "Host Physical NICs (5m avg)" }),
            buildTable(["Interface", "RX Mbps", "TX Mbps", "Drops (1h)"], ifs.map((i) => [
              cellMono(i.device, true),
              `${i.rxMbps}`,
              `${i.txMbps}`,
              el("span", { class: `pill ${i.drops1h > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(i.drops1h) }),
            ])),
          ),
          el("div", null,
            el("h4", { style: "margin:0 0 6px", text: "Pod Bandwidth by Namespace (5m avg)" }),
            buildTable(["Namespace", "RX KiB/s", "TX KiB/s", "Total KiB/s"], nss.slice(0, 10).map((n) => [
              cellMono(n.namespace, true),
              String(n.rxKiBs),
              String(n.txKiBs),
              el("span", { class: "mono", text: `${n.totalKiBs}` }),
            ])),
          ),
        ));
      }).catch(() => {});
      if (probeRes && probeRes.available) {
        const ps = probeRes.summary || {};
        const avs = probeRes.availabilityProbes || [];
        const pgs = probeRes.pageProbes || [];
        const sis = probeRes.signinProbes || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live Synthetic Uptime, Page-Probe & Keycloak SSO Sign-In Monitor" }),
              el("div", { class: "card-sub", text: `Measured continuously by in-cluster Prometheus probes (${formatDate(probeRes.checkedAt)}).` }),
            ),
            el("span", { class: `pill ${ps.availabilityUp === ps.availabilityTotal && ps.signinUnexpectedAccess === 0 ? "pill-ok" : "pill-warn"}`, text: `${ps.availabilityUp || 0}/${ps.availabilityTotal || 0} Endpoints UP` }),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("HTTPS Endpoints", `${ps.availabilityUp || 0} / ${ps.availabilityTotal || 0}`, `Avg latency: ${ps.avgLatencyMs ?? 0} ms`),
            kpiCard("Page Probes", `${ps.pageProbesUp || 0} / ${ps.pageProbesTotal || 0}`, "Rendered HTML / anti-blank"),
            kpiCard("Keycloak SSO Probe", `${ps.signinProbesUp || 0} / ${ps.signinProbesTotal || 0}`, `${ps.signinUnexpectedAccess || 0} unexpected access`),
            kpiCard("CI Runner Queue p90", ps.ciQueueP90Seconds != null ? `${ps.ciQueueP90Seconds}s` : "—", "6h delivery SLI"),
          ),
          sis.length ? el("div", { style: "margin-bottom:10px" }, buildTable(["SSO Sign-In Probe", "Login Result", "Latency", "Unauthorized Refusal"], sis.map((s) => [
            cellMono(s.target, true),
            el("span", { class: `pill ${s.up ? "pill-ok" : "pill-err"}`, text: s.up ? "PASS" : "FAIL" }),
            `${s.durationSeconds}s`,
            el("span", { class: `pill ${s.unexpectedAccess === 0 ? "pill-ok" : "pill-err"}`, text: s.unexpectedAccess === 0 ? "Enforced (0 leaks)" : `${s.unexpectedAccess} leak(s)!` }),
          ]))) : null,
          avs.length ? buildTable(["Endpoint URL", "Status", "HTTP", "Latency", "6h SLO", "Trend"], avs.map((a) => [
            /^https:\/\//.test(a.url)
              ? el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer", class: "mono", text: a.url })
              : cellMono(a.url),
            el("span", { class: `pill ${a.up ? "pill-ok" : "pill-err"}`, text: a.up ? "UP" : "DOWN" }),
            String(a.statusCode || "—"),
            `${a.latencyMs} ms`,
            a.slo6hPct != null ? `${a.slo6hPct}%` : "—",
            el("button", { class: "btn btn-sm", type: "button", text: "24h Trend", onclick: () => openProbeHistoryModal(a.url) }),
          ])) : null,
          pgs.length ? el("details", { style: "margin-top:10px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand all ${pgs.length} live page-probe routes` }),
            el("div", { style: "margin-top:8px" }, buildTable(["Host / Path", "Namespace", "Status", "HTTP", "Latency", "Body"], pgs.map((p) => [
              el("span", { class: "mono", text: `${p.host}${p.path}` }),
              p.namespace || "—",
              el("span", { class: `pill ${p.up ? "pill-ok" : "pill-err"}`, text: p.up ? "OK" : "FAIL" }),
              String(p.statusCode || "—"),
              `${p.latencyMs} ms`,
              `${p.bodyBytes} B`,
            ]))),
          ) : null,
        ));
      }
      const ings = rt.ingresses || [];
      const certs = rt.certificates || [];
      const npSum = npRes.namespaceSummary || [];
      const nps = npRes.policies || [];
      const flatRoutes = [];
      for (const ing of ings) {
        for (const r of (ing.routes || [])) {
          flatRoutes.push({ ns: ing.namespace, name: ing.name, host: r.host, path: r.path, svc: `${r.service}:${r.port}`, tls: r.tls });
        }
      }
      if (npSum.length) {
        async function openNetpolAuditModal() {
          const holder = el("div", { class: "card-sub", text: "Evaluating pod-level Zero-Trust NetworkPolicy selector coverage across all running pods…" });
          let cachedNp = null;
          openModal("Zero-Trust NetworkPolicy Pod Coverage Audit", holder, [
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => {
                if (!cachedNp) return;
                downloadCsv("swirl-netpol-pod-coverage.csv", ["Namespace", "Pods", "IngressProtected", "EgressProtected", "Unprotected", "Policies"], (cachedNp.namespaces || []).map((n) => [n.namespace, n.pods, n.ingressProtected, n.egressProtected, n.unprotected, n.policies]));
              },
            }),
            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
          ]);
          try {
            const npa = await apiGet("/v1/live/networkpolicies/audit");
            cachedNp = npa;
            const sm = npa.summary || {};
            holder.textContent = "";
            holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
              kpiCard("Running Pods", String(sm.totalPods || 0), `${sm.unprotectedPods || 0} unprotected`),
              kpiCard("Ingress Protected", `${sm.ingressCoveragePct ?? 0}%`, `${sm.ingressProtectedPods || 0}/${sm.totalPods || 0} pods`),
              kpiCard("Egress Protected", `${sm.egressCoveragePct ?? 0}%`, `${sm.egressProtectedPods || 0}/${sm.totalPods || 0} pods`),
              kpiCard("Both Directions", String(sm.bothProtectedPods || 0), "Full Zero-Trust"),
            ));
            holder.appendChild(buildTable(["Namespace", "Pods", "Ingress Covered", "Egress Covered", "Unprotected", "Policies"], (npa.namespaces || []).map((n) => [
              cellMono(n.namespace, true),
              String(n.pods),
              el("span", { class: `pill ${n.ingressProtected === n.pods ? "pill-ok" : "pill-warn"} mono`, text: `${n.ingressProtected}/${n.pods}` }),
              el("span", { class: `pill ${n.egressProtected === n.pods ? "pill-ok" : "pill-muted"} mono`, text: `${n.egressProtected}/${n.pods}` }),
              el("span", { class: `pill ${n.unprotected === 0 ? "pill-ok" : "pill-err"} mono`, text: String(n.unprotected) }),
              String(n.policies),
            ])));
            if ((npa.unprotectedPods || []).length) {
              holder.appendChild(el("h4", { style: "margin:12px 0 6px", text: `Unprotected Running Pods (${npa.unprotectedPods.length})` }));
              holder.appendChild(buildTable(["Namespace", "Pod", "Labels"], npa.unprotectedPods.map((p) => [
                cellMono(p.namespace),
                cellMono(p.pod, true),
                el("span", { class: "mono", style: "font-size:11px", text: p.labels || "—" }),
              ])));
            }
          } catch (e) {
            holder.textContent = "";
            holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit NetworkPolicies" }));
          }
        }
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Zero-Trust Network Segmentation (${nps.length} NetworkPolicies across ${npSum.length} namespaces)` }),
              el("div", { class: "card-sub", text: "Verified live from networking.k8s.io/v1 NetworkPolicy objects." }),
            ),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Audit Pod Coverage", onclick: openNetpolAuditModal }),
          ),
          buildTable(["Namespace", "Policies", "Default-Deny Ingress", "Default-Deny Egress"], npSum.map((s) => [
            el("strong", { text: s.namespace }),
            String(s.policyCount),
            el("span", { class: `pill ${s.defaultDenyIngress ? "pill-ok" : "pill-warn"}`, text: s.defaultDenyIngress ? "Enforced" : "Open" }),
            el("span", { class: `pill ${s.defaultDenyEgress ? "pill-ok" : "pill-muted"}`, text: s.defaultDenyEgress ? "Enforced" : "Allow-All" }),
          ])),
        ));
      }
      const tlsGrades = new Map();
      const gradeBtns = [];
      function openTlsGradeDetailModal(host, g) {
        const hdrs = g.headers || [];
        const body = el("div", null,
          el("div", { class: `callout ${g.available ? (g.grade === "A+" || g.grade === "A" ? "ok" : "warn") : "err"}`, style: "margin-bottom:10px", text: g.available ? `Grade ${g.grade} (${g.scorePct ?? 0}%) · HTTP ${g.httpStatus} · ${g.tlsVersion || "TLS"} (${g.tlsCipher || "—"}) · ${g.latencyMs}ms · via ${g.via || "direct"}` : `Probe error: ${g.error || "unreachable"}` }),
          hdrs.length ? buildTable(["Security Header", "Status", "Value"], hdrs.map((h) => [
            cellMono(h.header, true),
            el("span", { class: `pill ${h.present ? "pill-ok" : "pill-warn"}`, text: h.present ? "Present" : "Missing" }),
            el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: h.value || "—" }),
          ])) : null,
        );
        openModal(`Live HTTPS TLS & Security Headers — ${host}`, body, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
      }
      async function runGradeHost(host, path, cellEl) {
        cellEl.textContent = "Checking…";
        try {
          const g = await apiGet(`/v1/live/routing/check?host=${encodeURIComponent(host)}&path=${encodeURIComponent(path || "/")}`);
          tlsGrades.set(`${host}${path || "/"}`, g);
          cellEl.textContent = "";
          if (g && g.available) {
            const cls = (g.grade === "A+" || g.grade === "A") ? "pill-ok" : (g.grade === "B" ? "pill-warn" : "pill-err");
            cellEl.appendChild(el("button", {
              class: `pill ${cls} mono`,
              type: "button",
              style: "cursor:pointer;border:none",
              title: "Click to inspect all 5 HTTP security headers",
              text: `${g.grade} · ${g.tlsVersion || "TLS"} · ${g.latencyMs}ms`,
              onclick: () => openTlsGradeDetailModal(`${host}${path || "/"}`, g),
            }));
          } else {
            cellEl.appendChild(el("button", {
              class: "pill pill-err",
              type: "button",
              style: "cursor:pointer;border:none",
              text: "Err",
              onclick: () => openTlsGradeDetailModal(`${host}${path || "/"}`, g || { available: false, error: "failed" }),
            }));
          }
        } catch (e) {
          cellEl.textContent = "";
          cellEl.appendChild(cellPill("Err", "err"));
        }
      }
      const uniqueHosts = Array.from(new Set(flatRoutes.map((r) => r.host).filter(Boolean)));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Ingress HTTPS Routes (${flatRoutes.length} routes across ${ings.length} Ingresses)` }),
            el("div", { class: "card-sub", text: "Every published host, path, backend service, and TLS termination state directly from live networking.k8s.io/v1." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Audit Service Mesh",
              onclick: async () => {
                const holder = el("div", { class: "card-sub", text: "Auditing all Services, Endpoints, and Ingress backends…" });
                let cachedSa = null;
                openModal("Live Service Mesh & Dead-Backend Audit", holder, [
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export JSON",
                    onclick: () => { if (cachedSa) downloadFile("swirl-service-mesh-audit.json", JSON.stringify(cachedSa, null, 2), "application/json"); },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const sa = await apiGet("/v1/live/services/audit");
                  cachedSa = sa;
                  const sm = sa.summary || {};
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Mesh Health Score", `${sm.meshHealthScorePct ?? 100}%`, `${sm.healthyServices || 0}/${sm.servicesTotal || 0} healthy`),
                    kpiCard("Dead Ingress Backends", String(sm.deadIngressBackends || 0), "Guaranteed 502/503 if >0"),
                    kpiCard("Zero-Ready Services", String(sm.unhealthyServices || 0), `${sm.servicesWithNotReadyPods || 0} with NotReady pods`),
                    kpiCard("Exposed NodePort/LB", String(sm.exposedNodePortOrLb || 0), "External surface audit"),
                  ));
                  if ((sa.deadIngressBackends || []).length) {
                    holder.appendChild(el("h4", { style: "margin:8px 0 6px;color:var(--err)", text: `Dead Ingress Backends (${sa.deadIngressBackends.length})` }));
                    holder.appendChild(buildTable(["Namespace", "Host / Path", "Service", "Reason"], sa.deadIngressBackends.map((d) => [
                      cellMono(d.namespace),
                      el("span", { class: "mono", text: `${d.host}${d.path}` }),
                      cellMono(d.service, true),
                      cellPill(d.reason, "err"),
                    ])));
                  } else {
                    holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:10px", text: "Zero dead Ingress backends! Every published HTTPS route resolves to a healthy Service with ready pods." }));
                  }
                  if ((sa.exposedServices || []).length) {
                    holder.appendChild(el("h4", { style: "margin:10px 0 6px", text: `Exposed NodePort / LoadBalancer Services (${sa.exposedServices.length})` }));
                    holder.appendChild(buildTable(["Namespace", "Service", "Type", "Ports", "Ready"], sa.exposedServices.map((s) => [
                      cellMono(s.namespace),
                      cellMono(s.name, true),
                      cellPill(s.type),
                      el("span", { class: "mono", style: "font-size:11px", text: (s.ports || []).join(", ") }),
                      String(s.readyEndpoints),
                    ])));
                  }
                } catch (e) {
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit services" }));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Grade All (${uniqueHosts.length})`,
              onclick: async () => {
                try {
                  toast(`Grading ${gradeBtns.length} published Ingress route(s) via in-cluster Traefik SNI…`);
                  for (const item of gradeBtns) {
                    await runGradeHost(item.host, item.path, item.cell);
                  }
                  toast(`Graded ${tlsGrades.size} Ingress route(s)`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export TLS Audit CSV",
              onclick: () => downloadCsv(
                "swirl-ingress-tls-grades.csv",
                ["Namespace", "Host", "Path", "Service", "Grade", "TLS", "HTTPStatus", "LatencyMs", "HeadersPresent"],
                flatRoutes.map((r) => {
                  const g = tlsGrades.get(`${r.host}${r.path || "/"}`) || {};
                  return [r.ns, r.host, r.path || "/", r.svc, g.grade || "", g.tlsVersion || "", g.httpStatus || "", g.latencyMs ?? "", g.headersPresent != null ? `${g.headersPresent}/${g.headersTotal}` : ""];
                }),
              ),
            }),
          ),
        ),
        flatRoutes.length ? buildTable(["Namespace", "Host", "Path", "Backend Service", "TLS", "Security Grade", "Trace"], flatRoutes.map((r) => {
          const gradeCell = el("div", null);
          if (r.host) {
            gradeCell.appendChild(el("button", { class: "btn btn-sm", type: "button", text: "Grade TLS", onclick: () => runGradeHost(r.host, r.path || "/", gradeCell) }));
            gradeBtns.push({ host: r.host, path: r.path || "/", cell: gradeCell });
          } else {
            gradeCell.textContent = "—";
          }
          return [
            r.ns,
            r.host ? el("a", { href: `https://${r.host}${r.path || "/"}`, target: "_blank", rel: "noopener noreferrer", class: "mono", text: r.host }) : "—",
            cellMono(r.path || "/"),
            cellMono(r.svc),
            el("span", { class: `pill ${r.tls ? "pill-ok" : "pill-warn"}`, text: r.tls ? "HTTPS/TLS" : "HTTP" }),
            gradeCell,
            el("button", { class: "btn btn-sm", type: "button", text: "Trace Path", onclick: () => openLiveRouteTraceModal(r.ns, r.host, r.svc.split(":")[0]) }),
          ];
        })) : el("div", { class: "card-sub", text: "No Ingress routes found." }),
      ));
      if (certInv && certInv.available) {
        const cs = certInv.summary || {};
        const trCerts = certInv.traefikCerts || [];
        const httpsCerts = certInv.httpsEndpoints || [];
        const k3sCerts = certInv.k3sCerts || [];
        const certPill = (st) => st === "ok" ? "pill-ok" : (st === "warning" ? "pill-warn" : "pill-err");
        const allCerts = [
          ...trCerts.map((c) => ({ cat: "Traefik", target: `${c.cn || "origin"}${c.sans ? ` (${c.sans})` : ""}`, type: "Origin", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
          ...httpsCerts.map((c) => ({ cat: "HTTPS", target: c.url, type: c.tlsVersion || "TLS", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
          ...k3sCerts.map((c) => ({ cat: "K3s PKI", target: `${c.scope}/${c.file}`, type: c.isCa ? "CA" : "Leaf", expiresAt: c.expiresAt, days: Number(c.daysRemaining), status: c.status })),
        ].filter((c) => Number.isFinite(c.days)).sort((a, b) => a.days - b.days);

        function exportCertsIcs() {
          const fmtIcsDate = (iso) => {
            const d = new Date(iso);
            if (Number.isNaN(d.getTime())) return null;
            return d.toISOString().slice(0, 10).replace(/-/g, "");
          };
          const nowStamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
          const byDate = new Map();
          for (const c of allCerts) {
            const ds = fmtIcsDate(c.expiresAt);
            if (!ds) continue;
            const key = `${ds}|${c.cat}`;
            if (!byDate.has(key)) byDate.set(key, { ds, cat: c.cat, items: [] });
            byDate.get(key).items.push(c);
          }
          const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Swirl Cloud Console//TLS PKI Renewal Calendar//EN", "CALSCALE:GREGORIAN"];
          let idx = 0;
          for (const grp of byDate.values()) {
            idx += 1;
            const sample = grp.items.slice(0, 6).map((x) => `${x.target} (${x.type})`).join("; ");
            const more = grp.items.length > 6 ? ` +${grp.items.length - 6} more` : "";
            lines.push(
              "BEGIN:VEVENT",
              `UID:swirl-cert-${grp.ds}-${idx}@swirl-cloud`,
              `DTSTAMP:${nowStamp}`,
              `DTSTART;VALUE=DATE:${grp.ds}`,
              `SUMMARY:[Swirl Cloud] ${grp.items.length} ${grp.cat} cert(s) expire`,
              `DESCRIPTION:${(sample + more).replace(/[\r\n]+/g, " ")}`,
              "BEGIN:VALARM",
              "TRIGGER:-P14D",
              "ACTION:DISPLAY",
              `DESCRIPTION:Renew ${grp.cat} TLS/PKI certificate(s) within 14 days`,
              "END:VALARM",
              "END:VEVENT",
            );
          }
          lines.push("END:VCALENDAR");
          const blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/calendar;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = el("a", { href: url, download: "swirl-cert-renewals.ics" });
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          toast(`Exported ${byDate.size} certificate renewal calendar event(s) (.ics)`);
        }

        const tlWrap = el("div", { style: "margin-bottom:12px" });
        let tlFilter = "all";
        function paintCertTimeline() {
          tlWrap.textContent = "";
          const shown = allCerts.filter((c) => {
            if (tlFilter === "soon") return c.days <= 90;
            if (tlFilter === "all") return true;
            return c.cat === tlFilter;
          });
          tlWrap.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px" },
            el("strong", { style: "font-size:13px", text: `Chronological Renewal Timeline (Nearest-First · ${shown.length} shown)` }),
            el("div", { class: "filter-pills" },
              ...[
                ["all", `All (${allCerts.length})`],
                ["soon", `<=90d (${allCerts.filter((c) => c.days <= 90).length})`],
                ["HTTPS", `HTTPS (${httpsCerts.length})`],
                ["Traefik", `Traefik (${trCerts.length})`],
                ["K3s PKI", `K3s PKI (${k3sCerts.length})`],
              ].map(([fid, flabel]) => el("button", {
                class: `filter-pill${tlFilter === fid ? " active" : ""}`,
                type: "button",
                text: flabel,
                onclick: () => { tlFilter = fid; paintCertTimeline(); },
              })),
            ),
          ));
          if (!shown.length) {
            tlWrap.appendChild(el("div", { class: "card-sub", text: "No certificates match this expiry filter." }));
            return;
          }
          tlWrap.appendChild(buildTable(["Category", "Certificate / Target", "Type", "Expires", "Countdown"], shown.slice(0, 15).map((c) => {
            const pct = Math.max(4, Math.min(100, Math.round((c.days / 365) * 100)));
            const barColor = c.days < 14 ? "var(--err)" : (c.days < 30 ? "var(--warn)" : "var(--ok)");
            return [
              el("span", { class: "pill pill-muted", text: c.cat }),
              el("span", { class: "mono", style: "font-size:12px", text: c.target }),
              el("span", { class: `pill ${c.type === "TLS 1.3" ? "pill-ok" : "pill-muted"}`, text: c.type }),
              formatDate(c.expiresAt),
              el("div", { style: "min-width:130px" },
                el("div", { style: "display:flex;justify-content:space-between;font-size:11px;margin-bottom:2px" },
                  el("strong", { class: "mono", text: `${c.days}d` }),
                  el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
                ),
                el("div", { style: "height:5px;border-radius:3px;background:var(--border);overflow:hidden" },
                  el("div", { style: `height:100%;width:${pct}%;background:${barColor}` }),
                ),
              ),
            ];
          })));
        }
        paintCertTimeline();

        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live TLS & K3s PKI Certificate Inventory & Renewal Timeline (Prometheus)" }),
              el("div", { class: "card-sub", text: `Live TLS expiry and protocol telemetry across Traefik, HTTPS probes, and K3s PKI without reading Kubernetes Secrets (${formatDate(certInv.checkedAt)}).` }),
            ),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export .ics Calendar",
                onclick: exportCertsIcs,
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv(
                  "swirl-live-certificates.csv",
                  ["Category", "Target", "TLS/Type", "ExpiresAt", "DaysRemaining", "Status"],
                  allCerts.map((c) => [c.cat, c.target, c.type, c.expiresAt, c.days, c.status]),
                ),
              }),
              el("span", { class: `pill ${(cs.expiredCount || 0) > 0 ? "pill-err" : ((cs.expiringSoonCount || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: (cs.expiredCount || 0) > 0 ? `${cs.expiredCount} Expired` : ((cs.expiringSoonCount || 0) > 0 ? `${cs.expiringSoonCount} Expiring <=30d` : "All Certs Valid") }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("HTTPS TLS Endpoints", `${cs.tls13Count || 0} / ${cs.httpsTotal || 0} TLS 1.3`, cs.minHttpsDays != null ? `Earliest expiry: ${cs.minHttpsDays}d` : "No probe SSL data"),
            kpiCard("Traefik Origin Certs", String(cs.traefikTotal || 0), cs.minTraefikDays != null ? `Earliest expiry: ${cs.minTraefikDays}d` : "No Traefik cert data"),
            kpiCard("K3s Cluster PKI", String(cs.k3sTotal || 0), cs.minK3sDays != null ? `Earliest expiry: ${cs.minK3sDays}d` : "No K3s PKI data"),
            kpiCard("Expiring <= 30d", String((cs.expiringSoonCount || 0) + (cs.expiredCount || 0)), `${cs.expiredCount || 0} expired`),
          ),
          tlWrap,
          trCerts.length ? el("div", { style: "margin-bottom:10px" }, buildTable(["Traefik Cert CN", "SANs", "Node", "Expires", "Remaining", "Status"], trCerts.map((c) => [
            el("strong", { text: c.cn || "—" }),
            cellMono(c.sans || "—"),
            c.node || "—",
            formatDate(c.expiresAt),
            `${c.daysRemaining}d`,
            el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
          ]))) : null,
          httpsCerts.length ? el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand ${httpsCerts.length} live HTTPS endpoint TLS certificates` }),
            el("div", { style: "margin-top:8px" }, buildTable(["HTTPS Endpoint", "TLS", "Expires", "Remaining", "Status"], httpsCerts.map((c) => [
              cellMono(c.url),
              el("span", { class: `pill ${c.tlsVersion === "TLS 1.3" ? "pill-ok" : "pill-warn"}`, text: c.tlsVersion || "—" }),
              formatDate(c.expiresAt),
              `${c.daysRemaining}d`,
              el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
            ]))),
          ) : null,
          k3sCerts.length ? el("details", { style: "margin-top:8px" },
            el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `Expand ${k3sCerts.length} live K3s cluster PKI certificates` }),
            el("div", { style: "margin-top:8px" }, buildTable(["Scope", "Certificate File", "Type", "Expires", "Remaining", "Status"], k3sCerts.map((c) => [
              c.scope || "—",
              cellMono(c.file),
              c.isCa ? "CA" : "Leaf",
              formatDate(c.expiresAt),
              `${c.daysRemaining}d`,
              el("span", { class: `pill ${certPill(c.status)}`, text: c.status }),
            ]))),
          ) : null,
        ));
      }
      if (certs.length) {
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: `Live cert-manager TLS Certificates (${certs.length})` }),
          ),
          buildTable(["Namespace", "Certificate", "Issuer", "DNS Names", "Status", "Expires"], certs.map((c) => [
            c.namespace,
            cellMono(c.name, true),
            c.issuer || "—",
            cellMono((c.dnsNames || []).join(", ")),
            el("span", { class: `pill ${c.ready ? "pill-ok" : "pill-err"}`, text: c.ready ? "Ready" : (c.reason || "NotReady") }),
            c.notAfter ? formatDate(c.notAfter) : "—",
          ])),
        ));
      }
      if (nps.length) {
        const npSearch = el("input", { type: "search", placeholder: "Filter NetworkPolicy…", style: "max-width:220px" });
        const npSlot = el("div");
        function paintNps() {
          const q = npSearch.value.trim().toLowerCase();
          const rows = nps.filter((p) => !q || `${p.namespace} ${p.name} ${p.selector}`.toLowerCase().includes(q));
          npSlot.textContent = "";
          npSlot.appendChild(buildTable(["Namespace", "NetworkPolicy", "Target Pods", "Types", "Ports"], rows.map((p) => [
            p.namespace,
            cellMono(p.name, true),
            cellMono(p.selector),
            (p.policyTypes || []).join(", "),
            cellMono([...(p.ingressPorts || []), ...(p.egressPorts || [])].slice(0, 6).join(", ") || "deny / any"),
          ])));
        }
        npSearch.addEventListener("input", paintNps);
        paintNps();
        slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px" },
          el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
            el("div", null,
              el("h3", { class: "card-title", text: `All Live Kubernetes NetworkPolicies (${nps.length})` }),
              el("div", { class: "card-sub", text: "Expand to inspect pod selectors, policyTypes, and admitted ports." }),
            ),
            cellPill("Expand Policies"),
          ),
          el("div", { style: "margin:8px 0" }, npSearch),
          npSlot,
        ));
      }

      const svcRes = await apiGet("/v1/live/services").catch(() => ({ available: false, services: [] }));
      if (svcRes && svcRes.available) {
        const svcs = svcRes.services || [];
        const sNsSet = Array.from(new Set(svcs.map((s) => s.namespace))).sort();
        const sNsSel = el("select", { style: "max-width:170px" },
          el("option", { value: "", text: "All namespaces" }),
          ...sNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const sUnhealthy = el("input", { type: "checkbox", checked: false });
        const sSlot = el("div");
        function paintSvcs() {
          const nf = sNsSel.value;
          const uo = sUnhealthy.checked;
          const rows = svcs.filter((s) => (!nf || s.namespace === nf) && (!uo || !s.healthy));
          sSlot.textContent = "";
          sSlot.appendChild(rows.length ? buildTable(["Namespace", "Service", "Type / IP", "Ports", "Ready Endpoints"], rows.map((s) => [
            el("span", { class: "pill pill-muted", text: s.namespace }),
            cellMono(s.name, true),
            el("span", { class: "mono", text: `${s.type} · ${s.clusterIP || "Headless"}` }),
            el("span", { class: "mono", style: "font-size:12px", text: (s.ports || []).slice(0, 4).join(", ") || "—" }),
            el("span", {
              class: `pill ${s.standbyOptional && s.readyEndpoints === 0 ? "pill-muted" : (s.healthy ? "pill-ok" : "pill-err")}`,
              text: !s.hasSelector ? "External / Headless" : (s.standbyOptional && s.readyEndpoints === 0 ? "Standby (0 on single-node)" : `${s.readyEndpoints} ready${s.notReadyEndpoints ? ` · ${s.notReadyEndpoints} not-ready` : ""}`),
            }),
          ])) : el("div", { class: "callout ok", text: "Zero matching unhealthy Services — all Service backends have Ready Endpoints." }));
        }
        sNsSel.addEventListener("change", paintSvcs);
        sUnhealthy.addEventListener("change", paintSvcs);
        paintSvcs();
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Kubernetes Services & Endpoint Health (${svcs.length})` }),
              el("div", { class: "card-sub", text: `${svcRes.unhealthyCount || 0} service(s) with 0 ready backend endpoints across readable namespaces.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, sUnhealthy, "Unhealthy only"),
              sNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-live-services.csv", ["Namespace", "Service", "Type", "ClusterIP", "ReadyEndpoints", "NotReadyEndpoints", "Healthy"], svcs.map((s) => [s.namespace, s.name, s.type, s.clusterIP, s.readyEndpoints, s.notReadyEndpoints, s.healthy])),
              }),
            ),
          ),
          sSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "alerts") {
      const [al, silRes, silAud] = await Promise.all([
        apiGet("/v1/live/alerts").catch(() => ({ available: false, summary: {}, alerts: [], ruleGroups: [] })),
        apiGet("/v1/live/alerts/silences").catch(() => ({ available: false, silences: [] })),
        apiGet("/v1/live/alerts/silences/audit").catch(() => ({ available: false, summary: {}, longLivedSilences: [], suppressedAlerts: [] })),
      ]);
      if (silAud && silAud.available && silAud.summary && ((silAud.summary.longLivedOver7d || 0) > 0 || (silAud.summary.suppressedAlertsCount || 0) > 0)) {
        const sas = silAud.summary;
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `Alertmanager Silence Hygiene: ${sas.longLivedOver7d || 0} long-lived silence(s) (>7d remaining) · ${sas.suppressedAlertsCount || 0} firing alert(s) currently suppressed by active silences.` }));
      }
      if (!al.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Prometheus alerts unavailable: ${al.reason || "prometheus not connected"}` })));
        return;
      }
      const sm = al.summary || {};
      const list = al.alerts || [];
      const silences = (silRes && silRes.silences) || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap" },
        el("div", null,
          el("strong", { text: "Need a single-pane health check across pods, alerts, Argo CD, storage runway, OOM risks, and TLS certs?" }),
          el("div", { class: "card-sub", text: "Run Automated Incident Triage to compute the live 0–100 Health Score with deduplicated findings and 1-click drilldowns." }),
        ),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Notification Pipeline",
            onclick: async () => {
              const nhSlot = el("div", { class: "card-sub", text: "Checking Alertmanager, Postfix SMTP relay, and Console webhook pipeline…" });
              openModal("Live Alerting & Notification Pipeline Health", nhSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/notifications/health");
                const sm = res.summary || {};
                const ch = res.channels || [];
                nhSlot.textContent = "";
                nhSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Operational Channels", `${sm.operationalCount || 0} / ${sm.channelsTotal || 0}`, "End-to-end delivery"),
                  kpiCard("Silences / Webhooks", `${sm.activeSilences || 0} / ${sm.webhooksRegistered || 0}`, "Active Alertmanager & Console"),
                ));
                nhSlot.appendChild(buildTable(["Notification Channel", "Status", "Live Telemetry"], ch.map((c) => [
                  el("strong", { text: c.channel }),
                  el("span", { class: `pill ${c.status === "operational" ? "pill-ok" : (c.status === "degraded" ? "pill-err" : "pill-muted")}`, text: c.status }),
                  el("span", { class: "mono", style: "font-size:12px", text: c.detail }),
                ])));
              } catch (e) {
                nhSlot.textContent = "";
                nhSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "7d Alert Fatigue Audit",
            onclick: async () => {
              const nSlot = el("div", { class: "card-sub", text: "Computing 7-day Prometheus alert flapping and firing frequency…" });
              openModal("Live 7-Day Alert Fatigue & Flapping Leaderboard", nSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/alerts/noise");
                nSlot.textContent = "";
                if (!res || !res.available) {
                  nSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Alert noise analysis unavailable." }));
                  return;
                }
                const nsSm = res.summary || {};
                const aRows = res.alerts || [];
                nSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Distinct Alerts (7d)", String(nsSm.distinctAlerts7d || 0), `${nsSm.totalTransitions7d || 0} state transitions`),
                  kpiCard("Flapping Alerts (>=6×)", String(nsSm.flappingCount || 0), "Tune thresholds or root cause"),
                  kpiCard("Noisy Alerts", String(nsSm.noisyCount || 0), "High firing duration / transitions"),
                ));
                if (aRows.length) {
                  nSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-alerts-noise-7d.csv", ["AlertName", "Severity", "Flaps7d", "FiringSamples7d", "Status"], aRows.map((a) => [a.alertname, a.severity, a.flaps7d, a.firingSamples7d, a.status])),
                    }),
                  ));
                  nSlot.appendChild(buildTable(["Alert Name", "Severity", "7d Transitions", "Firing Samples", "Classification"], aRows.map((a) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: a.alertname }),
                    el("span", { class: `pill ${a.severity === "critical" ? "pill-err" : "pill-warn"}`, text: a.severity }),
                    cellMono(String(a.flaps7d)),
                    cellMono(String(a.firingSamples7d)),
                    el("span", { class: `pill ${a.status === "flapping" ? "pill-err" : (a.status === "noisy" ? "pill-warn" : "pill-ok")}`, text: a.status }),
                  ])));
                } else {
                  nSlot.appendChild(el("div", { class: "callout ok", text: "Zero alert firing noise recorded over the past 7 days — clean signal-to-noise ratio." }));
                }
              } catch (e) {
                nSlot.textContent = "";
                nSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Run Incident Triage", onclick: () => openLiveIncidentTriageModal() }),
        ),
      ));
      const sloCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(sloCard);
      apiGet("/v1/live/slo/budgets").then((sloRes) => {
        if (!sloRes || !sloRes.available || !(sloRes.services || []).length) return;
        const ss = sloRes.summary || {};
        const svcs = sloRes.services || [];
        sloCard.style.display = "";
        sloCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live SRE Multi-Window SLO & Error-Budget Burn Matrix (Target ${ss.objectivePct ?? 99.5}%)` }),
            el("div", { class: "card-sub", text: `${ss.healthyCount || 0}/${ss.servicesTotal || 0} healthy · ${ss.slowBurnCount || 0} slow-burn (>=2x) · ${ss.fastBurnCount || 0} fast-burn (>=6x)` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Weekly SLA Digest",
              onclick: async () => {
                const dSlot = el("div", { class: "card-sub", text: "Compiling Weekly Operations & SLA Digest from live cluster telemetry…" });
                let cachedMd = "";
                openModal("Swirl Cloud — Weekly SLA & Operations Digest", dSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-weekly-sla-digest.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "weekly-sla-digest"); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const dg = await apiGet("/v1/live/slo/weekly-digest");
                  cachedMd = dg.markdown || "";
                  dSlot.textContent = "";
                  dSlot.appendChild(renderSafeMarkdown(cachedMd));
                } catch (e) {
                  dSlot.textContent = "";
                  dSlot.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate digest" }));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export SLO CSV",
              onclick: () => downloadCsv("swirl-slo-burn-rates.csv", ["URL", "Rate5mPct", "Rate30mPct", "Rate1hPct", "Rate6hPct", "Burn1h", "Burn6h", "Status"], svcs.map((x) => [x.url, x.rate5mPct ?? "", x.rate30mPct ?? "", x.rate1hPct ?? "", x.rate6hPct ?? "", x.burnRate1h, x.burnRate6h, x.status])),
            }),
          ),
        ));
        sloCard.appendChild(buildTable(["Service Endpoint", "5m", "30m", "1h", "6h", "1h / 6h Burn", "Budget State"], svcs.slice(0, 30).map((x) => {
          const bCls = x.status === "fast-burn" ? "pill-err" : (x.status === "slow-burn" ? "pill-warn" : "pill-ok");
          return [
            el("span", { class: "mono", style: "font-size:12px", text: x.url.replace("https://", "") }),
            x.rate5mPct != null ? `${x.rate5mPct}%` : "—",
            x.rate30mPct != null ? `${x.rate30mPct}%` : "—",
            x.rate1hPct != null ? `${x.rate1hPct}%` : "—",
            x.rate6hPct != null ? `${x.rate6hPct}%` : "—",
            el("span", { class: "mono", text: `${x.burnRate1h}x / ${x.burnRate6h}x` }),
            el("span", { class: `pill ${bCls}`, text: x.status.toUpperCase() }),
          ];
        })));
      }).catch(() => {});
      function openSilenceModal(presetAlert) {
        const nameIn = el("input", { type: "text", value: (presetAlert && presetAlert.alertname) || "", placeholder: "e.g. HostMaintenanceServiceFailed" });
        const nsIn = el("input", { type: "text", value: (presetAlert && presetAlert.namespace) || "", placeholder: "Optional namespace (blank = all)" });
        const durSel = el("select", null,
          el("option", { value: "60", text: "1 hour" }),
          el("option", { value: "240", text: "4 hours" }),
          el("option", { value: "720", text: "12 hours" }),
          el("option", { value: "1440", text: "24 hours" }),
          el("option", { value: "4320", text: "72 hours" }),
        );
        const cmtIn = el("input", { type: "text", placeholder: "Maintenance window / investigation ticket reference" });
        const errSlot = el("div");
        openModal(presetAlert ? `Silence Alert — ${presetAlert.alertname}` : "Create Alertmanager Silence", el("div", null,
          errSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Alertname (exact match)" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "Namespace (optional)" }), nsIn),
          ),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Duration" }), durSel),
            el("div", { class: "field" }, el("label", { text: "Audit Reason (required)" }), cmtIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Create Silence",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                const r = await apiRequest("POST", "/v1/live/alerts/silences", {
                  alertname: nameIn.value.trim(),
                  namespace: nsIn.value.trim() || null,
                  durationMinutes: Number(durSel.value || 60),
                  comment: cmtIn.value.trim(),
                });
                closeModal();
                toast(`Created Alertmanager silence ${String(r.silenceId || "").slice(0, 8)} until ${formatDate(r.endsAt)}`, "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      }
      const sevSel = el("select", { style: "max-width:150px" },
        el("option", { value: "", text: "All severities" }),
        el("option", { value: "critical", text: "Critical only" }),
        el("option", { value: "warning", text: "Warning only" }),
        el("option", { value: "info", text: "Info only" }),
      );
      const tblSlot = el("div");
      function paintAlerts() {
        const sv = sevSel.value;
        const rows = list.filter((a) => !sv || a.severity === sv);
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["State", "Severity", "Alert", "Target / Scope", "Summary", "Actions"], rows.map((a) => [
          el("span", { class: `pill ${a.state === "firing" ? "pill-err" : "pill-warn"}`, text: a.state }),
          el("span", { class: `pill ${a.severity === "critical" ? "pill-err" : (a.severity === "warning" ? "pill-warn" : "pill-info")}`, text: a.severity }),
          cellMono(a.alertname, true),
          cellMono([a.namespace, a.target].filter(Boolean).join(" / ") || "cluster"),
          el("span", { text: a.summary || a.description || "—" }),
          el("div", { class: "page-actions" },
            silRes && silRes.available ? el("button", { class: "btn btn-sm", type: "button", text: "Silence", onclick: () => openSilenceModal(a) }) : null,
            a.runbookUrl && /^https:\/\//.test(a.runbookUrl)
              ? el("a", { href: a.runbookUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "Runbook" })
              : null,
          ),
        ])) : el("div", { class: "callout ok", text: "Zero matching active Prometheus alerts." }));
      }
      sevSel.addEventListener("change", paintAlerts);
      paintAlerts();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Firing Alerts", String(sm.firing || 0), `${sm.pending || 0} pending`),
        kpiCard("Critical", String(sm.critical || 0), sm.critical ? "Immediate attention" : "0 critical alerts"),
        kpiCard("Active Silences", silRes && silRes.available ? String(silences.length) : "—", "Alertmanager v2"),
        kpiCard("Prometheus Rules", String(sm.totalRules || 0), `${sm.ruleGroups || 0} groups · ${sm.unhealthyRules || 0} errors`),
      ));
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Firing & Pending Alerts (${list.length})` }),
            el("div", { class: "card-sub", text: `Measured live at ${formatDate(al.checkedAt)} directly from in-cluster Prometheus.` }),
          ),
          el("div", { class: "page-actions" },
            silRes && silRes.available ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ New Silence", onclick: () => openSilenceModal(null) }) : null,
            sevSel,
          ),
        ),
        tblSlot,
      ));
      if (silRes && silRes.available) {
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Alertmanager Silences (${silences.length})` }),
              el("div", { class: "card-sub", text: "Time-bounded silences managed via Alertmanager /api/v2 with full audit logging." }),
            ),
          ),
          silences.length ? buildTable(["State", "Matchers", "Ends At", "Created By", "Reason", "Action"], silences.map((s) => [
            el("span", { class: `pill ${s.state === "active" ? "pill-info" : "pill-muted"}`, text: s.state }),
            el("span", { class: "mono", text: (s.matchers || []).map((m) => `${m.name}${m.isRegex ? "=~" : "="}${m.value}`).join(", ") }),
            formatDate(s.endsAt),
            s.createdBy || "—",
            s.comment || "—",
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Expire",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/alerts/silences/${encodeURIComponent(s.id)}`);
                  toast(`Expired silence ${s.id.slice(0, 8)}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "Zero active or pending Alertmanager silences." }),
        ));
      }
      // Live Read-Only PromQL SRE Query Workbench
      const presets = [
        { label: "Top 10 RAM Pods (MiB)", expr: 'topk(10, sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""}) / 1048576)' },
        { label: "Top 10 CPU Pods (cores)", expr: 'topk(10, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m])))' },
        { label: "PVC Fill % (desc)", expr: 'sort_desc((kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes) * 100)' },
        { label: "Traefik RPS by Service", expr: 'topk(10, sum by (service) (rate(traefik_service_requests_total[5m])))' },
        { label: "Traefik 5xx Rate", expr: 'sum by (service) (rate(traefik_service_requests_total{code=~"5.."}[5m]))' },
        { label: "PostgreSQL Conns by DB", expr: 'pg_stat_database_numbackends{datname!=""}' },
        { label: "Kafka Consumer Lag", expr: 'sum by (consumergroup) (kafka_consumergroup_lag)' },
        { label: "Node CPU Utilization %", expr: '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)' },
      ];
      const pqIn = el("input", { type: "text", class: "mono", value: presets[0].expr, placeholder: "Enter read-only PromQL expression…", style: "flex:1;min-width:260px" });
      const pqMode = el("select", { style: "max-width:130px" },
        el("option", { value: "instant", text: "Instant Table" }),
        el("option", { value: "range", text: "Range Chart" }),
      );
      const pqWin = el("select", { style: "max-width:95px" },
        ...["1h", "6h", "24h", "7d"].map((wopt) => {
          const o = el("option", { value: wopt, text: wopt });
          if (wopt === "6h") o.selected = true;
          return o;
        }),
      );
      const pqOut = el("div", { class: "card-sub", style: "margin-top:10px", text: "Click Run Query or select any curated SRE preset above." });
      let lastPqRows = [];
      async function runPromql() {
        const expr = pqIn.value.trim();
        if (!expr) return;
        pqOut.textContent = "Querying live Prometheus…";
        try {
          const qs = new URLSearchParams({ query: expr, mode: pqMode.value, window: pqWin.value });
          const res = await apiGet(`/v1/live/prometheus/query?${qs.toString()}`);
          pqOut.textContent = "";
          if (!res.available) {
            pqOut.appendChild(el("div", { class: "callout warn", text: res.reason || "Prometheus unavailable" }));
            return;
          }
          const rows = res.results || [];
          lastPqRows = rows;
          if (!rows.length) {
            pqOut.appendChild(el("div", { class: "callout info", text: "Query succeeded with 0 matching series." }));
            return;
          }
          if (res.mode === "range") {
            const palette = ["#e8650f", "#6a33a6", "#22c55e", "#38bdf8", "#a855f7", "#f59e0b"];
            pqOut.appendChild(el("div", { class: "grid-2" }, rows.slice(0, 8).map((r, idx) => {
              const lbl = Object.entries(r.metric || {}).filter(([k]) => k !== "__name__").map(([k, v]) => `${k}=${v}`).join(", ") || expr.slice(0, 40);
              return renderTrendChartCard({
                label: lbl,
                unit: "",
                color: palette[idx % palette.length],
                current: r.current,
                min: r.min,
                max: r.max,
                avg: r.avg,
                points: r.points,
              });
            })));
          } else {
            pqOut.appendChild(buildTable(["Metric / Labels", "Value"], rows.map((r) => [
              el("span", { class: "mono", style: "font-size:12px", text: Object.entries(r.metric || {}).map(([k, v]) => `${k}="${v}"`).join(" ") || "(scalar)" }),
              cellMono(String(r.value), true),
            ])));
          }
        } catch (e) {
          pqOut.textContent = "";
          pqOut.appendChild(el("div", { class: "err-callout", text: e.message }));
        }
      }
      pqIn.addEventListener("keydown", (ev) => { if (ev.key === "Enter") runPromql(); });
      slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Read-Only PromQL SRE Query Workbench" }),
            el("div", { class: "card-sub", text: "Run instant vector tables or time-series SVG range charts directly against in-cluster Prometheus." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-promql-result.csv", ["Labels", "Value"], lastPqRows.map((r) => [JSON.stringify(r.metric || {}), r.value ?? r.current ?? ""])),
          }),
        ),
        el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" },
          ...presets.map((pr) => el("button", {
            class: "filter-pill",
            type: "button",
            text: pr.label,
            onclick: () => { pqIn.value = pr.expr; runPromql(); },
          })),
        ),
        el("div", { class: "page-actions", style: "flex-wrap:wrap" },
          pqIn,
          pqMode,
          pqWin,
          el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Run Query", onclick: runPromql }),
        ),
        pqOut,
      ));

      const arCard = el("div", { class: "card", style: "margin-top:14px" }, el("div", { class: "card-sub", text: "Loading live Prometheus alerting rules catalog…" }));
      slot.appendChild(arCard);
      apiGet("/v1/live/alerts/rules").then((ar) => {
        arCard.textContent = "";
        if (!ar || !ar.available) {
          arCard.appendChild(el("div", { class: "card-sub", text: "Live Prometheus alerting rules unavailable." }));
          return;
        }
        const rs = ar.summary || {};
        const rules = ar.rules || [];
        const groups = ar.groups || [];
        let stFilter = rs.firingCount > 0 ? "firing" : "all";
        const gSel = el("select", { style: "max-width:200px" },
          el("option", { value: "", text: `All groups (${groups.length})` }),
          ...groups.map((g) => el("option", { value: g.group, text: `${g.group} (${g.rules})` })),
        );
        const rSearch = el("input", { type: "search", placeholder: "Search alert name or PromQL…", style: "max-width:220px" });
        const stPills = el("div", { class: "filter-pills" });
        const rSlot = el("div");
        function paintRules() {
          const gf = gSel.value;
          const q = rSearch.value.trim().toLowerCase();
          const vis = rules.filter((r) => {
            if (stFilter !== "all" && r.state !== stFilter) return false;
            if (gf && r.group !== gf) return false;
            if (q && !`${r.group} ${r.name} ${r.severity} ${r.query} ${r.summary}`.toLowerCase().includes(q)) return false;
            return true;
          });
          stPills.textContent = "";
          for (const [fid, flbl] of [
            ["all", `All (${rules.length})`],
            ["firing", `Firing (${rs.firingCount || 0})`],
            ["pending", `Pending (${rs.pendingCount || 0})`],
            ["inactive", `Inactive (${rs.inactiveCount || 0})`],
          ]) {
            stPills.appendChild(el("button", {
              class: `filter-pill${stFilter === fid ? " active" : ""}`,
              type: "button",
              text: flbl,
              onclick: () => { stFilter = fid; paintRules(); },
            }));
          }
          rSlot.textContent = "";
          rSlot.appendChild(vis.length ? buildTable(["Rule / Group", "State", "Severity", "For", "PromQL Expression", "Action"], vis.slice(0, 60).map((r) => [
            el("div", null,
              el("strong", { class: "mono", style: "font-size:12px", text: r.name }),
              el("div", { class: "mono", style: "font-size:11px;color:var(--muted)", text: r.group }),
            ),
            el("span", { class: `pill ${r.state === "firing" ? "pill-err" : (r.state === "pending" ? "pill-warn" : "pill-ok")}`, text: r.state }),
            el("span", { class: `pill ${r.severity === "critical" ? "pill-err" : (r.severity === "warning" ? "pill-warn" : "pill-muted")}`, text: r.severity }),
            el("span", { class: "mono", text: r.durationSeconds ? `${r.durationSeconds}s` : "0s" }),
            el("div", { style: "max-width:340px" },
              el("div", { class: "mono", style: "font-size:11px;word-break:break-word", text: r.query.slice(0, 140) + (r.query.length > 140 ? "…" : "") }),
              r.summary ? el("div", { style: "font-size:11px;color:var(--muted)", text: r.summary.slice(0, 100) }) : null,
            ),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Test in PromQL",
              onclick: () => {
                pqIn.value = r.query;
                pqIn.scrollIntoView({ behavior: "smooth", block: "center" });
                runPromql();
                toast(`Executed PromQL for alert rule ${r.name}`, "ok");
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No Prometheus alert rules match this filter." }));
        }
        gSel.addEventListener("change", paintRules);
        rSearch.addEventListener("input", paintRules);
        paintRules();
        arCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Alerting Rules Catalog (${rs.rulesTotal || 0} rules across ${rs.groupsTotal || 0} groups)` }),
            el("div", { class: "card-sub", text: "Every declarative alerting rule live in Prometheus — click Test in PromQL to evaluate its expression immediately." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-prometheus-alert-rules.csv", ["Group", "Alert", "State", "Severity", "DurationSec", "EvalMs", "Query"], rules.map((r) => [r.group, r.name, r.state, r.severity, r.durationSeconds, r.evalMs, r.query])),
            }),
            el("span", { class: `pill ${(rs.unhealthyRules || 0) === 0 ? "pill-ok" : "pill-err"}`, text: (rs.unhealthyRules || 0) === 0 ? "All Rules Healthy" : `${rs.unhealthyRules} Eval Errors` }),
          ),
        ));
        arCard.appendChild(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px" }, stPills, gSel, rSearch));
        arCard.appendChild(rSlot);
      }).catch(() => { arCard.textContent = "Failed to load Prometheus alerting rules."; });

      const tgCard = el("div", { class: "card", style: "margin-top:14px" }, el("div", { class: "card-sub", text: "Loading live Prometheus scrape targets & TSDB health…" }));
      slot.appendChild(tgCard);
      apiGet("/v1/live/prometheus/targets").then((tg) => {
        tgCard.textContent = "";
        if (!tg || !tg.available) {
          tgCard.appendChild(el("div", { class: "card-sub", text: "Live Prometheus scrape target inventory unavailable." }));
          return;
        }
        const ts = tg.summary || {};
        const targets = tg.targets || [];
        const jobs = tg.jobs || [];
        let tFilter = ts.targetsDown > 0 ? "down" : "all";
        const jSel = el("select", { style: "max-width:180px" },
          el("option", { value: "", text: `All jobs (${jobs.length})` }),
          ...jobs.map((j) => el("option", { value: j.job, text: `${j.job} (${j.up}/${j.total})` })),
        );
        const fPills = el("div", { class: "filter-pills" });
        const tSlot = el("div");
        function paintTargets() {
          const jf = jSel.value;
          const vis = targets.filter((t) => {
            if (jf && t.job !== jf) return false;
            if (tFilter === "down") return t.health !== "up";
            if (tFilter === "slow") return Number(t.scrapeDurationMs || 0) >= 500;
            return true;
          });
          fPills.textContent = "";
          for (const [id, lbl] of [["all", `All (${targets.length})`], ["down", `Down (${ts.targetsDown || 0})`], ["slow", "Slow (>=500ms)"]]) {
            fPills.appendChild(el("button", {
              class: `filter-pill${tFilter === id ? " active" : ""}`,
              type: "button",
              text: lbl,
              onclick: () => { tFilter = id; paintTargets(); },
            }));
          }
          tSlot.textContent = "";
          tSlot.appendChild(vis.length ? buildTable(["Job", "Instance", "Health", "Scrape Time", "Last Error"], vis.slice(0, 60).map((t) => [
            cellMono(t.job, true),
            el("span", { class: "mono", style: "font-size:12px", text: t.instance }),
            el("span", { class: `pill ${t.health === "up" ? "pill-ok" : "pill-err"}`, text: t.health.toUpperCase() }),
            el("span", { class: `pill ${t.scrapeDurationMs >= 500 ? "pill-warn" : "pill-muted"} mono`, text: `${t.scrapeDurationMs} ms` }),
            t.lastError ? el("span", { class: "mono", style: "font-size:11.5px;color:var(--err)", text: t.lastError }) : "—",
          ])) : el("div", { class: "card-sub", text: "No Prometheus scrape targets match this filter." }));
        }
        jSel.addEventListener("change", paintTargets);
        paintTargets();
        tgCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Prometheus Scrape Targets (${ts.targetsUp || 0}/${ts.targetsTotal || 0} UP) & TSDB Health` }),
            el("div", { class: "card-sub", text: `${jobs.length} scrape jobs · ${ts.headSeries != null ? `${ts.headSeries.toLocaleString()} active TSDB series` : "TSDB active"} · ${ts.storageMiB != null ? `${ts.storageMiB} MiB blocks` : ""} · ${ts.ruleEvalFailures1h || 0} rule eval failures (1h)` }),
          ),
          el("div", { class: "page-actions" },
            fPills,
            jSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Scrape Job Samples",
              onclick: async () => {
                const jSlot = el("div", { class: "card-sub", text: "Profiling Prometheus scrape jobs by samples scraped and duration…" });
                openModal("Live Prometheus Scrape Job Samples & Health Breakdown", jSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/jobs");
                  const sm = res.summary || {};
                  const jobsJ = res.jobs || [];
                  jSlot.textContent = "";
                  jSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Scrape Jobs", String(sm.jobsTotal || 0), `${sm.degradedJobs || 0} degraded`),
                    kpiCard("Samples / Scrape", (sm.totalSamplesPerScrape || 0).toLocaleString(), `Top job: ${sm.topSampleJob || "—"}`),
                  ));
                  jSlot.appendChild(buildTable(["Scrape Job", "UP / Total", "Samples", "Avg Scrape ms", "Status"], jobsJ.map((j) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: j.job }),
                    `${j.targetsUp} / ${j.targetsTotal}`,
                    cellMono(Number(j.samplesScraped || 0).toLocaleString()),
                    `${j.avgScrapeMs} ms`,
                    el("span", { class: `pill ${j.status === "healthy" ? "pill-ok" : "pill-err"}`, text: j.status }),
                  ])));
                } catch (e) {
                  jSlot.textContent = "";
                  jSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rule Group Latency",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Profiling Prometheus rule group evaluation durations…" });
                openModal("Live Prometheus Rule Group Evaluation Latency", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/rules-perf");
                  const sm = res.summary || {};
                  const grps = res.groups || [];
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Rule Groups / Rules", `${sm.groupsTotal || 0} / ${sm.rulesTotal || 0}`, `Slowest: ${sm.maxEvalMs ?? 0} ms`),
                    kpiCard("Slow (>500ms) / Errors", `${sm.slowGroupsOver500Ms || 0} / ${sm.errorGroups || 0}`, "Prometheus evaluator budget"),
                  ));
                  rSlot.appendChild(buildTable(["Rule Group", "Rules", "Interval", "Eval ms", "Budget %", "Status"], grps.map((g) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: g.name }),
                    String(g.rulesCount),
                    `${g.intervalSeconds}s`,
                    el("span", { class: "mono", text: `${g.evaluationMs} ms` }),
                    `${g.intervalBudgetPct}%`,
                    el("span", { class: `pill ${g.status === "ok" ? "pill-ok" : (g.status === "watch" ? "pill-warn" : "pill-err")}`, text: g.status }),
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "TSDB Cardinality",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Querying Prometheus TSDB /api/v1/status/tsdb cardinality profile…" });
                openModal("Live Prometheus TSDB Metric Cardinality Inspector", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/prometheus/cardinality");
                  cSlot.textContent = "";
                  if (!res || !res.available) {
                    cSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Prometheus TSDB cardinality unavailable." }));
                    return;
                  }
                  const hs = res.headStats || {};
                  const topM = res.topMetricsBySeries || [];
                  const topL = res.topLabelsByMemoryBytes || [];
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active Head Series", (hs.numSeries || 0).toLocaleString(), `Health: ${res.health || "healthy"}`),
                    kpiCard("Label Pairs", (hs.numLabelPairs || 0).toLocaleString(), "Distinct label=value pairs"),
                    kpiCard("Head Chunks", (hs.chunkCount || 0).toLocaleString(), "In-memory TSDB chunks"),
                  ));
                  cSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-prometheus-cardinality.csv", ["MetricName", "SeriesCount"], topM.map((m) => [m.name, m.value])),
                    }),
                  ));
                  cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Top 15 Highest-Cardinality Metrics" }));
                  cSlot.appendChild(buildTable(["Metric Name", "Active Series"], topM.map((m) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: m.name }),
                    el("span", { class: `pill ${(m.value || 0) >= 10000 ? "pill-warn" : "pill-muted"} mono`, text: Number(m.value || 0).toLocaleString() }),
                  ])));
                  if (topL.length) {
                    cSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Top 10 Labels by Memory Bytes" }));
                    cSlot.appendChild(buildTable(["Label Name", "Memory Footprint"], topL.map((l) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: l.name }),
                      `${(Number(l.value || 0) / 1024).toFixed(1)} KiB`,
                    ])));
                  }
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-prometheus-targets.csv", ["Job", "Instance", "Namespace", "Health", "ScrapeDurationMs", "LastError"], targets.map((t) => [t.job, t.instance, t.namespace, t.health, t.scrapeDurationMs, t.lastError])),
            }),
          ),
        ));
        tgCard.appendChild(tSlot);
      }).catch(() => {});
      return;
    }

    if (state.liveTab === "cves") {
      const vul = await apiGet("/v1/live/security/vulnerabilities").catch(() => ({ available: false, summary: {}, workloads: [], hostVulnerabilities: [] }));
      if (!vul.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Trivy CVE telemetry unavailable: ${vul.reason || "prometheus not connected"}` })));
        return;
      }
      const sm = vul.summary || {};
      const wks = vul.workloads || [];
      const hostV = vul.hostVulnerabilities || [];
      const vSearch = el("input", { type: "search", placeholder: "Filter namespace, workload, image…", style: "max-width:250px" });
      const wSlot = el("div");
      function paintWks() {
        const q = vSearch.value.trim().toLowerCase();
        const rows = wks.filter((w) => !q || `${w.namespace} ${w.name} ${w.image}`.toLowerCase().includes(q));
        wSlot.textContent = "";
        wSlot.appendChild(rows.length ? buildTable(["Namespace", "Workload", "Image", "Critical", "High", "Medium", "Low"], rows.map((w) => [
          w.namespace,
          el("strong", { text: `${w.kind}/${w.name}` }),
          cellMono(w.image),
          el("span", { class: `pill ${w.critical > 0 ? "pill-err" : "pill-ok"}`, text: String(w.critical) }),
          el("span", { class: `pill ${w.high > 0 ? "pill-warn" : "pill-muted"}`, text: String(w.high) }),
          String(w.medium),
          String(w.low),
        ])) : el("div", { class: "callout ok", text: "Zero matching workload image vulnerabilities." }));
      }
      vSearch.addEventListener("input", paintWks);
      paintWks();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Image Critical CVEs", String(sm.imageCritical || 0), `${sm.imageHigh || 0} High across ${sm.workloadsWithFindings || 0} workloads`),
        kpiCard("Host Critical CVEs", String(sm.hostCritical || 0), `${sm.hostHigh || 0} High (${sm.hostTotal || 0} total host findings)`),
        kpiCard("Trivy DB Updated", sm.trivyDbUpdatedIso ? formatDate(sm.trivyDbUpdatedIso) : "—", "In-cluster Trivy Operator"),
        kpiCard("Export Report", "JSON", "Live Prometheus snapshot"),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Container Image Vulnerabilities — Trivy Operator (${wks.length} workloads)` }),
            el("div", { class: "card-sub", text: "Live trivy_image_vulnerabilities breakdown across all running cluster namespaces." }),
          ),
          el("div", { class: "page-actions" },
            vSearch,
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Security Posture",
              onclick: async () => {
                const spSlot = el("div", { class: "card-sub", text: "Computing 6-pillar CISO Security Posture Scorecard from live cluster telemetry…" });
                let cachedMd = "";
                openModal("Swirl Cloud — 6-Pillar Live Security Posture Scorecard", spSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-security-posture.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/posture");
                  cachedMd = res.markdown || "";
                  spSlot.textContent = "";
                  const pillars = res.pillars || [];
                  spSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Security Grade", res.grade || "—", `Overall ${res.overallScore ?? 0} / 100`),
                    kpiCard("Live Pillars", String(pillars.length), "Network · Supply-Chain · PSS · IAM · Vault · TLS"),
                  ));
                  spSlot.appendChild(buildTable(["Security Pillar", "Score", "Live Runtime Evidence"], pillars.map((p) => [
                    el("strong", { text: p.name }),
                    el("span", { class: `pill ${p.score >= 90 ? "pill-ok" : (p.score >= 70 ? "pill-warn" : "pill-err")} mono`, text: `${p.score} / 100` }),
                    el("span", { class: "mono", style: "font-size:12px", text: p.detail }),
                  ])));
                } catch (e) {
                  spSlot.textContent = "";
                  spSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Runtime Stack BOM",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Classifying running container images into Architecture Runtime Stacks…" });
                openModal("Live Architecture & Runtime Stack Bill-of-Materials", rSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/workloads/runtimes");
                  const sm = res.summary || {};
                  const rows = res.stacks || [];
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Runtime Stacks", String(sm.stacksCount || 0), `${sm.uniqueImages || 0} unique images`),
                    kpiCard("Containers / Pinned", `${sm.totalContainers || 0} / ${sm.digestPinnedImages || 0}`, "@sha256 digest-pinned images"),
                  ));
                  rSlot.appendChild(buildTable(["Technology Stack", "Images", "Containers", "Digest Pinned", "Samples"], rows.map((s) => [
                    el("strong", { text: s.stack }),
                    String(s.uniqueImages),
                    String(s.containerCount),
                    String(s.digestPinned),
                    el("span", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: (s.sampleImages || []).join(", ") }),
                  ])));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Privilege Scan",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Deep-scanning running Pods for privileged containers, hostNetwork/PID, hostPath, and root UIDs…" });
                openModal("Live Pod Runtime Privilege & Escalation Scanner", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/privileges");
                  const sm = res.summary || {};
                  const rows = res.findings || [];
                  pSlot.textContent = "";
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Privilege Score", `${sm.privilegeScore ?? 100} / 100`, `${sm.cleanPods || 0} / ${sm.podsScanned || 0} clean pods`),
                    kpiCard("Privileged / hostNS", `${sm.privilegedContainers || 0} / ${sm.hostNamespacePods || 0}`, `${sm.hostPathPods || 0} hostPath · ${sm.rootUidContainers || 0} uid0`),
                  ));
                  pSlot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Severity", "Detected Risks"], rows.slice(0, 60).map((f) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${f.namespace}/${f.pod}` }),
                    el("span", { class: `pill ${f.severity === "critical" ? "pill-err" : "pill-warn"}`, text: f.severity }),
                    el("span", { class: "mono", style: "font-size:11.5px", text: (f.risks || []).join(", ") }),
                  ])) : el("div", { class: "callout ok", text: "100/100 — Zero privileged containers, hostNamespace pods, or hostPath volumes detected." }));
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rotation Calendar",
              onclick: async () => {
                const cSlot = el("div", { class: "card-sub", text: "Building unified 90-day TLS certificate & Vault credential rotation calendar…" });
                openModal("Live 90-Day Security Rotation Calendar", cSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/rotation-calendar");
                  const sm = res.summary || {};
                  const items = res.items || [];
                  cSlot.textContent = "";
                  cSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Tracked Assets", String(sm.itemsTotal || 0), `${sm.overdue || 0} overdue · ${sm.due14d || 0} <=14d`),
                    kpiCard("Due Within 30d", String(sm.due30d || 0), "TLS certs + Vault KV secrets"),
                  ));
                  if (items.length) {
                    cSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-rotation-calendar.csv", ["Kind", "Target", "DaysRemaining", "Urgency", "Action"], items.map((x) => [x.kind, x.target, x.daysRemaining, x.urgency, x.action])),
                      }),
                    ));
                    cSlot.appendChild(buildTable(["Type", "Target", "Days Left", "Urgency", "Action"], items.slice(0, 50).map((x) => [
                      el("span", { class: "pill pill-muted", text: x.kind }),
                      el("strong", { class: "mono", style: "font-size:12px", text: x.target }),
                      el("span", { class: "mono", text: `${x.daysRemaining}d` }),
                      el("span", { class: `pill ${x.urgency === "ok" ? "pill-ok" : (x.urgency === "overdue" ? "pill-err" : "pill-warn")}`, text: x.urgency }),
                      el("span", { style: "font-size:11.5px;color:var(--muted)", text: x.action }),
                    ])));
                  } else {
                    cSlot.appendChild(el("div", { class: "callout info", text: "No TLS certificates or Vault credentials tracked in Prometheus yet." }));
                  }
                } catch (e) {
                  cSlot.textContent = "";
                  cSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "SA Token Audit",
              onclick: async () => {
                const sSlot = el("div", { class: "card-sub", text: "Auditing Pod ServiceAccount automount token posture (CIS K8s 5.1.5 / 5.1.6)…" });
                openModal("Live Kubernetes ServiceAccount Token Hygiene Audit", sSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/serviceaccounts");
                  sSlot.textContent = "";
                  if (!res || !res.available) {
                    sSlot.appendChild(el("div", { class: "callout warn", text: "ServiceAccount audit unavailable." }));
                    return;
                  }
                  const sSm = res.summary || {};
                  const accs = res.accounts || [];
                  sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("SA Hygiene Score", `${sSm.hygieneScore ?? 100} / 100`, `${sSm.podsAudited || 0} pods audited`),
                    kpiCard("Default SA w/ Token", String(sSm.defaultSaWithTokenPods || 0), "CIS 5.1.5 / 5.1.6 risk"),
                    kpiCard("Token Disabled", String(sSm.tokenDisabledPods || 0), `${sSm.customSaWithTokenPods || 0} dedicated SA`),
                  ));
                  sSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-serviceaccounts-audit.csv", ["Namespace", "ServiceAccount", "IsDefault", "Pods", "MountingToken", "TokenDisabled"], accs.map((a) => [a.namespace, a.serviceAccount, a.isDefault ? "yes" : "no", a.podsCount, a.podsMountingToken, a.podsTokenDisabled])),
                    }),
                  ));
                  sSlot.appendChild(buildTable(["Namespace", "ServiceAccount", "Pods", "Mounting Token", "Token Disabled"], accs.slice(0, 60).map((a) => [
                    el("span", { class: "pill pill-muted mono", text: a.namespace }),
                    cellMono(a.serviceAccount, true),
                    String(a.podsCount),
                    el("span", { class: `pill ${a.isDefault && a.podsMountingToken > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(a.podsMountingToken) }),
                    String(a.podsTokenDisabled),
                  ])));
                } catch (e) {
                  sSlot.textContent = "";
                  sSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Image Policy Audit",
              onclick: async () => {
                const iSlot = el("div", { class: "card-sub", text: "Auditing container images for mutable tags, @sha256 digests, and sovereign registry usage…" });
                openModal("Live Container Image Supply-Chain Policy Audit", iSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/security/image-policy");
                  iSlot.textContent = "";
                  if (!res || !res.available) {
                    iSlot.appendChild(el("div", { class: "callout warn", text: "Image policy audit unavailable." }));
                    return;
                  }
                  const iSm = res.summary || {};
                  const viols = res.violations || [];
                  const regs = res.registries || [];
                  iSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Image Policy Score", `${iSm.policyScore ?? 100} / 100`, `${iSm.containersAudited || 0} containers`),
                    kpiCard("Mutable Tag Violations", String(iSm.mutableTagViolations || 0), `${iSm.digestPinned || 0} @sha256 digest-pinned`),
                    kpiCard("Sovereign Registry", String(iSm.sovereignRegistryContainers || 0), `Always: ${iSm.pullPolicyAlways || 0} · IfNotPresent: ${iSm.pullPolicyIfNotPresent || 0}`),
                  ));
                  if (regs.length) {
                    iSlot.appendChild(el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" },
                      ...regs.map((r) => el("span", { class: "pill pill-muted mono", text: `${r.registry}: ${r.containers}` })),
                    ));
                  }
                  if (viols.length) {
                    iSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Image", "Violation"], viols.map((v) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${v.namespace}/${v.pod}` }),
                      cellMono(v.container),
                      el("span", { class: "mono", style: "font-size:11.5px", text: v.image }),
                      cellPill(v.issue, "warn"),
                    ])));
                  } else {
                    iSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — Zero mutable :latest/:main tag violations across all running containers." }));
                  }
                } catch (e) {
                  iSlot.textContent = "";
                  iSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", { class: "btn btn-sm", type: "button", text: "Export JSON", onclick: () => downloadFile("swirl-trivy-live-cves.json", JSON.stringify(vul, null, 2), "application/json") }),
          ),
        ),
        wSlot,
      ));
      slot.appendChild(el("details", { class: "card" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Host Package CVEs (${hostV.length})` }),
            el("div", { class: "card-sub", text: "From nightly host Trivy scan (swirl_cloud_host_vulnerability)." }),
          ),
          cellPill("Expand Host CVEs"),
        ),
        hostV.length ? buildTable(["CVE ID", "Severity", "Package", "Installed", "Fixed In"], hostV.map((h) => [
          cellMono(h.vulnId, true),
          el("span", { class: `pill ${h.severity === "critical" ? "pill-err" : (h.severity === "high" ? "pill-warn" : "pill-muted")}`, text: h.severity }),
          cellMono(h.package),
          cellMono(h.installedVersion),
          cellMono(h.fixedVersion || "—"),
        ])) : el("div", { class: "callout ok", text: "Zero host package vulnerabilities reported." }),
      ));

      // Live Kubernetes Workload PSS-Restricted Hardening Audit
      const hard = await apiGet("/v1/live/security/hardening").catch(() => ({ available: false, summary: {}, workloads: [] }));
      if (hard.available) {
        const hs = hard.summary || {};
        const hlist = hard.workloads || [];
        const hNsSet = Array.from(new Set(hlist.map((w) => w.namespace))).sort();
        const hNsSel = el("select", { style: "max-width:170px" },
          el("option", { value: "", text: "All namespaces" }),
          ...hNsSet.map((n) => el("option", { value: n, text: n })),
        );
        const hGapsOnly = el("input", { type: "checkbox", checked: true });
        const hSlot = el("div");
        function paintHardening() {
          const nf = hNsSel.value;
          const go = hGapsOnly.checked;
          const rows = hlist.filter((w) => (!nf || w.namespace === nf) && (!go || w.gapCount > 0));
          hSlot.textContent = "";
          hSlot.appendChild(rows.length ? buildTable(["Namespace", "Kind", "Workload", "Status", "Hardening Gaps"], rows.map((w) => [
            el("span", { class: "pill pill-muted", text: w.namespace }),
            w.kind,
            cellMono(w.name, true),
            el("span", { class: `pill ${w.hardened ? "pill-ok" : "pill-warn"}`, text: w.hardened ? "Hardened" : `${w.gapCount} gap(s)` }),
            w.gaps.length
              ? el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, w.gaps.slice(0, 8).map((g) => el("span", { class: "pill pill-muted mono", text: g })))
              : el("span", { style: "color:var(--ok)", text: "PSS-Restricted + limits OK" }),
          ])) : el("div", { class: "callout ok", text: "All matching workloads pass PSS-Restricted & resource-limit checks." }));
        }
        hNsSel.addEventListener("change", paintHardening);
        hGapsOnly.addEventListener("change", paintHardening);
        paintHardening();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Workload PSS-Restricted Hardening Audit (${hs.complianceScorePct ?? 100}% compliant)` }),
              el("div", { class: "card-sub", text: `${hs.fullyHardened || 0}/${hs.totalWorkloads || 0} workloads pass runAsNonRoot, allowPrivilegeEscalation=false, readOnlyRootFilesystem, drop=ALL, seccomp, and CPU/RAM limits.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, hGapsOnly, "Gaps only"),
              hNsSel,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-workload-hardening.csv", ["Namespace", "Kind", "Workload", "Hardened", "GapCount", "Gaps"], hlist.map((w) => [w.namespace, w.kind, w.name, w.hardened, w.gapCount, (w.gaps || []).join("; ")])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Fully Hardened", `${hs.fullyHardened || 0} / ${hs.totalWorkloads || 0}`, `${hs.complianceScorePct ?? 100}% score`),
            kpiCard("Non-Root / Privileged", `${hs.nonRootGaps || 0} / ${hs.privilegedCount || 0}`, "runAsNonRoot / privileged"),
            kpiCard("Read-Only FS / Caps", `${hs.readOnlyFsGaps || 0} / ${hs.capabilitiesGaps || 0}`, "readOnlyRootFs / drop ALL"),
            kpiCard("Seccomp / Limits", `${hs.seccompGaps || 0} / ${hs.resourceLimitGaps || 0}`, "RuntimeDefault / CPU+RAM"),
          ),
          hSlot,
        ));
      }
      const hygRes = await apiGet("/v1/live/workloads/hygiene").catch(() => ({ available: false, summary: {}, workloads: [] }));
      if (hygRes && hygRes.available) {
        const ys = hygRes.summary || {};
        const ylist = hygRes.workloads || [];
        const yIssuesOnly = el("input", { type: "checkbox", checked: true });
        const ySlot = el("div");
        function paintHygiene() {
          const rows = ylist.filter((w) => !yIssuesOnly.checked || w.issueCount > 0);
          ySlot.textContent = "";
          ySlot.appendChild(rows.length ? buildTable(["Namespace", "Workload", "Score", "Production-Readiness Gaps", "Spec"], rows.slice(0, 35).map((w) => [
            el("span", { class: "pill pill-muted", text: w.namespace }),
            el("strong", { class: "mono", text: `${w.kind}/${w.name}` }),
            el("span", { class: `pill ${w.scorePct >= 100 ? "pill-ok" : (w.scorePct >= 75 ? "pill-warn" : "pill-err")} mono`, text: `${w.scorePct}%` }),
            w.issues.length
              ? el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, w.issues.slice(0, 6).map((g) => el("span", { class: "pill pill-muted mono", text: g })))
              : el("span", { style: "color:var(--ok)", text: "Probes + Requests/Limits + Pinned OK" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Inspect", onclick: () => openLiveWorkloadDetailModal(w.namespace, String(w.kind || "deployment").toLowerCase(), w.name) }),
          ])) : el("div", { class: "callout ok", text: "100% of workloads pass all SRE production-readiness hygiene checks." }));
        }
        yIssuesOnly.addEventListener("change", paintHygiene);
        paintHygiene();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live SRE Production-Readiness Workload Hygiene (${ys.avgHygieneScorePct ?? 100}% avg)` }),
              el("div", { class: "card-sub", text: `${ys.fullyClean || 0}/${ys.totalWorkloads || 0} workloads have livenessProbe, readinessProbe, CPU/RAM requests, memory limits, and non-:latest tags.` }),
            ),
            el("div", { class: "page-actions" },
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, yIssuesOnly, "Gaps only"),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-workload-hygiene.csv", ["Namespace", "Kind", "Workload", "ScorePct", "IssueCount", "Issues"], ylist.map((w) => [w.namespace, w.kind, w.name, w.scorePct, w.issueCount, (w.issues || []).join("; ")])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Clean Workloads", `${ys.fullyClean || 0} / ${ys.totalWorkloads || 0}`, `${ys.avgHygieneScorePct ?? 100}% avg score`),
            kpiCard("Missing Probes", `${ys.missingLivenessProbes || 0} live / ${ys.missingReadinessProbes || 0} ready`, "Auto-heal & rollout safety"),
            kpiCard("Missing Requests / Mem Lim", `${ys.missingRequests || 0} / ${ys.missingMemoryLimits || 0}`, "Scheduler & OOM safety"),
            kpiCard("Mutable :latest Tags", String(ys.mutableLatestTags || 0), "Immutable tag hygiene"),
          ),
          ySlot,
        ));
      }
      const imgRes = await apiGet("/v1/live/images").catch(() => ({ available: false, summary: {}, images: [] }));
      if (imgRes && imgRes.available) {
        const isum = imgRes.summary || {};
        const imgs = imgRes.images || [];
        const imgFilter = el("select", { style: "max-width:190px" },
          el("option", { value: "all", text: `All images (${imgs.length})` }),
          el("option", { value: "tag", text: `Tag-only / unpinned (${isum.tagOnly || 0})` }),
          el("option", { value: "sovereign", text: `Sovereign registry (${isum.sovereignRegistry || 0})` }),
          el("option", { value: "external", text: `External registry (${isum.externalRegistry || 0})` }),
        );
        const imgSlot = el("div");
        function paintImages() {
          const f = imgFilter.value;
          const rows = imgs.filter((x) => f === "all" || (f === "tag" && !x.digestPinned) || (f === "sovereign" && x.sovereignRegistry) || (f === "external" && !x.sovereignRegistry));
          imgSlot.textContent = "";
          imgSlot.appendChild(rows.length ? buildTable(["Registry", "Repository : Tag", "Digest Pinning", "Runtime Digest", "Namespaces", "Pods"], rows.map((x) => [
            el("span", { class: `pill ${x.sovereignRegistry ? "pill-ok" : "pill-muted"}`, text: x.registry }),
            el("strong", { class: "mono", text: `${x.repository}:${x.tag}` }),
            el("span", { class: `pill ${x.digestPinned ? "pill-ok" : "pill-warn"}`, text: x.digestPinned ? "@sha256 Pinned" : "Tag Only" }),
            el("span", { class: "mono", style: "font-size:12px", text: (x.runtimeDigests && x.runtimeDigests[0]) || "—" }),
            (x.namespaces || []).join(", "),
            String(x.podCount || 0),
          ])) : el("div", { class: "callout ok", text: "No images match the selected filter." }));
        }
        imgFilter.addEventListener("change", paintImages);
        paintImages();
        slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Supply-Chain Container Image & SHA-256 Digest Inventory (${isum.uniqueImages || 0} images)` }),
              el("div", { class: "card-sub", text: `${isum.digestPinned || 0} @sha256-pinned · ${isum.tagOnly || 0} tag-only · ${isum.sovereignRegistry || 0} sovereign registry · ${isum.totalContainers || 0} running containers.` }),
            ),
            el("div", { class: "page-actions" },
              imgFilter,
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export CSV",
                onclick: () => downloadCsv("swirl-live-images.csv", ["Registry", "Repository", "Tag", "DigestPinned", "SovereignRegistry", "RuntimeDigest", "Namespaces", "PodCount"], imgs.map((x) => [x.registry, x.repository, x.tag, x.digestPinned, x.sovereignRegistry, (x.runtimeDigests || []).join(";"), (x.namespaces || []).join(";"), x.podCount])),
              }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Unique Images", String(isum.uniqueImages || 0), `${isum.totalContainers || 0} live containers`),
            kpiCard("@sha256 Pinned", String(isum.digestPinned || 0), `${isum.tagOnly || 0} tag-only`),
            kpiCard("Sovereign Registry", String(isum.sovereignRegistry || 0), "Private cluster registry"),
            kpiCard("External Registries", String(isum.externalRegistry || 0), "Upstream verified images"),
          ),
          imgSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "datastores") {
      const [ds, logTel] = await Promise.all([
        apiGet("/v1/live/datastores").catch(() => ({ available: false, summary: {}, services: [], postgres: {}, kafka: {}, longhorn: {} })),
        apiGet("/v1/live/observability/logging").catch(() => ({ available: false, elasticsearch: {}, fluentbit: {} })),
      ]);
      if (!ds.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: ds.reason || "Live Prometheus datastore telemetry unavailable." })));
        return;
      }
      const sm = ds.summary || {};
      const svcs = ds.services || [];
      const pgDbs = (ds.postgres && ds.postgres.databases) || [];
      const kfGroups = (ds.kafka && ds.kafka.consumerGroups) || [];
      const kfTopics = (ds.kafka && ds.kafka.topicList) || [];
      const lhVols = (ds.longhorn && ds.longhorn.volumes) || [];
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Platform Datastores", `${sm.servicesHealthy || 0} / ${sm.servicesTotal || 0} Up`, "PG · Redis · Kafka · Mongo · ES"),
        kpiCard("PostgreSQL Fleet", `${sm.postgresDatabases || 0} DBs`, `${sm.postgresTotalMiB || 0} MiB · ${sm.postgresConnections || 0} conns`),
        kpiCard("Kafka & Redis", `${sm.kafkaBrokers || 0} broker · ${sm.kafkaTopics || 0} topics`, `Redis: ${sm.redisClients || 0} clients · ${sm.redisMemoryMiB || 0} MiB`),
        kpiCard("Longhorn Storage", `${sm.longhornHealthy || 0} / ${sm.longhornVolumes || 0} Healthy`, `${sm.longhornDiskUsedGiB || 0} / ${sm.longhornDiskCapacityGiB || 0} GiB disk`),
      ));
      if (logTel && logTel.available) {
        const es = logTel.elasticsearch || {};
        const fb = logTel.fluentbit || {};
        const esTone = es.color === "green" ? "pill-ok" : (es.color === "yellow" ? "pill-warn" : "pill-err");
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live Elasticsearch & Fluent Bit Logging Pipeline Telemetry" }),
              el("div", { class: "card-sub", text: `Cluster ${(es.color || "unknown").toUpperCase()} · ${es.activeShards || 0} active shards (${es.unassignedShards || 0} unassigned) · Fluent Bit ${fb.recordsPerSec || 0} rec/s (${fb.throughputKiBs || 0} KiB/s)` }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${esTone}`, text: `ES ${(es.color || "unknown").toUpperCase()}` }),
              el("span", { class: `pill ${(fb.outputErrors1h || 0) === 0 && (fb.droppedRecords1h || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: `Drops: ${fb.droppedRecords1h || 0} · Errors: ${fb.outputErrors1h || 0}` }),
            ),
          ),
          el("div", { class: "kpi-grid", style: "margin-bottom:10px" },
            kpiCard("Indexed Documents", (es.totalDocs || 0).toLocaleString(), `${es.indexingDocsPerSec || 0} docs/s live indexing`),
            kpiCard("ES JVM Heap", es.jvmHeapPct != null ? `${es.jvmHeapPct}%` : "—", es.jvmHeapUsedMiB != null ? `${es.jvmHeapUsedMiB} / ${es.jvmHeapMaxMiB} MiB` : "JVM heap pool"),
            kpiCard("ES Data Volume", es.dataUsedPct != null ? `${es.dataUsedPct}%` : "—", es.dataUsedGiB != null ? `${es.dataUsedGiB} / ${es.dataSizeGiB} GiB (${es.dataAvailGiB} free)` : "Data filesystem"),
            kpiCard("Fluent Bit Pipeline", `${fb.recordsPerSec || 0} rec/s`, `${fb.throughputKiBs || 0} KiB/s · ${(fb.outputs || []).length} output(s)`),
          ),
          (fb.outputs && fb.outputs.length) ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
            ...fb.outputs.map((o) => el("span", { class: "pill pill-muted mono", text: `${o.output}: ${o.recordsPerSec} rec/s` })),
          ) : null,
        ));
      }
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Datastore Health Matrix" }),
            el("div", { class: "card-sub", text: `Direct Prometheus exporter probes (${formatDate(ds.checkedAt)}).` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup Policies",
              onclick: () => openLonghornRecurringJobsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Pod Mounts Audit",
              onclick: () => openPodVolumeMountsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "StorageClasses",
              onclick: () => openStorageClassesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Thin Replicas",
              onclick: () => openLonghornReplicasModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup Footprint",
              onclick: () => openBackupFootprintModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PVC Growth Runway",
              onclick: async () => {
                const fSlot = el("div", { class: "card-sub", text: "Computing 7d linear storage growth rates and days until 85% full per PVC…" });
                openModal("Live PVC Storage Growth Runway (Days to 85% Full)", fSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/forecast");
                  const sm = res.summary || {};
                  const rows = res.pvcs || [];
                  fSlot.textContent = "";
                  fSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("PVCs Analyzed", String(sm.pvcsAnalyzed || 0), `${sm.growingPvcs || 0} growing (>10 MiB/d)`),
                    kpiCard("Critical / Watch", `${sm.criticalCount || 0} / ${sm.watchCount || 0}`, "Fill runway threshold 85%"),
                  ));
                  fSlot.appendChild(buildTable(["Namespace / PVC", "Used / Cap GiB", "Used %", "Growth / day", "Days to 85%", "Status"], rows.slice(0, 35).map((p) => [
                    el("strong", { class: "mono", style: "font-size:12px", text: `${p.namespace}/${p.pvc}` }),
                    `${p.usedGiB} / ${p.capacityGiB}`,
                    `${p.usedPct}%`,
                    `${p.growthGiBPerDay >= 0 ? "+" : ""}${p.growthGiBPerDay} GiB`,
                    p.daysTo85Pct != null ? `${p.daysTo85Pct}d` : "stable",
                    el("span", { class: `pill ${p.status === "healthy" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])));
                } catch (e) {
                  fSlot.textContent = "";
                  fSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "NVMe IOPS & Latency",
              onclick: async () => {
                const iSlot = el("div", { class: "card-sub", text: "Querying live bare-metal NVMe/SSD IOPS, read/write latency ms, and I/O utilization…" });
                openModal("Live Bare-Metal Storage IOPS & Latency Profiler", iSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/iops");
                  const sm = res.summary || {};
                  const devs = res.devices || [];
                  iSlot.textContent = "";
                  iSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Total IOPS", String(sm.totalIops ?? 0), `${sm.devicesCount || 0} block device(s)`),
                    kpiCard("Peak I/O Util / W-Lat", `${sm.maxIoUtilPct ?? 0}%`, `Max write latency: ${sm.maxWriteLatencyMs ?? 0} ms`),
                  ));
                  iSlot.appendChild(devs.length ? buildTable(["Device", "Read IOPS", "Write IOPS", "Read ms", "Write ms", "I/O Util %", "Status"], devs.map((d) => [
                    cellMono(d.device, true),
                    String(d.readIops), String(d.writeIops), `${d.readLatencyMs}`, `${d.writeLatencyMs}`, `${d.ioUtilPct}%`,
                    el("span", { class: `pill ${d.status === "healthy" ? "pill-ok" : (d.status === "watch" ? "pill-warn" : "pill-err")}`, text: d.status }),
                  ])) : el("div", { class: "callout info", text: "No NVMe/SSD block device metrics reported." }));
                } catch (e) {
                  iSlot.textContent = "";
                  iSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Ephemeral Disk Top-Pods",
              onclick: async () => {
                const eSlot = el("div", { class: "card-sub", text: "Querying top 20 pods consuming node ephemeral rootfs/EmptyDir storage…" });
                openModal("Live Pod Ephemeral Storage Pressure (Anti-Eviction)", eSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/ephemeral");
                  eSlot.textContent = "";
                  if (!res || !res.available) {
                    eSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Ephemeral storage telemetry unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const podsE = res.pods || [];
                  eSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Top Pod Usage", `${sm.topPodMiB ?? 0} MiB`, `${sm.podsObserved || 0} pods measured`),
                    kpiCard("Over 1 GiB / 5 GiB", `${sm.over1GiB || 0} / ${sm.over5GiB || 0}`, `Total top: ${sm.totalTopEphemeralMiB ?? 0} MiB`),
                  ));
                  eSlot.appendChild(podsE.length ? buildTable(["Namespace", "Pod", "Ephemeral Used", "Status"], podsE.map((p) => [
                    el("span", { class: "pill pill-muted mono", text: p.namespace }),
                    el("strong", { class: "mono", style: "font-size:12px", text: p.pod }),
                    el("span", { class: "mono", text: `${p.usedMiB} MiB` }),
                    el("span", { class: `pill ${p.status === "ok" ? "pill-ok" : (p.status === "watch" ? "pill-warn" : "pill-err")}`, text: p.status }),
                  ])) : el("div", { class: "callout ok", text: "Zero high ephemeral disk usage pods detected." }));
                } catch (e) {
                  eSlot.textContent = "";
                  eSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Saturation Advisor",
            onclick: async () => {
              const sSlot = el("div", { class: "card-sub", text: "Analyzing live PostgreSQL, Redis, and Elasticsearch saturation telemetry…" });
              openModal("Live Datastore Saturation & Tuning Advisor", sSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/datastores/saturation");
                sSlot.textContent = "";
                if (!res || !res.available) {
                  sSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Saturation advisor unavailable." }));
                  return;
                }
                const smS = res.summary || {};
                const sigs = res.signals || [];
                sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Overall Posture", (res.overallStatus || "healthy").toUpperCase(), `${smS.signalsTotal || 0} datastore signals`),
                  kpiCard("Healthy Signals", String(smS.healthyCount || 0), `${smS.watchCount || 0} watch · ${smS.criticalCount || 0} critical`),
                ));
                sSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export CSV",
                    onclick: () => downloadCsv("swirl-datastores-saturation.csv", ["Engine", "Metric", "Value", "Status", "Recommendation"], sigs.map((s) => [s.engine, s.metric, s.value, s.status, s.recommendation])),
                  }),
                ));
                sSlot.appendChild(buildTable(["Engine", "Signal", "Live Value", "Status", "Tuning Recommendation"], sigs.map((s) => [
                  el("strong", { text: s.engine }),
                  s.metric,
                  el("span", { class: "mono", style: "font-size:12px", text: s.value }),
                  el("span", { class: `pill ${s.status === "healthy" ? "pill-ok" : (s.status === "watch" ? "pill-warn" : "pill-err")}`, text: s.status }),
                  el("span", { style: "font-size:12px;color:var(--muted)", text: s.recommendation }),
                ])));
              } catch (e) {
                sSlot.textContent = "";
                sSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          ),
        ),
        buildTable(["Datastore", "Status", "Live Telemetry"], svcs.map((s) => [
          el("strong", { text: s.name }),
          el("span", { class: `pill ${s.up ? "pill-ok" : "pill-err"}`, text: s.up ? "UP" : "DOWN" }),
          cellMono(s.detail),
        ])),
      ));
      slot.appendChild(el("div", { class: "grid-2", style: "margin-bottom:14px" },
        el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `PostgreSQL Live Databases (${pgDbs.length})` }),
              el("div", { class: "card-sub", text: `Pool: ${sm.postgresConnections || 0}/${sm.postgresMaxConnections || "?"} (${sm.postgresConnPct ?? "—"}%) · Cache Hit: ${sm.postgresCacheHitPct != null ? `${sm.postgresCacheHitPct}%` : "—"} · ${sm.postgresTxPerSec != null ? `${sm.postgresTxPerSec} tx/s` : "—"} · Deadlocks: ${sm.postgresDeadlocks ?? 0}` }),
            ),
          ),
          pgDbs.length ? buildTable(["Database", "Size", "Active Conns"], pgDbs.map((d) => [
            cellMono(d.database, true),
            `${d.sizeMiB} MiB`,
            String(d.activeConnections),
          ])) : el("div", { class: "card-sub", text: "No PostgreSQL metrics reported." }),
        ),
        el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Kafka Consumer Groups (${kfGroups.length}) & Topics (${kfTopics.length})` })),
          kfGroups.length ? buildTable(["Consumer Group", "Lag"], kfGroups.map((g) => [
            cellMono(g.group),
            el("span", { class: `pill ${g.lag > 100 ? "pill-warn" : "pill-ok"}`, text: String(g.lag) }),
          ])) : el("div", { class: "card-sub", text: "No active Kafka consumer groups reported." }),
          kfTopics.length ? el("div", { style: "margin-top:12px" }, buildTable(["Topic", "Partitions"], kfTopics.map((tp) => [
            cellMono(tp.topic),
            String(tp.partitions),
          ]))) : null,
        ),
      ));
      const vNsSet = Array.from(new Set(lhVols.map((v) => v.namespace).filter(Boolean))).sort();
      const vNsSel = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All namespaces" }),
        ...vNsSet.map((n) => el("option", { value: n, text: n })),
      );
      const vSlot = el("div");
      function paintVols() {
        const nf = vNsSel.value;
        const rows = lhVols.filter((v) => !nf || v.namespace === nf);
        vSlot.textContent = "";
        vSlot.appendChild(rows.length ? buildTable(["Namespace", "PVC", "Robustness", "Actual / Provisioned", "FS Used / Fill Runway", "Node"], rows.map((v) => {
          const fsPct = v.fsUsedPct != null ? v.fsUsedPct : v.usedPct;
          const rwDays = v.daysUntilFull;
          const hotVol = (fsPct >= 75) || (rwDays != null && rwDays <= 14);
          return [
            el("span", { class: "pill pill-muted", text: v.namespace || "—" }),
            cellMono(v.pvc || v.volume, true),
            el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : (v.robustness === "degraded" ? "pill-warn" : "pill-err")}`, text: v.robustness }),
            `${v.actualGiB} / ${v.capacityGiB} GiB`,
            el("div", { style: "min-width:130px" },
              meter(v.fsUsedGiB != null ? v.fsUsedGiB : v.actualGiB, v.capacityGiB || 1),
              el("div", { class: `mono ${hotVol ? "pill pill-warn" : ""}`, style: "font-size:11px;margin-top:2px", text: `${fsPct}%${rwDays != null ? ` · ${rwDays}d runway` : ""}` }),
            ),
            cellMono(v.node || "—"),
          ];
        })) : el("div", { class: "card-sub", text: "No Longhorn volumes match this filter." }));
      }
      vNsSel.addEventListener("change", paintVols);
      paintVols();
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Longhorn Persistent Volumes (${lhVols.length})` }),
            el("div", { class: "card-sub", text: `Live replica robustness, filesystem fill %, and predicted fill runway (${sm.longhornDegraded || 0} degraded${sm.minVolumeDaysUntilFull != null ? ` · shortest runway: ${sm.minVolumeDaysUntilFull}d` : ""}).` }),
          ),
          el("div", { class: "page-actions" },
            vNsSel,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-longhorn-volumes.csv", ["Namespace", "PVC", "Volume", "Robustness", "ActualGiB", "CapacityGiB", "FsUsedGiB", "FsUsedPct", "DaysUntilFull", "Node"], lhVols.map((v) => [v.namespace, v.pvc, v.volume, v.robustness, v.actualGiB, v.capacityGiB, v.fsUsedGiB ?? "", v.fsUsedPct ?? v.usedPct, v.daysUntilFull ?? "", v.node])),
            }),
          ),
        ),
        vSlot,
      ));
      const pvcCard = el("div", { class: "card", style: "margin-top:14px;display:none" });
      slot.appendChild(pvcCard);
      apiGet("/v1/live/storage/pvcs").then((pvcRes) => {
        if (!pvcRes || !pvcRes.available || !(pvcRes.pvcs || []).length) return;
        const ps = pvcRes.summary || {};
        const rows = pvcRes.pvcs || [];
        pvcCard.style.display = "";
        pvcCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live All-Cluster PersistentVolumeClaims & Inode Health (${ps.pvcsTotal || rows.length} PVCs)` }),
            el("div", { class: "card-sub", text: `${ps.totalUsedGiB ?? 0} / ${ps.totalCapacityGiB ?? 0} GiB used · >=75% byte fill: ${ps.highFillCount || 0} · >=75% inode fill: ${ps.highInodeCount || 0} · <=14d runway: ${ps.shortRunwayCount || 0}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export PVC CSV",
            onclick: () => downloadCsv("swirl-live-pvcs-inodes.csv", ["Namespace", "PVC", "StorageClass", "UsedGiB", "CapacityGiB", "UsedPct", "InodeUsedPct", "DaysUntilFull"], rows.map((p) => [p.namespace, p.name, p.storageClass, p.usedGiB ?? "", p.capacityGiB ?? "", p.usedPct ?? "", p.inodeUsedPct ?? "", p.daysUntilFull ?? ""])),
          }),
        ));
        pvcCard.appendChild(buildTable(["Namespace", "PVC", "Used / Capacity", "Byte Fill", "Inode Fill", "Runway"], rows.slice(0, 40).map((p) => [
          el("span", { class: "pill pill-muted mono", text: p.namespace }),
          el("div", null, cellMono(p.name, true), p.storageClass ? el("div", { class: "mono card-sub", text: p.storageClass }) : null),
          p.usedGiB != null ? el("span", { class: "mono", text: `${p.usedGiB} / ${p.capacityGiB} GiB` }) : (p.capacity || "—"),
          p.usedPct != null ? el("span", { class: `pill ${p.usedPct >= 85 ? "pill-err" : (p.usedPct >= 70 ? "pill-warn" : "pill-ok")} mono`, text: `${p.usedPct}%` }) : "—",
          p.inodeUsedPct != null ? el("span", { class: `pill ${p.inodeUsedPct >= 80 ? "pill-warn" : "pill-muted"} mono`, text: `${p.inodeUsedPct}%` }) : "—",
          p.daysUntilFull != null ? el("span", { class: `pill ${p.daysUntilFull <= 7 ? "pill-err" : (p.daysUntilFull <= 14 ? "pill-warn" : "pill-ok")} mono`, text: `${p.daysUntilFull}d` }) : "—",
        ])));
      }).catch(() => {});
      return;
    }

    if (state.liveTab === "pipelines") {
      const [plRes, runRes, doraRes] = await Promise.all([
        apiGet("/v1/live/gitlab/pipelines").catch(() => ({ available: false, pipelines: [], summary: {} })),
        apiGet("/v1/live/gitlab/runners").catch(() => ({ available: false, summary: {}, runners: [] })),
        apiGet("/v1/live/dora/metrics").catch(() => ({ available: false })),
      ]);
      if (doraRes && doraRes.available) {
        const df = doraRes.deploymentFrequency || {};
        const lt = doraRes.leadTime || {};
        const cf = doraRes.changeFailureRate || {};
        const rl = doraRes.reliability || {};
        const tierPill = (tr) => tr === "Elite" ? "pill-ok" : (tr === "High" ? "pill-info" : (tr === "Medium" ? "pill-warn" : "pill-err"));
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: "Live DORA Engineering & Delivery Velocity Scorecard" }),
              el("div", { class: "card-sub", text: "Computed live from Argo CD deployment history, GitLab CI pipelines, and Prometheus 6h synthetic SLOs." }),
            ),
            el("div", { class: "page-actions" },
              el("span", { class: `pill ${tierPill(doraRes.overallTier)}`, text: `Overall DORA Tier: ${doraRes.overallTier || "—"}` }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Release Tags",
                onclick: async () => {
                  const rSlot = el("div", { class: "card-sub", text: "Loading latest SemVer release tags across sovereign GitLab projects…" });
                  openModal("Live GitLab Project Release Tags & Activity", rSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/gitlab/releases");
                    rSlot.textContent = "";
                    if (!res || !res.available) {
                      rSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "GitLab release tags unavailable." }));
                      return;
                    }
                    const sm = res.summary || {};
                    const projs = res.projects || [];
                    rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Projects Scanned", String(sm.projectsScanned || 0), `${sm.taggedProjects || 0} tagged · ${sm.untaggedProjects || 0} untagged`),
                    ));
                    rSlot.appendChild(buildTable(["Project", "Default Branch", "Latest Tag", "Tag Date", "Last Activity"], projs.map((p) => [
                      /^https:\/\//.test(p.webUrl || "") ? el("a", { href: p.webUrl, target: "_blank", rel: "noopener noreferrer", text: p.pathWithNamespace || p.name }) : el("strong", { text: p.pathWithNamespace || p.name }),
                      cellMono(p.defaultBranch),
                      el("span", { class: `pill ${p.latestTag ? "pill-ok" : "pill-muted"} mono`, text: p.latestTag || "untagged" }),
                      p.latestTagDate ? formatDate(p.latestTagDate) : "—",
                      p.lastActivityAt ? formatDate(p.lastActivityAt) : "—",
                    ])));
                  } catch (e) {
                    rSlot.textContent = "";
                    rSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "CI Failure Forensics",
                onclick: async () => {
                  const fSlot = el("div", { class: "card-sub", text: "Analyzing recent GitLab CI pipeline success rates and failed branches…" });
                  openModal("Live GitLab CI Failure & Flaky Project Forensics", fSlot, [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const res = await apiGet("/v1/live/gitlab/ci/failures");
                    fSlot.textContent = "";
                    if (!res || !res.available) {
                      fSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "GitLab CI failure forensics unavailable." }));
                      return;
                    }
                    const smF = res.summary || {};
                    const projs = res.projects || [];
                    const fails = res.recentFailures || [];
                    fSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Overall CI Pass Rate", `${smF.overallSuccessRatePct ?? 100}%`, `${smF.pipelinesScanned || 0} recent pipelines`),
                      kpiCard("Failed Pipelines", String(smF.failedCount || 0), `${smF.projectsTracked || 0} projects scanned`),
                    ));
                    if (projs.length) {
                      fSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Per-Project CI Success Rate" }));
                      fSlot.appendChild(buildTable(["Project", "Pass Rate", "Success", "Failed", "Canceled"], projs.map((p) => [
                        cellMono(p.project, true),
                        el("span", { class: `pill ${p.successRatePct >= 90 ? "pill-ok" : (p.successRatePct >= 75 ? "pill-warn" : "pill-err")} mono`, text: `${p.successRatePct}%` }),
                        String(p.success),
                        el("span", { class: `pill ${p.failed > 0 ? "pill-err" : "pill-ok"} mono`, text: String(p.failed) }),
                        String(p.canceled),
                      ])));
                    }
                    if (fails.length) {
                      fSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Recent Failed Pipelines" }));
                      fSlot.appendChild(buildTable(["Pipeline", "Project", "Ref / SHA", "Timestamp"], fails.slice(0, 15).map((f) => [
                        /^https:\/\//.test(f.webUrl || "") ? el("a", { href: f.webUrl, target: "_blank", rel: "noopener noreferrer", text: `#${f.id}` }) : `#${f.id}`,
                        cellMono(f.project, true),
                        el("span", { class: "mono", text: `${f.ref} @ ${f.sha}` }),
                        formatDate(f.createdAt),
                      ])));
                    }
                  } catch (e) {
                    fSlot.textContent = "";
                    fSlot.appendChild(renderActionableError(e));
                  }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Export JSON",
                onclick: () => downloadFile("swirl-dora-metrics.json", JSON.stringify(doraRes, null, 2), "application/json"),
              }),
            ),
          ),
          el("div", { class: "kpi-grid" },
            kpiCard("Deployment Frequency", `${df.deploys7d || 0} / 7d (${df.deploysPerDay ?? 0}/day)`, `Tier: ${df.tier || "—"} · ${df.deploys30d || 0} in 30d`),
            kpiCard("CI Lead Time (Avg)", lt.avgCiSeconds != null ? `${Math.round(lt.avgCiSeconds)}s` : "—", `Tier: ${lt.tier || "—"} · P95 ${lt.p95CiSeconds != null ? `${Math.round(lt.p95CiSeconds)}s` : "—"} · Argo ${lt.argocdReconcileP95Seconds ?? "—"}s`),
            kpiCard("Change Failure Rate", `${cf.failureRatePct ?? 0}%`, `Tier: ${cf.tier || "—"} · ${cf.failedPipelines || 0} fail / ${cf.evaluatedPipelines || 0} done`),
            kpiCard("SLO Reliability (6h)", rl.avgSlo6hPct != null ? `${rl.avgSlo6hPct}%` : "—", `Tier: ${rl.tier || "—"} · ${rl.endpointsMeetingSlo || 0}/${rl.endpointsTotal || 0} >=99.5%`),
          ),
        ));
      }
      const mrRadarCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(mrRadarCard);
      apiGet("/v1/live/gitlab/mrs/audit").then((mra) => {
        if (!mra || !mra.available) return;
        const ms = mra.summary || {};
        const mrs = mra.mergeRequests || [];
        mrRadarCard.style.display = "";
        mrRadarCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live GitLab Open Merge Requests & Stale MR Radar (${ms.openTotal || 0} open)` }),
            el("div", { class: "card-sub", text: `Stale (>7d): ${ms.staleOver7d || 0} · Draft/WIP: ${ms.draftCount || 0} · Active authors: ${ms.activeAuthors || 0}` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${(ms.staleOver7d || 0) > 0 ? "pill-warn" : "pill-ok"}`, text: (ms.staleOver7d || 0) > 0 ? `${ms.staleOver7d} Stale MR(s)` : "Zero Stale MRs" }),
            mrs.length ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-open-mrs.csv", ["IID", "Title", "Author", "Source", "Target", "AgeDays", "Stale", "Draft"], mrs.map((m) => [m.iid, m.title, m.author, m.sourceBranch, m.targetBranch, m.ageDays ?? "", m.stale ? "yes" : "no", m.draft ? "yes" : "no"])),
            }) : null,
          ),
        ));
        mrRadarCard.appendChild(mrs.length ? buildTable(["MR", "Author", "Branch", "Age", "State"], mrs.slice(0, 15).map((m) => [
          /^https:\/\//.test(m.webUrl || "") ? el("a", { href: m.webUrl, target: "_blank", rel: "noopener noreferrer", text: `!${m.iid} ${m.title}` }) : el("strong", { text: `!${m.iid} ${m.title}` }),
          cellMono(m.author),
          el("span", { class: "mono", style: "font-size:11px", text: `${m.sourceBranch} -> ${m.targetBranch}` }),
          m.ageDays != null ? `${m.ageDays}d` : "—",
          el("span", { class: `pill ${m.stale ? "pill-warn" : (m.draft ? "pill-muted" : "pill-ok")}`, text: m.stale ? "Stale >7d" : (m.draft ? "Draft" : "Active") }),
        ])) : el("div", { class: "callout ok", text: "Zero open Merge Requests across all GitLab repositories — clean review queue!" }));
      }).catch(() => {});
      if (runRes && runRes.available && runRes.summary) {
        const rs = runRes.summary;
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("CI Runner Capacity", `${rs.activeJobs || 0} / ${rs.totalSlots || 0} busy`, `${rs.runnerPools || 0} active runner pool(s)`),
          kpiCard("24h CI Jobs", String(rs.jobs24h || 0), `${rs.passRate24hPct ?? 100}% pass · ${rs.failedJobs24h || 0} failed`),
          kpiCard("Runner Queue P90", rs.queueP90Seconds != null ? `${rs.queueP90Seconds}s` : "—", "6h CI job wait SLI"),
          kpiCard("Live Pipelines", String((plRes.pipelines || []).length), "Recent across platform repos"),
        ));
      }
      if (!plRes.available) {
        slot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: "Live GitLab API credentials not configured." })));
        return;
      }
      const sm = plRes.summary || {};
      const pls = plRes.pipelines || [];
      const projNames = Array.from(new Set(pls.map((p) => p.projectPath))).sort();
      const pSel = el("select", { style: "max-width:220px" },
        el("option", { value: "", text: "All repositories" }),
        ...projNames.map((n) => el("option", { value: n, text: n })),
      );
      const pSlot = el("div");
      const statusBadge = (st) => {
        if (st === "success") return cellPill("success", "ok");
        if (st === "running" || st === "pending" || st === "created") return cellPill(st);
        if (st === "failed") return cellPill("failed", "err");
        return el("span", { class: "pill pill-muted", text: st || "—" });
      };
      function paintPipelines() {
        const pf = pSel.value;
        const rows = pls.filter((p) => !pf || p.projectPath === pf);
        pSlot.textContent = "";
        pSlot.appendChild(rows.length ? buildTable(["Repository", "Pipeline", "Status", "Branch / SHA", "Updated", "Actions"], rows.map((p) => {
          const acts = el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Jobs",
              onclick: async () => {
                const jSlot = el("div", { text: t("loading") });
                openModal(`Pipeline #${p.pipelineId} Jobs — ${p.projectPath}`, jSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const jr = await apiGet(`/v1/live/gitlab/pipelines/${p.projectId}/${p.pipelineId}/jobs`);
                  const jlist = jr.jobs || [];
                  jSlot.textContent = "";
                  jSlot.appendChild(jlist.length ? buildTable(["Stage", "Job", "Status", "Duration", "Log"], jlist.map((j) => [
                    j.stage,
                    cellMono(j.name, true),
                    statusBadge(j.status),
                    `${j.durationSeconds || 0}s`,
                    el("div", { class: "page-actions" },
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Trace",
                        onclick: async () => {
                          const tPre = el("pre", { class: "code-box", style: "max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word", text: t("loading") });
                          openModal(`CI Job Log — ${j.name} (#${j.id})`, tPre, [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(tPre.textContent || "", `${j.name} trace`) }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                          try {
                            const tr = await apiGet(`/v1/live/gitlab/projects/${p.projectId}/jobs/${j.id}/trace`);
                            tPre.textContent = tr.trace || "(empty job trace)";
                            tPre.scrollTop = tPre.scrollHeight;
                          } catch (err) { tPre.textContent = `Error: ${err.message}`; }
                        },
                      }),
                      j.webUrl && /^https:\/\//.test(j.webUrl)
                        ? el("a", { href: j.webUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "GitLab" })
                        : null,
                    ),
                  ])) : el("div", { class: "card-sub", text: "No jobs reported for this pipeline." }));
                } catch (e) { jSlot.textContent = ""; jSlot.appendChild(renderActionableError(e)); }
              },
            }),
          );
          if (p.webUrl && /^https:\/\//.test(p.webUrl)) {
            acts.appendChild(el("a", { href: p.webUrl, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm", text: "View" }));
          }
          if (p.status === "running" || p.status === "pending" || p.status === "created") {
            acts.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Cancel",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/pipelines/${encodeURIComponent(p.projectId)}/${encodeURIComponent(p.pipelineId)}/cancel`, {});
                  toast(`Canceled pipeline #${r.pipelineId} (${r.status})`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.status === "failed" || p.status === "canceled") {
            acts.appendChild(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Retry",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/pipelines/${encodeURIComponent(p.projectId)}/${encodeURIComponent(p.pipelineId)}/retry`, {});
                  toast(`Retried pipeline #${r.pipelineId} (${r.status})`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          return [
            el("strong", { text: p.projectPath }),
            el("span", { class: "mono", text: `#${p.pipelineId}` }),
            statusBadge(p.status),
            el("span", { class: "mono", text: `${p.ref} · ${p.sha}` }),
            formatDate(p.updatedAt || p.createdAt),
            acts,
          ];
        })) : el("div", { class: "card-sub", text: "No matching pipelines." }));
      }
      pSel.addEventListener("change", paintPipelines);
      paintPipelines();

      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Recent Pipelines", String(sm.total || 0), `Group: ${plRes.group || "—"}`),
        kpiCard("Passing", String(sm.success || 0), "status=success"),
        kpiCard("Running / Pending", String(sm.running || 0), "Active CI runners"),
        kpiCard("Failed", String(sm.failed || 0), sm.failed ? "1-click retry ready" : "0 failed pipelines"),
      ));
      const projMap = new Map();
      for (const p of pls) {
        if (p.projectId && p.projectPath && !projMap.has(p.projectId)) projMap.set(p.projectId, p.projectPath);
      }
      const runPipeBtn = el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "+ Run Pipeline",
        onclick: () => {
          const rSel = el("select", null, ...Array.from(projMap.entries()).map(([pid, ppath]) => el("option", { value: String(pid), text: ppath })));
          const refIn = el("input", { type: "text", class: "mono", value: "main", placeholder: "main / branch / tag" });
          const errS = el("div");
          openModal("Trigger Live GitLab CI/CD Pipeline", el("div", null,
            errS,
            el("div", { class: "field" }, el("label", { text: "Repository" }), rSel),
            el("div", { class: "field" }, el("label", { text: "Branch or Tag (ref)" }), refIn),
          ), [
            el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
            el("button", {
              class: "btn btn-primary",
              type: "button",
              text: "Run Pipeline Now",
              onclick: async () => {
                errS.textContent = "";
                try {
                  const r = await apiRequest("POST", `/v1/live/gitlab/projects/${encodeURIComponent(rSel.value)}/pipeline`, { ref: refIn.value.trim() || "main" });
                  closeModal();
                  toast(`Triggered pipeline #${r.pipelineId} on ${r.ref} (${r.status})`, "ok");
                  renderView();
                } catch (e) { errS.appendChild(renderActionableError(e)); }
              },
            }),
          ]);
        },
      });
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live GitLab CI/CD Pipelines (${pls.length})` }),
            el("div", { class: "card-sub", text: "Real-time CI pipeline runs across all platform & application repositories in GitLab." }),
          ),
          el("div", { class: "page-actions" },
            pSel,
            projMap.size ? runPipeBtn : null,
          ),
        ),
        pSlot,
      ));

      const mrRes = await apiGet("/v1/live/gitlab/merge-requests").catch(() => ({ available: false, mergeRequests: [] }));
      if (mrRes && mrRes.available) {
        const mrs = mrRes.mergeRequests || [];
        slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Open GitLab Merge Requests (${mrs.length})` }),
              el("div", { class: "card-sub", text: "Active GitOps & application change proposals across the platform group." }),
            ),
            mrs.length ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-open-mrs.csv", ["IID", "Title", "SourceBranch", "TargetBranch", "Author", "URL"], mrs.map((m) => [m.iid, m.title, m.sourceBranch, m.targetBranch, m.author, m.webUrl])),
            }) : null,
          ),
          mrs.length ? buildTable(["MR", "Title", "Branches", "Author", "Action"], mrs.map((m) => [
            el("span", { class: "mono", text: `!${m.iid}` }),
            el("strong", { text: m.title }),
            el("span", { class: "mono", style: "font-size:12px", text: `${m.sourceBranch} → ${m.targetBranch}` }),
            m.author || "—",
            m.webUrl && /^https:\/\//.test(m.webUrl)
              ? el("a", { class: "btn btn-sm", href: m.webUrl, target: "_blank", rel: "noopener noreferrer", text: "Open MR ↗" })
              : "—",
          ])) : el("div", { class: "card-sub", text: "Zero open Merge Requests in the group." }),
        ));
      }

      const regRes = await apiGet("/v1/live/gitlab/registry").catch(() => ({ available: false, repositories: [] }));
      if (regRes && regRes.available) {
        const repos = regRes.repositories || [];
        const gc = regRes.onlineGc || {};
        const hideCache = el("input", { type: "checkbox", checked: true });
        const regSlot = el("div");
        function paintRepos() {
          const rows = repos.filter((r) => !hideCache.checked || !r.isCache);
          regSlot.textContent = "";
          regSlot.appendChild(rows.length ? buildTable(["OCI Repository", "Type", "Location", "Action"], rows.map((r) => [
            cellMono(r.path, true),
            el("span", { class: `pill ${r.isCache ? "pill-muted" : "pill-ok"}`, text: r.isCache ? "build cache" : "image" }),
            el("span", { class: "mono", style: "font-size:12px", text: r.location }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Tags",
              onclick: async () => {
                const tSlot = el("div", { text: t("loading") });
                openModal(`OCI Tags — ${r.path}`, tSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const tr = await apiGet(`/v1/live/gitlab/registry/${r.projectId}/${r.id}/tags`);
                  const tlist = tr.tags || [];
                  tSlot.textContent = "";
                  tSlot.appendChild(tlist.length ? buildTable(["Tag", "Full OCI Reference", "Copy"], tlist.map((tg) => [
                    cellMono(tg.name, true),
                    el("span", { class: "mono", style: "font-size:12px", text: tg.location }),
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(tg.location, tg.name) }),
                  ])) : el("div", { class: "card-sub", text: "No tags currently stored in this repository." }));
                } catch (e) { tSlot.textContent = ""; tSlot.appendChild(renderActionableError(e)); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No container repositories match this filter." }));
        }
        hideCache.addEventListener("change", paintRepos);
        paintRepos();
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Live Sovereign Container Registry (${regRes.appRepoCount || 0} images · ${regRes.cacheRepoCount || 0} caches)` }),
              el("div", { class: "card-sub", text: gc.metricsAvailable ? `Online GC active · ${gc.onlineGcRunsTotal || 0} GC sweeps recorded by Prometheus.` : "GitLab Container Registry repositories and published OCI tags." }),
            ),
            el("div", { class: "page-actions" },
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Audit Usage vs Cluster",
                onclick: async () => {
                  const holder = el("div", { class: "card-sub", text: "Cross-referencing Container Registry repositories against running Kubernetes pods…" });
                  let cachedRh = null;
                  openModal("Sovereign Container Registry Hygiene Audit", holder, [
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => {
                        if (!cachedRh) return;
                        downloadCsv("swirl-registry-hygiene.csv", ["Repository", "Status", "ActivePods", "Location"], (cachedRh.repositories || []).map((r) => [r.path, r.status, r.activePodCount, r.location]));
                      },
                    }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const rh = await apiGet("/v1/live/gitlab/registry/hygiene");
                    cachedRh = rh;
                    const sm = rh.summary || {};
                    holder.textContent = "";
                    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                      kpiCard("Active App Repos", String(sm.activeAppRepos || 0), `${sm.activeClusterPodsUsingRegistry || 0} running pods`),
                      kpiCard("Unused App Repos", String(sm.unusedAppRepos || 0), "Cleanup review candidates"),
                      kpiCard("Build Cache Repos", String(sm.cacheRepos || 0), `${sm.repositoriesTotal || 0} total`),
                    ));
                    holder.appendChild(buildTable(["Repository", "Status", "Running Pods", "Location"], (rh.repositories || []).map((r) => [
                      cellMono(r.path, true),
                      el("span", { class: `pill ${r.status === "active-in-cluster" ? "pill-ok" : (r.status === "unused-in-cluster" ? "pill-warn" : "pill-muted")}`, text: r.status }),
                      cellMono(String(r.activePodCount)),
                      el("span", { class: "mono", style: "font-size:11px", text: r.location }),
                    ])));
                  } catch (e) {
                    holder.textContent = "";
                    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit registry" }));
                  }
                },
              }),
              el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px" }, hideCache, "Hide build caches"),
              gc.metricsAvailable ? el("span", { class: `pill ${gc.registryUp ? "pill-ok" : "pill-err"}`, text: gc.registryUp ? "Registry UP" : "Registry DOWN" }) : null,
            ),
          ),
          regSlot,
        ));
      }
      return;
    }

    if (state.liveTab === "argocd") {
      const apps = argo.applications || [];
      const argoMet = await apiGet("/v1/live/argocd/metrics").catch(() => ({ available: false, summary: {} }));
      if (argoMet && argoMet.available && argoMet.summary) {
        const am = argoMet.summary;
        slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
          kpiCard("GitOps Reconcile P95", am.reconcileP95Seconds != null ? `${am.reconcileP95Seconds}s` : "—", `${am.reconcilePerSec ?? 0} reconciles/s`),
          kpiCard("Git Fetch P95", am.gitFetchP95Ms != null ? `${am.gitFetchP95Ms} ms` : "—", `${am.gitFailures24h || 0} ls-remote failures (24h)`),
          kpiCard("24h GitOps Syncs", `${am.syncsSucceeded24h || 0} OK / ${am.syncsFailed24h || 0} Fail`, "Argo CD controller sync ledger"),
          kpiCard("Kube API P95", am.kubectlP95Ms != null ? `${am.kubectlP95Ms} ms` : "—", "Controller kubectl request latency"),
        ));
      }
      const outOfSyncApps = apps.filter((a) => a.syncStatus !== "Synced");
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Argo CD GitOps Fleet (${apps.length})` }),
            el("div", { class: "card-sub", text: "Live argoproj.io/v1alpha1 Applications in infra. Hard Refresh & Sync reconciles directly from Git." }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${outOfSyncApps.length === 0 ? "pill-ok" : "pill-warn"}`, text: outOfSyncApps.length === 0 ? `All ${apps.length} Synced` : `${outOfSyncApps.length} OutOfSync` }),
            outOfSyncApps.length > 0 ? el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: `Sync All OutOfSync (${outOfSyncApps.length})`,
              onclick: () => {
                const body = el("div", null,
                  el("div", { class: "callout warn", style: "margin-bottom:10px", text: `This will trigger an audited Hard Refresh & Sync (no pruning) for ${outOfSyncApps.length} OutOfSync Argo CD Application(s). Release freezes are enforced.` }),
                  buildTable(["Application", "Sync", "Health", "Revision"], outOfSyncApps.map((a) => [
                    el("strong", { text: a.name }),
                    cellPill(a.syncStatus, "warn"),
                    el("span", { class: `pill ${a.healthStatus === "Healthy" ? "pill-ok" : "pill-warn"}`, text: a.healthStatus }),
                    cellMono(a.revision || "?"),
                  ])),
                );
                openModal("Confirm Batch Argo CD Sync (OutOfSync Apps)", body, [
                  el("button", {
                    class: "btn btn-primary",
                    type: "button",
                    text: `Trigger Sync (${outOfSyncApps.length})`,
                    onclick: async () => {
                      try {
                        const r = await apiRequest("POST", "/live/argocd/sync-outofsync", { dryRun: false });
                        closeModal();
                        toast(`Batch synced ${r.syncedCount || 0} OutOfSync app(s)${r.failedCount ? ` (${r.failedCount} failed)` : ""}`, r.failedCount ? "warn" : "ok");
                        renderView();
                      } catch (e) { toast(e.message, "err"); }
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }) : null,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Deploy Velocity",
              onclick: async () => {
                const vSlot = el("div", { class: "card-sub", text: "Computing per-application GitOps deployment velocity from Argo CD history…" });
                openModal("Live Argo CD GitOps Deployment Velocity (24h / 7d / 30d)", vSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/argocd/velocity");
                  const sm = res.summary || {};
                  const rows = res.applications || [];
                  vSlot.textContent = "";
                  vSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Deploys (24h / 7d / 30d)", `${sm.deploys24h || 0} / ${sm.deploys7d || 0} / ${sm.deploys30d || 0}`, `${sm.activeApps7d || 0} active apps (7d)`),
                  ));
                  vSlot.appendChild(buildTable(["Application", "24h", "7d", "30d", "Revision", "Last Deployed"], rows.map((a) => [
                    el("strong", { text: a.application }),
                    String(a.deploys24h), String(a.deploys7d), String(a.deploys30d),
                    cellMono(a.revision || "—"),
                    a.lastDeployedAt ? formatDate(a.lastDeployedAt) : "—",
                  ])));
                } catch (e) {
                  vSlot.textContent = "";
                  vSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Fleet Drift Audit",
              onclick: async () => {
                const dSlot = el("div", { class: "card-sub", text: "Auditing every Argo CD managed Kubernetes resource across the fleet…" });
                openModal("Live Argo CD Fleet-Wide GitOps Resource Drift Audit", dSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/argocd/drift");
                  dSlot.textContent = "";
                  if (!res || !res.available) {
                    dSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Fleet drift audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.driftedResources || [];
                  dSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Fleet Sync Ratio", `${sm.fleetSyncPct ?? 100}%`, `${sm.resourcesSynced || 0} / ${sm.resourcesTotal || 0} resources Synced`),
                    kpiCard("Fleet Health Ratio", `${sm.fleetHealthPct ?? 100}%`, `${sm.resourcesUnhealthy || 0} unhealthy resource(s)`),
                    kpiCard("OutOfSync Resources", String(sm.resourcesOutOfSync || 0), `${sm.applicationsSynced || 0}/${sm.applicationsTotal || 0} apps Synced`),
                  ));
                  if (rows.length) {
                    dSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export Drift CSV",
                        onclick: () => downloadCsv("swirl-argocd-fleet-drift.csv", ["Application", "Kind", "Namespace", "Name", "SyncStatus", "HealthStatus", "Message"], rows.map((r) => [r.application, r.kind, r.namespace, r.name, r.syncStatus, r.healthStatus, r.healthMessage])),
                      }),
                    ));
                    dSlot.appendChild(buildTable(["Application", "Kind", "Namespace / Name", "Sync", "Health", "Tree"], rows.slice(0, 60).map((r) => [
                      el("strong", { text: r.application }),
                      el("span", { class: "mono", style: "font-size:12px", text: r.kind }),
                      el("span", { class: "mono", style: "font-size:12px", text: `${r.namespace ? `${r.namespace}/` : ""}${r.name}` }),
                      el("span", { class: `pill ${r.syncStatus === "Synced" ? "pill-ok" : "pill-warn"}`, text: r.syncStatus }),
                      el("span", { class: `pill ${r.healthStatus === "Healthy" || r.healthStatus === "None" ? "pill-ok" : "pill-err"}`, text: r.healthStatus }),
                      el("button", { class: "btn btn-sm", type: "button", text: "Tree", onclick: () => openLiveArgocdDetailsModal(r.application) }),
                    ])));
                  } else {
                    dSlot.appendChild(el("div", { class: "callout ok", text: `100% GitOps convergence — all ${sm.resourcesTotal || 0} Kubernetes resources across ${sm.applicationsTotal || 0} Applications are Synced and Healthy.` }));
                  }
                } catch (e) {
                  dSlot.textContent = "";
                  dSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", { class: "btn btn-sm", type: "button", text: "Release Pre-Flight", onclick: openReleasePreflightModal }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-argocd-fleet.csv", ["Application", "Sync", "Health", "TargetRevision", "Revision", "LastSync"], apps.map((a) => [a.name, a.syncStatus, a.healthStatus, a.targetRevision || "HEAD", a.revision || "", a.finishedAt || ""])),
            }),
          ),
        ),
        buildTable(["Application", "Sync", "Health", "Branch / Rev", "Last Sync", "Action"], apps.map((a) => [
          el("strong", { text: a.name }),
          el("span", { class: `pill ${a.syncStatus === "Synced" ? "pill-ok" : "pill-warn"}`, text: a.syncStatus }),
          el("span", { class: `pill ${a.healthStatus === "Healthy" ? "pill-ok" : "pill-warn"}`, text: a.healthStatus }),
          el("div", { style: "display:flex;gap:6px;align-items:center" },
            el("span", { class: "mono", text: `${a.targetRevision || "HEAD"} @ ${a.revision || "?"}` }),
            a.revision ? el("button", { class: "btn btn-sm", type: "button", text: "Copy", onclick: () => copyText(a.revision) }) : null,
          ),
          formatDate(a.finishedAt),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Inspect Resources",
              onclick: () => openLiveArgocdDetailsModal(a.name),
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Hard Refresh & Sync",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/sync`, { sync: true });
                  toast(`Triggered live Argo CD hard refresh & sync on ${a.name}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            (a.history && a.history.length > 1) ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Rollback",
              onclick: () => {
                const body = el("div", null,
                  el("div", { class: "callout warn", style: "margin-bottom:10px", text: `Select a verified prior revision from Argo CD deployment history for ${a.name}.` }),
                  buildTable(["#", "Revision", "Deployed At", "Action"], a.history.map((h) => [
                    String(h.id),
                    cellMono(h.revision),
                    formatDate(h.deployedAt),
                    h.revision === a.revision
                      ? cellPill("Current", "ok")
                      : el("button", {
                        class: "btn btn-sm btn-danger",
                        type: "button",
                        text: "Roll Back Here",
                        onclick: async () => {
                          try {
                            const r = await apiRequest("POST", `/live/argocd/applications/${encodeURIComponent(a.name)}/rollback`, { revision: h.fullRevision || h.revision });
                            closeModal();
                            toast(`Rolled back ${a.name} to ${(r.rolledBackTo || "").slice(0, 12)}`, "warn");
                            renderView();
                          } catch (e) { toast(e.message, "err"); }
                        },
                      }),
                  ])),
                );
                openModal(`Argo CD Deployment History & Rollback — ${a.name}`, body, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }) : null,
          ),
        ])),
      ));
      if (state.me && state.me.live_gitlab) {
        const mrSlot = el("div", { class: "card-sub", text: t("loading") });
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("h3", { class: "card-title", text: "Live Open GitLab Merge Requests" }),
            cellPill("LIVE GITLAB", "ok"),
          ),
          mrSlot,
        ));
        apiGet("/v1/live/gitlab/merge-requests?state=opened").then((res) => {
          const mrs = res.mergeRequests || [];
          mrSlot.textContent = "";
          mrSlot.appendChild(mrs.length ? buildTable(["MR", "Title", "Branch", "Author", "Updated"], mrs.map((m) => [
            el("span", { class: "mono", text: `!${m.iid}` }),
            el("strong", { text: m.title }),
            el("span", { class: "mono", text: `${m.sourceBranch} → ${m.targetBranch}` }),
            m.author || "—",
            formatDate(m.updatedAt),
          ])) : el("div", { class: "card-sub", text: "No open Merge Requests in the GitLab group." }));
        }).catch((e) => { mrSlot.textContent = ""; mrSlot.appendChild(renderActionableError(e)); });
      }
      return;
    }

    if (state.liveTab === "db-access") {
      const dbSlot = el("div", { class: "card-sub", text: t("loading") });
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Layered Per-Person Short-Lived PostgreSQL Access (HashiCorp Vault)" }),
            el("div", { class: "card-sub", text: "Mints 1-hour personal PostgreSQL credentials directly from Vault database/creds/app-*. Non-prod supports Read-Write & Read-Only; Production is strictly Read-Only; platform databases (keycloak, odoo, vaultwarden, etc.) are permanently excluded." }),
          ),
          cellPill("LIVE VAULT DATABASE ENGINE", "ok"),
        ),
        dbSlot,
      ));
      apiGet("/v1/live/db-access/roles").then((res) => {
        dbSlot.textContent = "";
        const roles = res.roles || [];
        if (!res.available) {
          dbSlot.appendChild(el("div", { class: "callout info", text: `Vault database secrets engine unavailable: ${res.reason || "not configured"}` }));
          return;
        }
        if (!roles.length) {
          dbSlot.appendChild(el("div", { class: "callout info", text: "No dynamic Vault app-* database roles configured yet. Run scripts/configure-vault-db-access.py to provision layered roles." }));
          return;
        }
        dbSlot.appendChild(buildTable(
          ["Database", "Environment", "Privilege", "Vault Role", "TTL", "Action"],
          roles.map((r) => [
            cellMono(r.database, true),
            el("span", { class: `pill ${r.environment === "prod" ? "pill-warn" : "pill-info"}`, text: r.environment }),
            el("span", { class: `pill ${r.mode === "rw" ? "pill-ok" : "pill-muted"}`, text: r.privilege }),
            cellMono(r.role),
            `${r.defaultTtl} (max ${r.maxTtl})`,
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Mint 1h Login",
              onclick: async () => {
                try {
                  const cred = await apiRequest("POST", "/v1/live/db-access/issue", { role: r.role });
                  openModal(`Short-Lived PostgreSQL Credentials (Shown Once) — ${cred.database}`, el("div", null,
                    el("div", { class: "callout ok", style: "margin-bottom:10px", text: `Privilege: ${cred.privilege} on ${cred.database} · Expires: ${formatDate(cred.expiresAt)} · Lease: ${cred.leaseId}` }),
                    el("pre", { class: "code-box", text: `Host: postgres.infra.svc.cluster.local:5432\nDatabase: ${cred.database}\nUsername: ${cred.username}\nPassword: ${cred.password}\n\n# Audit record logged (password never stored)` }),
                  ), [
                    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Password", onclick: () => copyText(cred.password, "PostgreSQL password") }),
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy Username", onclick: () => copyText(cred.username, "PostgreSQL username") }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  toast(`Minted 1h ${cred.privilege} login for ${cred.database}`, "ok");
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ]),
        ));
      }).catch((e) => { dbSlot.textContent = ""; dbSlot.appendChild(renderActionableError(e)); });
      return;
    }

    if (state.liveTab === "backups") {
      const bvs = backups.backupVolumes || [];
      const snaps = backups.snapshots || [];
      const pvcs = backups.pvcs || [];
      const lhCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(lhCard);
      apiGet("/v1/live/storage/health").then((sh) => {
        if (!sh || !sh.available || !(sh.volumes || []).length) return;
        const ss = sh.summary || {};
        const vols = sh.volumes || [];
        lhCard.style.display = "";
        lhCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Volume Robustness & Replica Health (${ss.total || vols.length} volumes)` }),
            el("div", { class: "card-sub", text: `Actual used: ${ss.totalActualGiB ?? 0} GiB / ${ss.totalNominalGiB ?? 0} GiB provisioned · ${ss.attached || 0} attached · ${ss.detached || 0} detached` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${(ss.faulted || 0) > 0 ? "pill-err" : ((ss.degraded || 0) > 0 ? "pill-warn" : "pill-ok")}`, text: (ss.faulted || 0) > 0 ? `${ss.faulted} Faulted` : ((ss.degraded || 0) > 0 ? `${ss.degraded} Degraded` : `All ${ss.healthy || 0} Healthy`) }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "DR Evidence Report",
              onclick: async () => {
                const rSlot = el("div", { class: "card-sub", text: "Compiling SHA-256 checksummed Disaster Recovery & Continuity Evidence Report…" });
                let cachedMd = "";
                openModal("Swirl Cloud — Live Disaster Recovery Evidence Report", rSlot, [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-dr-evidence-report.md", cachedMd, "text/markdown"); } }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/dr/report");
                  cachedMd = res.markdown || "";
                  const bs = res.backupSummary || {};
                  rSlot.textContent = "";
                  rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Backup Coverage", `${bs.backupCoveragePct ?? 0}%`, `${bs.backedUpCount || 0} / ${bs.volumesTotal || 0} volumes`),
                    kpiCard("Max RPO Age", `${bs.maxRpoAgeHours ?? 0}h`, `${bs.freshUnder26h || 0} fresh <=26h`),
                    kpiCard("Evidence SHA-256", (res.integritySha256 || "").slice(0, 12), "Tamper-evident audit pack"),
                  ));
                  rSlot.appendChild(el("pre", { class: "code-box", style: "max-height:50vh;overflow:auto;font-size:11.5px", text: cachedMd }));
                } catch (e) {
                  rSlot.textContent = "";
                  rSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Backup RPO Audit",
              onclick: async () => {
                const bSlot = el("div", { class: "card-sub", text: "Auditing off-site Longhorn backup RPO freshness across all persistent volumes…" });
                openModal("Live Longhorn Off-Site Backup RPO Freshness Audit", bSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/storage/backups/audit");
                  bSlot.textContent = "";
                  if (!res || !res.available) {
                    bSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Backup RPO audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const rows = res.volumes || [];
                  bSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Backup Coverage", `${sm.backupCoveragePct ?? 0}%`, `${sm.backedUpCount || 0} / ${sm.volumesTotal || 0} volumes`),
                    kpiCard("Fresh (<=26h)", String(sm.freshUnder26h || 0), `${sm.staleOver24h || 0} >24h · ${sm.staleOver72h || 0} >72h`),
                    kpiCard("Never Backed Up", String(sm.neverBackedUp || 0), `Max RPO: ${sm.maxRpoAgeHours ?? 0}h · ${sm.snapshotsTotal || 0} snapshots`),
                  ));
                  bSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-backup-rpo-audit.csv", ["PVC", "Volume", "State", "ActualGiB", "RpoAgeHours", "Snapshots", "Status", "LastBackupAt"], rows.map((v) => [v.pvcRef, v.volume, v.state, v.actualGiB, v.rpoAgeHours ?? "", v.snapshotCount, v.status, v.lastBackupAt])),
                    }),
                  ));
                  bSlot.appendChild(buildTable(["PVC / Volume", "Actual GiB", "RPO Age", "Snapshots", "Status"], rows.slice(0, 50).map((v) => [
                    el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: v.pvcRef || v.volume }), v.pvcRef ? el("div", { class: "mono card-sub", text: v.volume }) : null),
                    `${v.actualGiB} GiB`,
                    v.rpoAgeHours != null ? `${v.rpoAgeHours}h` : "never",
                    String(v.snapshotCount || 0),
                    el("span", { class: `pill ${v.status === "fresh" ? "pill-ok" : (v.status === "stale-24h" ? "pill-warn" : "pill-err")}`, text: v.status }),
                  ])));
                } catch (e) {
                  bSlot.textContent = "";
                  bSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-longhorn-volumes.csv", ["Volume", "PVC", "State", "Robustness", "Replicas", "ActualGiB", "NominalGiB", "LastBackup"], vols.map((v) => [v.name, v.pvcRef, v.state, v.robustness, v.replicas, v.actualGiB, v.nominalGiB, v.lastBackupAt])),
            }),
          ),
        ));
        lhCard.appendChild(buildTable(["PVC / Volume", "State", "Robustness", "Replicas", "Actual / Nominal", "Last Off-Site Backup"], vols.slice(0, 25).map((v) => [
          el("div", null, el("strong", { class: "mono", style: "font-size:12px", text: v.pvcRef || v.name }), v.pvcRef ? el("div", { class: "mono card-sub", text: v.name }) : null),
          el("span", { class: `pill ${v.state === "attached" ? "pill-info" : "pill-muted"}`, text: v.state }),
          el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : (v.robustness === "degraded" ? "pill-warn" : "pill-err")}`, text: v.robustness }),
          cellMono(String(v.replicas)),
          el("span", { class: "mono", text: `${v.actualGiB} / ${v.nominalGiB} GiB` }),
          v.lastBackupAt ? formatDate(v.lastBackupAt) : "—",
        ])));
      }).catch(() => {});
      const platBkSlot = el("div", { class: "card-sub", text: t("loading") });
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Nightly Off-Site Backups, Weekly DB Restore Proof & Host Posture" }),
            el("div", { class: "card-sub", text: "Real-time telemetry from Prometheus node-exporter (systemd backup timers, weekly PostgreSQL restore drill, Lynis & SMART)." }),
          ),
          cellPill("LIVE PROMETHEUS", "ok"),
        ),
        platBkSlot,
      ));
      apiGet("/v1/live/backups/platform").then((pb) => {
        platBkSlot.textContent = "";
        if (!pb.available) {
          platBkSlot.appendChild(el("div", { class: "card-sub", text: pb.reason || "Prometheus unavailable" }));
          return;
        }
        const hp = pb.hostPosture || {};
        platBkSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Lynis Hardening", hp.lynisHardeningIndex != null ? `${hp.lynisHardeningIndex}/100` : "—", "Host CIS score"),
          kpiCard("Disk SMART", hp.smartHealthy === 1 ? "Healthy" : (hp.smartHealthy === 0 ? "Alert" : "—"), "Bare-metal SSD"),
          kpiCard("Security Updates", hp.securityUpdatesPending != null ? String(hp.securityUpdatesPending) : "—", "Pending packages"),
          kpiCard(
            "Mail Relay",
            hp.mailRelayUp === 1 ? "Up" : (hp.mailRelayUp === 0 ? "Down" : "—"),
            `${hp.mailRelayDeferredQueue ?? 0} deferred · ${hp.mailRelayConfiguredSenders ?? 0} senders`,
          ),
        ));
        if ((pb.restoreChecks || []).length) {
          platBkSlot.appendChild(buildTable(["Verified Restore Check", "Target DB", "Last Verified", "Measured RTO"], pb.restoreChecks.map((rc) => [
            cellPill(rc.kind, "ok"),
            cellMono(rc.database, true),
            formatDate(rc.lastSuccessIso),
            `${rc.durationSeconds}s`,
          ])));
        }
        if ((pb.systemdUnits || []).length) {
          platBkSlot.appendChild(el("div", { style: "margin-top:10px" }, buildTable(["Host Timer / Service", "Node", "Last Run", "Last Success"], pb.systemdUnits.map((u) => [
            cellMono(u.unit),
            u.node || "—",
            el("span", { class: `pill ${u.lastRunSuccess ? "pill-ok" : "pill-err"}`, text: u.lastRunSuccess ? "OK" : "Failed" }),
            formatDate(u.lastSuccessIso),
          ]))));
        }
      }).catch((e) => { platBkSlot.textContent = ""; platBkSlot.appendChild(renderActionableError(e)); });

      // 1-Click Sandboxed PostgreSQL & MongoDB Restore Verification / Clone Jobs
      const dbJobsSlot = el("div", { class: "card-sub", text: t("loading") });
      const dbEngSel = el("select", null,
        el("option", { value: "postgresql", text: "PostgreSQL (pg_dump -> pg_restore)" }),
        el("option", { value: "mongodb", text: "MongoDB (mongodump -> mongorestore)" }),
      );
      const dbNameIn = el("input", { type: "text", placeholder: "e.g. keycloak or app_db" });
      const dbModeSel = el("select", null,
        el("option", { value: "verify", text: "verify — Restore to sandbox DB, compare tables & drop" }),
        el("option", { value: "clone", text: "clone — Restore into <db>_sandbox_<ts> beside live DB" }),
      );
      const dbErr = el("div");
      const dbChips = el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px" });

      async function loadDbRestoreJobs() {
        try {
          const res = await apiGet("/v1/live/backups/database-jobs");
          dbChips.textContent = "";
          for (const d of (res.discoveredPostgresDatabases || [])) {
            dbChips.appendChild(el("button", {
              class: "filter-pill",
              type: "button",
              text: d,
              onclick: () => { dbEngSel.value = "postgresql"; dbNameIn.value = d; },
            }));
          }
          const jobs = res.jobs || [];
          dbJobsSlot.textContent = "";
          dbJobsSlot.appendChild(jobs.length ? buildTable(
            ["Job", "Engine", "Database -> Sandbox", "Mode", "Status", "RTO", "Actions"],
            jobs.map((j) => [
              cellMono(j.name, true),
              cellPill(j.engine),
              el("span", { class: "mono", text: `${j.database} -> ${j.sandboxDatabase}` }),
              j.mode,
              el("span", { class: `pill ${j.status === "succeeded" ? "pill-ok" : (j.status === "failed" ? "pill-err" : "pill-warn")}`, text: j.status }),
              j.durationSeconds != null ? `${j.durationSeconds}s` : "—",
              el("div", { style: "display:flex;gap:6px" },
                j.podName ? el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Logs",
                  onclick: async () => {
                    try {
                      const lg = await apiGet(`/v1/live/pods/infra/${encodeURIComponent(j.podName)}/logs?tail=80`);
                      openModal(`Database Restore Job Logs — ${j.name}`, el("pre", { class: "code-box", text: lg.logs || "(no output yet)" }), [
                        el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                      ]);
                    } catch (e) { toast(e.message, "err"); }
                  },
                }) : null,
                el("button", {
                  class: "btn btn-sm btn-danger",
                  type: "button",
                  text: "Delete",
                  onclick: async () => {
                    try {
                      await apiRequest("DELETE", `/v1/live/backups/database-jobs/${encodeURIComponent(j.name)}`);
                      toast(`Deleted restore job ${j.name}`, "warn");
                      loadDbRestoreJobs();
                    } catch (e) { toast(e.message, "err"); }
                  },
                }),
              ),
            ]),
          ) : el("div", { class: "card-sub", text: "No Console-triggered database restore verification jobs running or completed." }));
        } catch (e) { dbJobsSlot.textContent = ""; dbJobsSlot.appendChild(renderActionableError(e)); }
      }

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "1-Click Sandboxed Database Restore Verification (PostgreSQL & MongoDB)" }),
            el("div", { class: "card-sub", text: "Launches an isolated PSS-restricted Kubernetes Job in infra using secretKeyRef (Console never reads DB passwords) to prove restoreability or clone a database beside live." }),
          ),
          el("button", { class: "btn btn-sm", type: "button", text: "Refresh Jobs", onclick: loadDbRestoreJobs }),
        ),
        dbErr,
        dbChips,
        el("div", { class: "form-row" },
          el("div", { class: "field" }, el("label", { text: "Database Engine" }), dbEngSel),
          el("div", { class: "field" }, el("label", { text: "Target Database Name" }), dbNameIn),
          el("div", { class: "field" }, el("label", { text: "Execution Mode" }), dbModeSel),
          el("div", { class: "field", style: "justify-content:flex-end" },
            el("button", {
              class: "btn btn-primary",
              type: "button",
              text: "Run Live Restore Job",
              onclick: async () => {
                dbErr.textContent = "";
                try {
                  const r = await apiRequest("POST", "/v1/live/backups/database-restore", {
                    engine: dbEngSel.value,
                    database: dbNameIn.value.trim(),
                    mode: dbModeSel.value,
                  });
                  toast(`Launched live ${r.engine} ${r.mode} job ${r.name}`, "ok");
                  loadDbRestoreJobs();
                } catch (e) { dbErr.appendChild(renderActionableError(e)); }
              },
            }),
          ),
        ),
        dbJobsSlot,
      ));
      loadDbRestoreJobs();

      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Off-Site Backup Volumes (${bvs.length})` }),
            el("div", { class: "card-sub", text: "Real Longhorn BackupVolume objects reporting latest off-site encrypted backup timestamps." }),
          ),
        ),
        buildTable(["PVC", "Volume", "Latest Backup", "Last Backup Time", "Stored Bytes"], bvs.map((b) => [
          el("strong", { text: b.pvcRef || "—" }),
          cellMono(b.name),
          cellMono(b.lastBackupName || "—"),
          formatDate(b.lastBackupAt),
          b.sizeBytes ? `${(b.sizeBytes / (1024 * 1024)).toFixed(1)} MiB` : "—",
        ])),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live PersistentVolumeClaims — Snapshot & Sandboxed Restore (${pvcs.length})` }),
        ),
        buildTable(["Namespace", "PVC", "StorageClass", "Capacity", "Actions"], pvcs.map((p) => {
          const btns = el("div", { class: "page-actions" });
          if (p.storageClass === "longhorn" && !p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Snapshot Now",
              onclick: async () => {
                try {
                  const r = await apiRequest("POST", "/live/backups/snapshot", { namespace: p.namespace, pvc: p.name, snapshot_class: "longhorn-snapshot" });
                  toast(`Created live CSI VolumeSnapshot ${r.namespace}/${r.name}`, "ok");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.canRestoreSandbox && !p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Restore to Sandbox",
              onclick: async () => {
                try {
                  const hist = await apiGet(`/live/backups/history?volume=${encodeURIComponent(p.volumeName)}`);
                  const bks = hist.backups || [];
                  openModal(`Restore Off-Site Backup to Sandbox PVC — ${p.namespace}/${p.name}`, bks.length ? el("div", null,
                    el("div", { class: "callout info", style: "margin-bottom:10px", text: "Creates a new PVC (<name>-restored-...) beside the live volume using Retain VolumeSnapshotContent. Live data is never touched." }),
                    buildTable(["Backup", "Created At", "Size", "Action"], bks.map((bk) => [
                      cellMono(bk.name),
                      formatDate(bk.createdAt),
                      bk.sizeBytes ? `${(bk.sizeBytes / (1024 * 1024)).toFixed(1)} MiB` : "—",
                      el("button", {
                        class: "btn btn-sm btn-primary",
                        type: "button",
                        text: "Restore Beside Live",
                        onclick: async () => {
                          try {
                            const r = await apiRequest("POST", "/live/backups/restore", { namespace: p.namespace, pvc: p.name, backupName: bk.name });
                            closeModal();
                            toast(`Started sandboxed restore -> ${r.namespace}/${r.restoredPvc}`, "ok");
                            renderView();
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }),
                    ])),
                  ) : el("div", { class: "card-sub", text: `No completed off-site Longhorn backups found for ${p.volumeName}.` }), [
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (p.isRestoreSandbox) {
            btns.appendChild(el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Sandbox PVC",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/live/backups/sandbox/${encodeURIComponent(p.namespace)}/${encodeURIComponent(p.name)}`);
                  toast(`Deleted restore sandbox PVC ${p.namespace}/${p.name}`, "warn");
                  renderView();
                } catch (e) { toast(e.message, "err"); }
              },
            }));
          }
          if (!btns.children.length) {
            btns.appendChild(el("span", { class: "pill pill-muted", text: "Non-Longhorn" }));
          }
          return [
            p.namespace,
            el("div", null, el("strong", { text: p.name }), p.isRestoreSandbox ? el("span", { class: "pill pill-warn", style: "margin-left:6px", text: "RESTORE SANDBOX" }) : null),
            p.storageClass || "—",
            p.capacity || "—",
            btns,
          ];
        })),
      ));
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Live CSI VolumeSnapshots (${snaps.length})` }),
        ),
        snaps.length ? buildTable(["Namespace", "Snapshot", "Source PVC", "Class", "Ready", "Created"], snaps.map((s) => [
          s.namespace, s.name, s.sourcePvc, s.snapshotClass,
          el("span", { class: `pill ${s.readyToUse ? "pill-ok" : "pill-warn"}`, text: s.readyToUse ? "Ready" : "Pending" }),
          formatDate(s.creationTime),
        ])) : el("div", { class: "card-sub", text: "No active CSI VolumeSnapshots yet. Use Take Snapshot Now on any Longhorn PVC above." }),
      ));
      return;
    }

    // Tab 4: Nodes, Hardware/SLO Posture, Host Maintenance, Capacity Budget, Quotas, ExternalSecrets & Events Explorer
    const [posture, maintRes, quotasRes, capRes, eventsRes, cpTel, hostInfo] = await Promise.all([
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      apiGet("/v1/live/host/maintenance").catch(() => ({ available: false, summary: {}, systemdUnits: [], integrity: {}, backups: {}, mailRelay: {} })),
      apiGet("/v1/live/quotas").catch(() => ({ available: false, quotas: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/events?limit=120").catch(() => ({ available: false, events: [] })),
      apiGet("/v1/live/cluster/controlplane").catch(() => ({ available: false, coredns: {}, apiserver: {} })),
      apiGet("/v1/live/host/info").catch(() => ({ available: false, host: {}, nodes: [] })),
    ]);
    if (hostInfo && hostInfo.available && hostInfo.host) {
      const hi = hostInfo.host;
      const n0 = (hostInfo.nodes || [])[0] || {};
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Host Uptime", hi.uptimeDays != null ? `${hi.uptimeDays} days` : "—", hi.kernelRelease || n0.kernelVersion || "Linux"),
        kpiCard("Bare-Metal Hardware", `${hi.cpuCores || "?"} cores · ${hi.ramTotalGiB || "?"} GiB`, n0.osImage || "Bare-metal K3s"),
        kpiCard("Load Average (1/5/15m)", hi.load1 != null ? `${hi.load1} / ${hi.load5} / ${hi.load15}` : "—", n0.name || "swirl-node-01"),
        kpiCard("K3s / Container Runtime", n0.kubeletVersion || "—", n0.containerRuntime || "containerd"),
      ));
    }
    if (cpTel && cpTel.available) {
      const dns = cpTel.coredns || {};
      const api = cpTel.apiserver || {};
      const rcodes = dns.rcodes1h || {};
      async function openLiveDrainReadinessModal() {
        const holder = el("div", { class: "card-sub", text: "Simulating node maintenance & reboot drain readiness across PDBs, StatefulSets, single-replica Deployments, PVCs, and release freezes…" });
        let cachedDr = null;
        openModal("Node Maintenance & Reboot Drain-Readiness Simulator", holder, [
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Download Plan JSON",
            onclick: () => { if (cachedDr) downloadFile("swirl-drain-readiness.json", JSON.stringify(cachedDr, null, 2), "application/json"); },
          }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const dr = await apiGet("/v1/live/cluster/drain-readiness");
          cachedDr = dr;
          const sm = dr.summary || {};
          const vCls = dr.verdict === "ready-for-rolling-drain" ? "ok" : (dr.verdict === "blocked-by-freeze" ? "err" : "warn");
          holder.textContent = "";
          holder.appendChild(el("div", { class: `callout ${vCls}`, style: "margin-bottom:12px", text: `Verdict: ${dr.verdict} · ${sm.nodesTotal || 0} node(s) · ${sm.singleReplicaDeployments || 0} single-replica Deployments · ${sm.statefulSetsActive || 0} StatefulSets · ${sm.pdbBlockers || 0} PDB blockers · ${sm.activeFreezes || 0} active freezes` }));
          holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Single-Replica Deps", String(sm.singleReplicaDeployments || 0), `${sm.multiReplicaDeployments || 0} HA (>=2 rep)`),
            kpiCard("Active StatefulSets", String(sm.statefulSetsActive || 0), `${sm.attachedPvcs || 0} PVCs`),
            kpiCard("PDB Blockers", String(sm.pdbBlockers || 0), "disruptionsAllowed = 0"),
            kpiCard("Release Freezes", String(sm.activeFreezes || 0), dr.singleNodeCluster ? "Single-node K3s" : "Multi-node K3s"),
          ));
          holder.appendChild(buildTable(["#", "Maintenance Step", "Status", "Detail"], (dr.checklist || []).map((st) => [
            String(st.step),
            el("strong", { text: st.action }),
            el("span", { class: `pill ${st.status === "pass" ? "pill-ok" : (st.status === "fail" ? "pill-err" : (st.status === "warn" ? "pill-warn" : "pill-muted"))}`, text: st.status }),
            st.detail || "—",
          ])));
          if ((dr.pdbBlockers || []).length) {
            holder.appendChild(el("h4", { style: "margin:12px 0 6px", text: `PodDisruptionBudget Blockers (${dr.pdbBlockers.length})` }));
            holder.appendChild(buildTable(["Namespace", "PDB", "Healthy / Desired", "Allowed"], dr.pdbBlockers.map((p) => [
              cellMono(p.namespace),
              cellMono(p.name, true),
              `${p.currentHealthy} / ${p.desiredHealthy}`,
              el("span", { class: "pill pill-warn mono", text: String(p.disruptionsAllowed) }),
            ])));
          }
          if ((dr.statefulImpacts || []).length) {
            holder.appendChild(el("details", { style: "margin-top:10px" },
              el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: `StatefulSets requiring graceful unmount (${dr.statefulImpacts.length})` }),
              el("div", { style: "margin-top:6px" }, buildTable(["Namespace", "StatefulSet", "Ready / Replicas"], dr.statefulImpacts.map((s) => [
                cellMono(s.namespace),
                cellMono(s.name, true),
                `${s.ready} / ${s.replicas}`,
              ]))),
            ));
          }
        } catch (e) {
          holder.textContent = "";
          holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to simulate drain readiness" }));
        }
      }
      async function openIncidentPostmortemModal() {
        let winHours = 24;
        let cachedPm = null;
        const winPills = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
        const bodyHolder = el("div", { class: "card-sub", text: "Building chronological multi-source post-mortem timeline…" });
        async function loadPm(hrs) {
          winHours = hrs;
          winPills.textContent = "";
          for (const h of [6, 24, 72]) {
            winPills.appendChild(el("button", {
              class: `filter-pill${winHours === h ? " active" : ""}`,
              type: "button",
              text: `${h}h window`,
              onclick: () => loadPm(h),
            }));
          }
          bodyHolder.textContent = `Aggregating K8s Warning Events, Restarts, Argo CD deploys, and Audit mutations (${hrs}h)…`;
          try {
            const pm = await apiGet(`/v1/live/incidents/postmortem?hours=${hrs}`);
            cachedPm = pm;
            const sm = pm.summary || {};
            const tl = pm.timeline || [];
            bodyHolder.textContent = "";
            bodyHolder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
              kpiCard("Timeline Events", String(sm.eventsTotal || 0), `Last ${pm.windowHours || hrs}h`),
              kpiCard("K8s Warnings", String(sm.k8sWarnings || 0), `${sm.oomKills || 0} OOMKill(s)`),
              kpiCard("Argo CD Deploys", String(sm.argocdDeployments || 0), "GitOps sync history"),
              kpiCard("Operator Mutations", String(sm.operatorMutations || 0), "Audited actions"),
            ));
            bodyHolder.appendChild(tl.length ? buildTable(["Timestamp", "Source", "Severity", "Subject", "Detail"], tl.slice(0, 35).map((e) => [
              el("span", { class: "mono", style: "font-size:11px", text: formatDate(e.timestamp) }),
              el("span", { class: "pill pill-muted mono", text: e.source }),
              el("span", { class: `pill ${e.severity === "critical" ? "pill-err" : (e.severity === "warn" ? "pill-warn" : "pill-info")}`, text: e.severity }),
              el("strong", { class: "mono", style: "font-size:11px", text: e.subject }),
              el("span", { style: "font-size:12px", text: e.summary }),
            ])) : el("div", { class: "callout ok", text: `Zero warning events or disruptions in the last ${hrs} hour(s).` }));
            if (pm.markdown) {
              bodyHolder.appendChild(el("details", { style: "margin-top:10px" },
                el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: "Preview Post-Mortem Markdown Template" }),
                el("div", { style: "margin-top:8px" }, renderSafeMarkdown(pm.markdown)),
              ));
            }
          } catch (e) {
            bodyHolder.textContent = "";
            bodyHolder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to build post-mortem" }));
          }
        }
        openModal("Live Incident Post-Mortem & Operations Timeline", el("div", null, winPills, bodyHolder), [
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Download Markdown (.md)",
            onclick: () => { if (cachedPm) downloadFile(`swirl-postmortem-${winHours}h.md`, cachedPm.markdown || "", "text/markdown"); },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Copy Markdown",
            onclick: () => { if (cachedPm && cachedPm.markdown) copyText(cachedPm.markdown); },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Download JSON",
            onclick: () => { if (cachedPm) downloadFile(`swirl-postmortem-${winHours}h.json`, JSON.stringify(cachedPm, null, 2), "application/json"); },
          }),
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        loadPm(24);
      }
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Kubernetes Control Plane — CoreDNS & K3s API Server Telemetry" }),
            el("div", { class: "card-sub", text: `CoreDNS 1h rcodes: NOERROR=${(rcodes.NOERROR || 0).toLocaleString()} · NXDOMAIN=${(rcodes.NXDOMAIN || 0).toLocaleString()} · SERVFAIL=${dns.servfail1h || 0}` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "What Changed?",
              onclick: () => openClusterChangesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Namespace Density",
              onclick: () => openClusterDensityModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Kernel & PSI",
              onclick: () => openHostKernelModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Exit Forensics",
              onclick: () => openTerminationReasonsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cert Digest",
              onclick: () => openExecutiveDigestModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Vault ES Map",
              onclick: () => openVaultEsMapModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Alert Routing",
              onclick: () => openAlertRoutingModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Git Branches",
              onclick: () => openGitLabBranchesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Registries",
              onclick: () => openImageRegistriesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Unready Pods",
              onclick: () => openUnreadyPodsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Pending Alerts",
              onclick: () => openPromAlertsStateModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Self-Check",
              onclick: () => openControlPlaneSelfCheckModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Quota Fit",
              onclick: () => openQuotaHeadroomModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "CIS Caps",
              onclick: () => openLinuxCapsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "IAM Policy",
              onclick: () => openIamRealmPolicyModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Targets Triage",
              onclick: () => openPromTargetsHealthModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Asset CMDB",
              onclick: () => openInventoryExportModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Workload SAs",
              onclick: () => openWorkloadsSaModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Prom TSDB",
              onclick: () => openPromTsdbModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Weekly Brief",
              onclick: () => openWeeklyOpsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Events Timeline",
              onclick: () => openEventsTimelineModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PullPolicy Audit",
              onclick: () => openImageAgesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Prom Ingestion",
              onclick: () => openPromIngestionModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Latency Bench",
              onclick: () => openBackendLatencyModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "RAM Breakdown",
              onclick: () => openHostMemBreakdownModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "CM Usage",
              onclick: () => openConfigMapUsageModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Argo Gov",
              onclick: () => openArgoGovModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "API Directory",
              onclick: () => openCapabilitiesDirModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PSS Labels",
              onclick: () => openPssLabelsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Strategies",
              onclick: () => openDeployStrategiesModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cron Durations",
              onclick: () => openCronJobDurationsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Silences Audit",
              onclick: () => openSilencesAuditModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "SLA Budget",
              onclick: () => openSloSummaryModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Stability Rank",
              onclick: () => openWorkloadStabilityModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Host Inodes",
              onclick: () => openHostFilesystemsModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Cert Issuers",
              onclick: () => openCertIssuersModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Alert Domains",
              onclick: () => openAlertCoverageModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Obs Pipeline",
              onclick: () => openObsCoverageModal(),
            }),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "Diagnostics Hub (682)",
              onclick: () => openDiagnosticsHubModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "★ Pinned",
              title: "Open Diagnostics Hub filtered directly to your starred favorites",
              onclick: () => openDiagnosticsHubModal("Pinned"),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "⏱ Recent",
              title: "Open Diagnostics Hub filtered directly to your recently opened audits",
              onclick: () => openDiagnosticsHubModal("Recent"),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "8-Domain Score",
              onclick: () => openPlatformScorecardModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Exec Pulse",
              onclick: () => openExecPulseModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Readiness Cert",
              onclick: () => openPlatformCertModal(),
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "API Server Deep-Dive",
              onclick: async () => {
                const aSlot = el("div", { class: "card-sub", text: "Querying live K3s API server verb throughput, P95 latency, and inflight requests…" });
                openModal("Live K3s API Server Deep-Dive", aSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cluster/apiserver");
                  const sm = res.summary || {};
                  const rows = res.byVerb || [];
                  aSlot.textContent = "";
                  aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("API Throughput (5m)", `${sm.totalRps5m ?? 0} req/s`, `Inflight: ${sm.inflightRequests || 0}`),
                    kpiCard("Non-Watch P95 / 5xx", sm.nonWatchP95Ms != null ? `${sm.nonWatchP95Ms} ms` : "—", `5xx: ${sm.total5xxRps ?? 0}/s`),
                  ));
                  aSlot.appendChild(buildTable(["HTTP Verb", "5m RPS", "5xx RPS"], rows.map((x) => [
                    cellMono(x.verb, true),
                    `${x.rps5m}/s`,
                    el("span", { class: `pill ${x.err5xxRps > 0 ? "pill-err" : "pill-ok"} mono`, text: `${x.err5xxRps}/s` }),
                  ])));
                } catch (e) {
                  aSlot.textContent = "";
                  aSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Warning Events Radar",
              onclick: async () => {
                const wSlot = el("div", { class: "card-sub", text: "Scanning and deduplicating live Kubernetes Warning events…" });
                openModal("Live Kubernetes Warning Events Radar", wSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/events/warnings");
                  const sm = res.summary || {};
                  const rows = res.warnings || [];
                  wSlot.textContent = "";
                  wSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Unique Warnings", String(sm.uniqueWarnings || 0), `${sm.totalOccurrences || 0} total occurrences`),
                    kpiCard("Affected Namespaces", String(sm.affectedNamespaces || 0), "Scoped readable cluster"),
                  ));
                  if (rows.length) {
                    wSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-warning-events.csv", ["Namespace", "Object", "Category", "Reason", "Occurrences", "LastSeen", "Message"], rows.map((r) => [r.namespace, r.object, r.category, r.reason, r.occurrences, r.lastSeen, r.message])),
                      }),
                    ));
                    wSlot.appendChild(buildTable(["Namespace / Object", "Category", "Reason", "Count", "Message"], rows.slice(0, 60).map((r) => [
                      el("strong", { class: "mono", style: "font-size:12px", text: `${r.namespace}/${r.object}` }),
                      cellPill(r.category, "warn"),
                      cellMono(r.reason),
                      String(r.occurrences),
                      el("span", { style: "font-size:11.5px;color:var(--muted)", text: r.message }),
                    ])));
                  } else {
                    wSlot.appendChild(el("div", { class: "callout ok", text: "Zero active Kubernetes Warning events across all readable namespaces." }));
                  }
                } catch (e) {
                  wSlot.textContent = "";
                  wSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Namespace Directory",
              onclick: async () => {
                const nSlot = el("div", { class: "card-sub", text: "Aggregating multi-tenant resource footprints across readable Kubernetes namespaces…" });
                openModal("Live Kubernetes Namespace Multi-Tenant Directory", nSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/namespaces/summary");
                  const sm = res.summary || {};
                  const rows = res.namespaces || [];
                  nSlot.textContent = "";
                  nSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Active Namespaces", String(sm.namespacesActive || 0), `${sm.totalPods || 0} pods · ${sm.totalDeployments || 0} deployments`),
                    kpiCard("Services / Ingresses", `${sm.totalServices || 0} / ${sm.totalIngresses || 0}`, "Scoped cluster view"),
                  ));
                  nSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-namespaces-summary.csv", ["Namespace", "PodsRunning", "PodsTotal", "Deployments", "StatefulSets", "Services", "Ingresses", "NetworkPolicies"], rows.map((r) => [r.namespace, r.podsRunning, r.podsTotal, r.deployments, r.statefulSets, r.services, r.ingresses, r.networkPolicies])),
                    }),
                  ));
                  nSlot.appendChild(buildTable(["Namespace", "Pods (Run/Tot)", "Deploy / STS", "Services", "Ingresses", "NetPols"], rows.map((r) => [
                    cellMono(r.namespace, true),
                    `${r.podsRunning} / ${r.podsTotal}`,
                    `${r.deployments} / ${r.statefulSets}`,
                    String(r.services),
                    String(r.ingresses),
                    el("span", { class: `pill ${r.networkPolicies > 0 ? "pill-ok" : "pill-warn"} mono`, text: String(r.networkPolicies) }),
                  ])));
                } catch (e) {
                  nSlot.textContent = "";
                  nSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "PDB Coverage Audit",
              onclick: async () => {
                const pSlot = el("div", { class: "card-sub", text: "Auditing multi-replica HA workloads against PodDisruptionBudgets…" });
                openModal("Live PodDisruptionBudget Coverage & Drain Blockers", pSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/cluster/pdb-audit");
                  const smP = res.summary || {};
                  const uncov = res.uncoveredWorkloads || [];
                  const blks = res.blockingPdbs || [];
                  pSlot.textContent = "";
                  pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("HA PDB Coverage", `${smP.pdbCoveragePct ?? 100}%`, `${smP.haWorkloadsCovered || 0} / ${smP.haWorkloadsTotal || 0} HA workloads`),
                    kpiCard("Active PDBs", String(smP.pdbsTotal || 0), `${smP.blockingPdbsCount || 0} drain-blocking (0 allowed)`),
                  ));
                  if (blks.length) {
                    pSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Drain-Blocking PDBs (disruptionsAllowed = 0)" }));
                    pSlot.appendChild(buildTable(["Namespace", "PDB", "Healthy / Desired"], blks.map((b) => [b.namespace, cellMono(b.name, true), `${b.currentHealthy} / ${b.desiredHealthy}`])));
                  }
                  if (uncov.length) {
                    pSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: "Multi-Replica Workloads Missing a PDB" }));
                    pSlot.appendChild(buildTable(["Namespace", "Kind", "Name", "Replicas"], uncov.map((w) => [w.namespace, w.kind, cellMono(w.name, true), String(w.replicas)])));
                  } else {
                    pSlot.appendChild(el("div", { class: "callout ok", style: "margin-top:8px", text: "All multi-replica Deployments and StatefulSets have PodDisruptionBudget protection." }));
                  }
                } catch (e) {
                  pSlot.textContent = "";
                  pSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Host Security Audit",
              onclick: async () => {
                const hsSlot = el("div", { class: "card-sub", text: "Auditing bare-metal Lynis CIS index, SMART health, security updates, AIDE integrity, and pending reboots…" });
                openModal("Live Bare-Metal Host Hardening & Integrity Audit", hsSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/host/security");
                  hsSlot.textContent = "";
                  if (!res || !res.available) {
                    hsSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "Host security telemetry unavailable." }));
                    return;
                  }
                  const smH = res.summary || {};
                  const chks = res.checks || [];
                  hsSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Host Hardening Score", `${res.score ?? 0} / 100`, `${smH.passed || 0}/${smH.total || 0} checks passed`),
                    kpiCard("Warnings / Failures", `${smH.warned || 0} / ${smH.failed || 0}`, "Bare-metal swirl-node-01"),
                  ));
                  hsSlot.appendChild(buildTable(["Security Check", "Live Value", "Status"], chks.map((c) => [
                    el("strong", { text: c.name }),
                    cellMono(c.value),
                    el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
                  ])));
                } catch (e) {
                  hsSlot.textContent = "";
                  hsSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "ExternalSecrets Audit",
              onclick: async () => {
                const holder = el("div", { class: "card-sub", text: "Auditing ExternalSecrets sync age & Vault SecretStore references…" });
                let cachedEs = null;
                openModal("Live ExternalSecrets Sync & Rotation Audit (Zero Secret Reads)", holder, [
                  el("button", {
                    class: "btn btn-sm",
                    type: "button",
                    text: "Export CSV",
                    onclick: () => {
                      if (!cachedEs) return;
                      downloadCsv("swirl-externalsecrets-audit.csv", ["Namespace", "Name", "Store", "RefreshInterval", "Ready", "Reason", "SyncAgeHours", "Keys"], (cachedEs.externalSecrets || []).map((x) => [x.namespace, x.name, x.secretStoreRef, x.refreshInterval, x.ready, x.reason, x.syncAgeHours ?? "", x.remoteKeyCount]));
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const ea = await apiGet("/v1/live/vault/externalsecrets/audit");
                  cachedEs = ea;
                  const sm = ea.summary || {};
                  const list = ea.externalSecrets || [];
                  const qIn = el("input", { type: "search", placeholder: "Filter namespace, name, store…", style: "max-width:240px;margin-bottom:8px" });
                  const tSlot = el("div");
                  function paintEs() {
                    const q = qIn.value.trim().toLowerCase();
                    const vis = list.filter((x) => !q || `${x.namespace} ${x.name} ${x.secretStoreRef} ${x.reason}`.toLowerCase().includes(q));
                    tSlot.textContent = "";
                    tSlot.appendChild(buildTable(["Namespace", "ExternalSecret", "Store / Refresh", "Status", "Sync Age", "Action"], vis.slice(0, 60).map((x) => [
                      el("span", { class: "pill pill-muted mono", text: x.namespace }),
                      el("strong", { class: "mono", style: "font-size:12px", text: x.name }),
                      el("span", { class: "mono", style: "font-size:11px", text: `${x.secretStoreRef} (${x.refreshInterval})` }),
                      el("span", { class: `pill ${x.ready ? "pill-ok" : "pill-err"}`, text: x.reason }),
                      x.syncAgeHours != null ? `${x.syncAgeHours}h` : "—",
                      x.canForceSync ? el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Force Sync",
                        onclick: async () => {
                          try {
                            await apiRequest("POST", `/live/externalsecrets/${encodeURIComponent(x.namespace)}/${encodeURIComponent(x.name)}/sync`, {});
                            toast(`Triggered force-sync on ${x.namespace}/${x.name}`, "ok");
                          } catch (err) { toast(err.message, "err"); }
                        },
                      }) : el("span", { class: "card-sub", text: "GitOps only" }),
                    ])));
                  }
                  qIn.addEventListener("input", paintEs);
                  paintEs();
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("Total ExternalSecrets", String(sm.total || 0), `${(sm.storesUsed || []).length} SecretStore(s)`),
                    kpiCard("SecretSynced", String(sm.synced || 0), `${sm.failed || 0} failed`),
                    kpiCard("Stale >24h", String(sm.staleOver24h || 0), "Last refresh age"),
                  ));
                  holder.appendChild(qIn);
                  holder.appendChild(tSlot);
                } catch (e) {
                  holder.textContent = "";
                  holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to audit ExternalSecrets" }));
                }
              },
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Post-Mortem Timeline", onclick: openIncidentPostmortemModal }),
            el("button", { class: "btn btn-sm", type: "button", text: "Reboot / Drain Readiness", onclick: openLiveDrainReadinessModal }),
            el("span", { class: `pill ${(dns.servfail1h || 0) === 0 && (api.errors5xxPerSec || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (dns.servfail1h || 0) === 0 ? "DNS & API Healthy" : `${dns.servfail1h} DNS SERVFAIL` }),
          ),
        ),
        el("div", { class: "kpi-grid" },
          kpiCard("CoreDNS Query Rate", `${dns.queriesPerSec ?? 0} req/s`, dns.p95LatencyMs != null ? `P95 latency: ${dns.p95LatencyMs} ms` : "In-cluster DNS"),
          kpiCard("CoreDNS Cache Hit", dns.cacheHitPct != null ? `${dns.cacheHitPct}%` : "—", `${(dns.cacheEntries || 0).toLocaleString()} cached DNS entries`),
          kpiCard("CoreDNS SERVFAIL (1h)", String(dns.servfail1h || 0), `${(rcodes.NOERROR || 0).toLocaleString()} NOERROR`),
          kpiCard("K3s API Server SLI", api.sliP95LatencyMs != null ? `${api.sliP95LatencyMs} ms P95` : "—", `5xx rate: ${api.errors5xxPerSec ?? 0}/s`),
        ),
      ));
    }
    if (capRes && capRes.available && capRes.totals) {
      const ct = capRes.totals;
      const pillCls = ct.headroomStatus === "healthy" ? "pill-ok" : (ct.headroomStatus === "watch" ? "pill-warn" : "pill-err");
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Server Capacity & Resource Headroom Budget" }),
            el("div", { class: "card-sub", text: "Kubernetes allocatable node capacity vs active pod requests across all namespaces (70% watch / 85% tight)." }),
          ),
          el("span", { class: `pill ${pillCls}`, text: `Headroom: ${ct.headroomStatus}` }),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("CPU Requested", `${ct.requestedCpuCores} / ${ct.allocatableCpuCores} cores`, `${ct.cpuRequestPct}% of allocatable`),
          kpiCard("Memory Requested", `${ct.requestedMemoryGiB} / ${ct.allocatableMemoryGiB} GiB`, `${ct.memoryRequestPct}% of allocatable`),
          kpiCard("Active Pod Slots", `${ct.activePods} / ${ct.allocatablePods}`, `${ct.podUsagePct}% of node cap`),
          kpiCard("Tracked Namespaces", String((capRes.namespaces || []).length), "Sorted by RAM requests"),
        ),
        (capRes.namespaces || []).length ? buildTable(["Namespace", "Active Pods", "CPU Req / Limit", "RAM Req / Limit"], capRes.namespaces.map((ns) => [
          cellMono(ns.namespace, true),
          String(ns.activePods),
          `${ns.requestedCpuCores}c / ${ns.limitCpuCores}c`,
          `${ns.requestedMemoryGiB} / ${ns.limitMemoryGiB} GiB`,
        ])) : null,
      ));
    }
    const fcCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    slot.appendChild(fcCard);
    apiGet("/v1/live/observability/capacity-forecast").then((fc) => {
      if (!fc || !fc.available || !(fc.dimensions || []).length) return;
      const fs = fc.summary || {};
      const dims = fc.dimensions || [];
      fcCard.style.display = "";
      fcCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live 30-Day / 90-Day Linear Capacity Runway Forecast (Prometheus)" }),
          el("div", { class: "card-sub", text: "Extrapolated via Prometheus predict_linear() over trailing 7-day telemetry to anticipate saturation weeks ahead." }),
        ),
        el("div", { class: "page-actions" },
          el("span", { class: `pill ${(fs.atRiskCount || 0) === 0 ? "pill-ok" : "pill-warn"}`, text: (fs.atRiskCount || 0) === 0 ? "90d Runway Healthy" : `${fs.atRiskCount} Dimension(s) At Risk` }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-capacity-forecast.csv", ["Dimension", "Current", "Forecast30d", "Forecast90d", "Unit", "DaysTo85Pct", "Status"], dims.map((d) => [d.label, d.current ?? "", d.forecast30d ?? "", d.forecast90d ?? "", d.unit, d.daysTo85Pct ?? "", d.status])),
          }),
        ),
      ));
      fcCard.appendChild(buildTable(["Capacity Dimension", "Current", "30-Day Forecast", "90-Day Forecast", "Est. Days to 85%", "Status"], dims.map((d) => [
        el("strong", { text: d.label }),
        el("span", { class: "mono", text: d.current != null ? `${d.current}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.forecast30d != null ? `${d.forecast30d}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.forecast90d != null ? `${d.forecast90d}${d.unit === "%" ? "%" : ` ${d.unit}`}` : "—" }),
        el("span", { class: "mono", text: d.daysTo85Pct != null ? `${d.daysTo85Pct}d` : (d.unit === "%" ? ">90d / flat" : "—") }),
        el("span", { class: `pill ${d.status === "healthy" ? "pill-ok" : (d.status === "warning" ? "pill-warn" : "pill-err")}`, text: d.status }),
      ])));
    }).catch(() => {});
    if (posture && posture.available) {
      const hw = posture.hardware || {};
      const slo = posture.slo || {};
      const ca = posture.credentialAge || {};
      const ds = slo.datastores || [];
      const dsUp = ds.filter((d) => d.up).length;
      const nvmes = hw.nvmeDevices || [];
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Bare-Metal Hardware, Security & SLO Posture (Prometheus)" }),
            el("div", { class: "card-sub", text: `Objective: ${slo.objective ? (slo.objective * 100).toFixed(1) + "%" : "—"} · Tracked Vault Secrets: ${ca.trackedSecrets || 0} (oldest ${ca.oldestDays ?? "—"}d · metadata only)` }),
          ),
          el("span", { class: `pill ${dsUp === ds.length && ds.length ? "pill-ok" : "pill-warn"}`, text: `Datastores ${dsUp}/${ds.length} UP` }),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Lynis Hardening", hw.lynisHardeningIndex != null ? `${Math.round(hw.lynisHardeningIndex)} / 100` : "—", hw.hostFirewallActive ? "Host firewall active" : "Firewall check"),
          kpiCard("K3s TLS Cert Expiry", hw.earliestCertDaysRemaining != null ? `${hw.earliestCertDaysRemaining}d` : "—", "Earliest rotation window"),
          kpiCard("Intrusion Protection", `${hw.crowdsecDecisions || 0} CS · ${hw.fail2banBanned || 0} F2B`, `${hw.securityUpdatesPending || 0} pending sec updates`),
          kpiCard("NVMe SMART Health", nvmes.length ? `${nvmes.filter((n) => n.smartHealthy).length}/${nvmes.length} Healthy` : "—", nvmes.map((n) => `${n.device.replace("/dev/", "")}: ${n.wearPct ?? "—"}% wear`).join(" · ") || "No NVMe metrics"),
        ),
        ds.length ? buildTable(["Datastore SLI", "Status"], ds.map((d) => [
          el("strong", { text: d.service }),
          el("span", { class: `pill ${d.up ? "pill-ok" : "pill-err"}`, text: d.up ? "UP" : "DOWN" }),
        ])) : null,
      ));
    }
    if (maintRes && maintRes.available) {
      const ms = maintRes.summary || {};
      const mUnits = maintRes.systemdUnits || [];
      const mInt = maintRes.integrity || {};
      const mBak = maintRes.backups || {};
      const mMail = maintRes.mailRelay || {};
      const aideE = mInt.aideEntries || {};
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Host Maintenance Timers, Backup Seals, Integrity & Mail Relay" }),
            el("div", { class: "card-sub", text: `Audit seal: ${mBak.auditSealAgeHours != null ? `${mBak.auditSealAgeHours}h ago (${mBak.auditSealDayDocuments ?? 0} docs)` : "—"} · Evidence pack: ${mBak.evidencePackAgeDays != null ? `${mBak.evidencePackAgeDays}d ago` : "—"} · Restore drill (${mBak.restoreDrillDatabase || "pg"}): ${mBak.restoreDrillAgeDays != null ? `${mBak.restoreDrillAgeDays}d ago (${mBak.restoreDrillDurationSeconds ?? "—"}s)` : "—"}` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-host-maintenance.csv", ["Node", "SystemdUnit", "Healthy", "LastRunAt", "LastSuccessAt", "LastSuccessAgeHours"], mUnits.map((u) => [u.node, u.unit, u.healthy, u.lastRunAt, u.lastSuccessAt, u.lastSuccessAgeHours])),
            }),
            el("span", { class: `pill ${(ms.systemdUnitsFailed || 0) === 0 && ms.mailRelayUp ? "pill-ok" : "pill-warn"}`, text: `${ms.systemdUnitsHealthy || 0}/${ms.systemdUnitsTotal || 0} Timers OK` }),
          ),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Host Systemd Timers", `${ms.systemdUnitsHealthy || 0} / ${ms.systemdUnitsTotal || 0} OK`, `${ms.systemdUnitsFailed || 0} failed`),
          kpiCard("AIDE File Integrity", mInt.aideAgeHours != null ? `${mInt.aideAgeHours}h ago` : "—", `+${aideE.added || 0} ~${aideE.changed || 0} -${aideE.removed || 0} entries`),
          kpiCard("Postfix Mail Relay", mMail.up ? "UP" : "DOWN", `${mMail.queueMessages || 0} queued · ${mMail.configuredSenders || 0} senders`),
        ),
        mUnits.length ? buildTable(["Node", "Systemd Unit", "Last Run", "Last Success", "Status"], mUnits.map((u) => [
          u.node || "—",
          cellMono(u.unit, true),
          u.lastRunAt ? formatDate(u.lastRunAt) : "—",
          u.lastSuccessAt ? `${formatDate(u.lastSuccessAt)} (${u.lastSuccessAgeHours ?? "—"}h)` : "—",
          el("span", { class: `pill ${u.healthy ? "pill-ok" : "pill-err"}`, text: u.healthy ? "Succeeded" : "Failed" }),
        ])) : el("div", { class: "card-sub", text: "No host systemd maintenance metrics reported." }),
      ));
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Live Kubernetes Nodes (${(summary.nodes || []).length})` })),
      buildTable(["Node", "Status", "K3s Version", "OS", "Arch", "Allocatable"], (summary.nodes || []).map((n) => [
        el("strong", { text: n.name }),
        el("span", { class: `pill ${n.ready ? "pill-ok" : "pill-err"}`, text: n.ready ? "Ready" : "NotReady" }),
        n.kubeletVersion, n.osImage, n.arch, `${n.cpu} CPU · ${n.memory}`,
      ])),
    ));
    if (quotasRes && quotasRes.available && (quotasRes.quotas || []).length) {
      const parseK8sQty = (val) => {
        const s = String(val || "").trim();
        const m = /^([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)$/.exec(s);
        if (!m) return null;
        const n = Number(m[1]);
        const u = m[2];
        const mul = { "": 1, m: 1e-3, k: 1e3, M: 1e6, G: 1e9, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4 };
        return u in mul ? n * mul[u] : n;
      };
      const rqFlat = [];
      const rqRows = [];
      for (const rq of quotasRes.quotas) {
        for (const r of (rq.resources || [])) {
          const uNum = parseK8sQty(r.used);
          const hNum = parseK8sQty(r.hard);
          const pct = (uNum != null && hNum != null && hNum > 0) ? Math.min(100, Math.round((uNum / hNum) * 100)) : null;
          const barColor = pct == null ? "#6a33a6" : (pct >= 85 ? "#ef4444" : (pct >= 70 ? "#e8650f" : "#16a34a"));
          rqFlat.push([rq.namespace, rq.name, r.resource, r.used, r.hard, pct != null ? `${pct}%` : ""]);
          rqRows.push([
            el("span", { class: "pill pill-muted mono", text: rq.namespace }),
            cellMono(rq.name, true),
            cellMono(r.resource),
            el("span", { class: "mono", text: `${r.used} / ${r.hard}` }),
            pct != null ? el("div", { style: "min-width:130px" },
              el("div", { class: "mono", style: "font-size:11.5px;margin-bottom:3px", text: `${pct}%` }),
              el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
                el("div", { style: `height:100%;width:${pct}%;background:${barColor}` }),
              ),
            ) : "—",
          ]);
        }
      }
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Namespace ResourceQuotas (${quotasRes.quotas.length})` }),
            el("div", { class: "card-sub", text: "Real-time CPU, memory, pod, and PVC quota utilization across namespaces (orange >=70%, red >=85%)." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-namespace-quotas.csv", ["Namespace", "Quota", "Resource", "Used", "Hard", "UtilizationPct"], rqFlat),
          }),
        ),
        buildTable(["Namespace", "Quota", "Resource", "Used / Hard Limit", "Utilization"], rqRows),
      ));
    }
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Vault ExternalSecret Sync Status (${(summary.externalSecrets || []).length})` }),
          el("div", { class: "card-sub", text: "Force Sync triggers External Secrets Operator immediately in application namespaces (infra secrets remain protected; zero Secret reads)." }),
        ),
      ),
      buildTable(["Namespace", "ExternalSecret", "Status", "Reason", "Action"], (summary.externalSecrets || []).map((e) => [
        e.namespace,
        cellMono(e.name, true),
        el("span", { class: `pill ${e.ready ? "pill-ok" : "pill-err"}`, text: e.ready ? "SecretSynced" : "Error" }),
        e.reason || "—",
        ["apps", "apps-int", "apps-uat", "corp"].includes(e.namespace)
          ? el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Force Sync",
            onclick: async () => {
              try {
                const r = await apiRequest("POST", `/v1/live/externalsecrets/${encodeURIComponent(e.namespace)}/${encodeURIComponent(e.name)}/sync`, {});
                toast(`Triggered live Vault sync on ${r.namespace}/${r.name}`, "ok");
                renderView();
              } catch (err) { toast(err.message, "err"); }
            },
          })
          : el("span", { class: "pill pill-muted", text: "Protected" }),
      ])),
    ));
    const allEvents = (eventsRes && eventsRes.available && Array.isArray(eventsRes.events)) ? eventsRes.events : (summary.warningEvents || []).map((e) => Object.assign({ type: "Warning" }, e));
    const evNsSet = Array.from(new Set(allEvents.map((e) => e.namespace).filter(Boolean))).sort();
    const reasonCounts = {};
    for (const ev of allEvents) {
      const rsn = ev.reason || "Unknown";
      reasonCounts[rsn] = (reasonCounts[rsn] || 0) + Number(ev.count || 1);
    }
    const topReasons = Object.entries(reasonCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
    let activeReason = "";
    const evTypeSel = el("select", { style: "max-width:140px" },
      el("option", { value: "", text: `All (${allEvents.length})` }),
      el("option", { value: "Warning", text: `Warning (${allEvents.filter((e) => e.type === "Warning").length})` }),
      el("option", { value: "Normal", text: `Normal (${allEvents.filter((e) => e.type !== "Warning").length})` }),
    );
    const evNsSel = el("select", { style: "max-width:170px" },
      el("option", { value: "", text: "All namespaces" }),
      ...evNsSet.map((n) => el("option", { value: n, text: n })),
    );
    const evSearch = el("input", { type: "search", placeholder: "Search object or message…", style: "max-width:210px" });
    const reasonBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
    const evSlot = el("div");
    function paintEvents() {
      const tf = evTypeSel.value;
      const nf = evNsSel.value;
      const q = evSearch.value.trim().toLowerCase();
      reasonBar.textContent = "";
      if (topReasons.length) {
        reasonBar.appendChild(el("button", {
          class: `filter-pill${!activeReason ? " active" : ""}`,
          type: "button",
          text: "All Reasons",
          onclick: () => { activeReason = ""; paintEvents(); },
        }));
        for (const [rsn, cnt] of topReasons) {
          reasonBar.appendChild(el("button", {
            class: `filter-pill${activeReason === rsn ? " active" : ""}`,
            type: "button",
            text: `${rsn} (${cnt})`,
            onclick: () => { activeReason = (activeReason === rsn ? "" : rsn); paintEvents(); },
          }));
        }
      }
      const rows = allEvents.filter((e) =>
        (!tf || e.type === tf)
        && (!nf || e.namespace === nf)
        && (!activeReason || (e.reason || "Unknown") === activeReason)
        && (!q || `${e.object || ""} ${e.reason || ""} ${e.message || ""}`.toLowerCase().includes(q)),
      );
      evSlot.textContent = "";
      evSlot.appendChild(rows.length
        ? buildTable(["Type", "Namespace", "Object", "Reason", "Count", "Last Seen", "Message"], rows.slice(0, 80).map((ev) => [
          el("span", { class: `pill ${ev.type === "Warning" ? "pill-warn" : "pill-muted"}`, text: ev.type || "Normal" }),
          ev.namespace || "—",
          cellMono(ev.object),
          ev.reason,
          String(ev.count || 1),
          formatDate(ev.lastTimestamp),
          ev.message,
        ]))
        : el("div", { class: "card-sub", text: "Zero matching Kubernetes events." }));
    }
    evTypeSel.addEventListener("change", paintEvents);
    evNsSel.addEventListener("change", paintEvents);
    evSearch.addEventListener("input", paintEvents);
    paintEvents();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Cluster Events Explorer (${allEvents.length})` }),
          el("div", { class: "card-sub", text: "Newest-first Warning and Normal events across all readable namespaces with reason frequency chips." }),
        ),
        el("div", { class: "page-actions" },
          evTypeSel,
          evNsSel,
          evSearch,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-live-cluster-events.csv", ["Type", "Namespace", "Object", "Reason", "Count", "LastSeen", "Message"], allEvents.map((e) => [e.type, e.namespace, e.object, e.reason, e.count, e.lastTimestamp, e.message])),
          }),
        ),
      ),
      reasonBar,
      evSlot,
    ));
  } catch (err) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(err));
  }
}

