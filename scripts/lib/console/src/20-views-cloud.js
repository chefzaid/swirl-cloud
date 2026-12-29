/* ---------- Views ---------- */
function kpiCard(label, value, meta) {
  return el("div", { class: "kpi-card" },
    el("div", { class: "kpi-label", text: String(label ?? "") }),
    el("div", { class: "kpi-value", text: String(value ?? "—") }),
    meta != null && String(meta) !== "" ? el("div", { class: "kpi-meta", text: String(meta) }) : null,
  );
}

function pageHeader(title, desc, helpTopic, actions) {
  return el("div", { class: "page-header" },
    el("div", null,
      el("div", { class: "page-title-row" },
        el("h1", { class: "page-title", text: title }),
        helpTopic ? el("button", { class: "help-btn", type: "button", text: "?", title: t("helpTitle"), onclick: () => openHelpDrawer(helpTopic) }) : null,
      ),
      desc ? el("p", { class: "page-desc", text: desc }) : null,
    ),
    el("div", { class: "page-actions" }, actions || []),
  );
}

function openCreateView(kind) {
  state.createKind = kind;
  state.createOpen = true;
  state.createSize = "";
  navigate("resources");
}

async function downloadLiveDiagnosticsSnapshot() {
  try {
    const snap = await apiGet("/v1/live/diagnostics/snapshot");
    const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15);
    downloadFile(`swirl-cloud-diagnostics-${stamp}Z.json`, JSON.stringify(snap, null, 2), "application/json");
    toast(`Exported redacted diagnostic snapshot (SHA-256 ${String(snap.sha256 || "").slice(0, 12)})`, "ok");
  } catch (e) {
    toast(e.message, "err");
  }
}

async function openSovereigntyScorecardModal() {
  const holder = el("div", { class: "card-sub", text: "Computing live 8-pillar Sovereign Cloud & Operational Maturity Scorecard…" });
  let cachedSc = null;
  openModal("Swirl Cloud — Live 8-Pillar Sovereign Cloud Maturity Scorecard", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download Scorecard JSON",
      onclick: () => { if (cachedSc) downloadFile("swirl-sovereignty-scorecard.json", JSON.stringify(cachedSc, null, 2), "application/json"); },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const sc = await apiGet("/v1/live/sovereignty/scorecard");
    cachedSc = sc;
    const pls = sc.pillars || [];
    const gCls = (sc.overallScore >= 90) ? "ok" : (sc.overallScore >= 80 ? "warn" : "err");
    holder.textContent = "";
    holder.appendChild(el("div", { class: `callout ${gCls}`, style: "margin-bottom:12px", text: `Overall Sovereign Cloud Maturity: Grade ${sc.grade || "—"} (${sc.overallScore ?? 0}/100) · Measured live at ${formatDate(sc.generatedAt)}` }));
    holder.appendChild(buildTable(["Sovereignty & Ops Pillar", "Score", "Live Runtime Evidence"], pls.map((p) => {
      const pct = Math.max(0, Math.min(100, Math.round(Number(p.score || 0))));
      const col = pct >= 90 ? "var(--ok)" : (pct >= 75 ? "var(--warn)" : "var(--err)");
      return [
        el("strong", { text: p.label }),
        el("div", { style: "min-width:130px" },
          el("div", { class: "mono", style: "font-size:12px;font-weight:700;margin-bottom:2px", text: `${p.score}%` }),
          el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
            el("div", { style: `height:100%;width:${pct}%;background:${col}` }),
          ),
        ),
        el("span", { style: "font-size:12px", text: p.detail || "—" }),
      ];
    })));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to compute sovereignty scorecard" }));
  }
}

async function openExecutiveReportModal() {
  const holder = el("div", { class: "card-sub", text: "Compiling live Executive Platform Health & Sovereignty Report across Kubernetes, Argo CD, Vault, Prometheus, Elasticsearch, and GitLab…" });
  let cachedRep = null;
  openModal("Swirl Cloud — Executive Platform Health & Sovereignty Report", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download Markdown (.md)",
      onclick: () => {
        if (!cachedRep) return;
        const stamp = new Date().toISOString().slice(0, 10);
        downloadBlob(`swirl-cloud-executive-report-${stamp}.md`, cachedRep.markdown || "", "text/markdown");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download JSON",
      onclick: () => {
        if (!cachedRep) return;
        const stamp = new Date().toISOString().slice(0, 10);
        downloadBlob(`swirl-cloud-executive-report-${stamp}.json`, JSON.stringify(cachedRep, null, 2), "application/json");
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const rep = await apiGet("/v1/live/executive/report");
    cachedRep = rep;
    holder.textContent = "";
    if (!rep || !rep.available) {
      holder.appendChild(el("div", { class: "callout warn", text: "Live executive report requires Kubernetes or Prometheus connectivity." }));
      return;
    }
    const mdBox = renderSafeMarkdown(rep.markdown || "");
    mdBox.style.maxHeight = "65vh";
    mdBox.style.overflow = "auto";
    holder.appendChild(mdBox);
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(renderActionableError(e));
  }
}

async function openReleasePreflightModal() {
  const holder = el("div", { class: "card-sub", text: "Evaluating 8 live production release pre-flight gates across release freezes, nodes, Argo CD, CrashLoops/OOMKills, Vault/ESO, alerts, TLS certs, and storage runway…" });
  let cachedPf = null;
  openModal("Swirl Cloud — Live Production Release Pre-Flight Gate", holder, [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download Gate Proof JSON",
      onclick: () => {
        if (!cachedPf) return;
        downloadBlob("swirl-release-preflight.json", JSON.stringify(cachedPf, null, 2), "application/json");
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const pf = await apiGet("/v1/live/deploy/preflight");
    cachedPf = pf;
    holder.textContent = "";
    const goBanner = el("div", {
      class: `callout ${pf.readyToDeploy ? "ok" : "err"}`,
      style: "margin-bottom:12px",
      text: pf.readyToDeploy
        ? `GO FOR DEPLOY — ${pf.passedCount}/${pf.totalChecks} gates passed (${pf.scorePct}%, 0 blocking failures).`
        : `NO-GO — ${pf.blockingFailures} blocking gate failure(s) detected (${pf.passedCount}/${pf.totalChecks} passed). Resolve before production rollout.`,
    });
    holder.appendChild(goBanner);
    holder.appendChild(buildTable(["Gate", "Type", "Status", "Live Evidence"], (pf.checks || []).map((c) => [
      el("strong", { text: c.label }),
      el("span", { class: "pill pill-muted", text: c.blocking ? "Blocking" : "Advisory" }),
      el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
      c.detail || "—",
    ])));
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(renderActionableError(e));
  }
}

function renderOverview(container) {
  const u = (state.quota && state.quota.used) || {};
  const l = (state.quota && state.quota.limits) || {};
  const pendingAppr = state.approvals.filter((a) => a.status === "pending").length;
  const frozen = state.freeze && state.freeze.frozen;

  container.appendChild(pageHeader(
    `${state.org} / ${state.project}`,
    t("overviewDesc"),
    "overview",
    [
      el("button", { class: "btn", type: "button", text: t("refresh"), onclick: async () => { try { await refreshCoreData(); renderView(); } catch (e) { toast(e.message, "err"); } } }),
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn btn-primary", type: "button", text: "Diagnostics Hub (Shift+D)", onclick: () => openDiagnosticsHubModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "8-Domain Score", onclick: () => openPlatformScorecardModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Release Pre-Flight", onclick: () => openReleasePreflightModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Sovereignty Grade", onclick: () => openSovereigntyScorecardModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Golden Signals",
            onclick: async () => {
              const gSlot = el("div", { class: "card-sub", text: "Querying live Google SRE Four Golden Signals (Latency, Traffic, Errors, Saturation)…" });
              openModal("Swirl Cloud — Live SRE Four Golden Signals", gSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/observability/golden-signals");
                const sg = res.signals || {};
                const lat = sg.latency || {};
                const trf = sg.traffic || {};
                const err = sg.errors || {};
                const sat = sg.saturation || {};
                gSlot.textContent = "";
                gSlot.appendChild(el("div", { class: "kpi-grid" },
                  kpiCard("1. Latency (Edge P95)", lat.traefikP95Ms != null ? `${lat.traefikP95Ms} ms` : "—", `P50 ${lat.traefikP50Ms ?? "—"} ms · P99 ${lat.traefikP99Ms ?? "—"} ms`),
                  kpiCard("2. Traffic (5m RPS)", `${trf.traefikRps5m ?? 0} req/s`, "Traefik HTTPS edge throughput"),
                  kpiCard("3. Errors (5xx Rate)", `${err.error5xxPct ?? 0}%`, `4xx: ${err.error4xxRps ?? 0}/s · ${err.firingAlerts || 0} firing alerts`),
                  kpiCard("4. Saturation (Host)", `CPU ${sat.hostCpuPct ?? "—"}% · RAM ${sat.hostRamPct ?? "—"}%`, `Disk ${sat.rootDiskPct ?? "—"}% · PG Pool ${sat.postgresPoolPct ?? "—"}%`),
                ));
              } catch (e) {
                gSlot.textContent = "";
                gSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Platform Scorecard",
            onclick: async () => {
              const pSlot = el("div", { class: "card-sub", text: "Evaluating 6-dimension Executive Platform Health & Maturity Scorecard…" });
              let cachedMd = "";
              openModal("Swirl Cloud — Executive Platform Scorecard", pSlot, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-platform-scorecard.md", cachedMd, "text/markdown"); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/platform/scorecard");
                cachedMd = res.markdown || "";
                const dims = res.dimensions || [];
                pSlot.textContent = "";
                pSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Platform Grade", res.grade || "—", `Overall ${res.overallScore ?? 0} / 100`),
                  kpiCard("Evidence SHA-256", (res.integritySha256 || "").slice(0, 12), `${dims.length} live dimensions`),
                ));
                pSlot.appendChild(buildTable(["Platform Dimension", "Score", "Live Runtime Evidence"], dims.map((d) => [
                  el("strong", { text: d.name }),
                  el("span", { class: `pill ${d.score >= 90 ? "pill-ok" : (d.score >= 70 ? "pill-warn" : "pill-err")} mono`, text: `${d.score} / 100` }),
                  el("span", { class: "mono", style: "font-size:12px", text: d.detail }),
                ])));
              } catch (e) {
                pSlot.textContent = "";
                pSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", {
            class: "btn",
            type: "button",
            text: "Shift Handover",
            onclick: async () => {
              const hSlot = el("div", { class: "card-sub", text: "Compiling SHA-256 SRE On-Call Shift Handover Brief…" });
              let cachedMd = "";
              openModal("Swirl Cloud — SRE On-Call Shift Handover Brief", hSlot, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Markdown", onclick: () => { if (cachedMd) copyText(cachedMd); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Download .md", onclick: () => { if (cachedMd) downloadFile("swirl-sre-handover.md", cachedMd, "text/markdown"); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/sre/handover");
                cachedMd = res.markdown || "";
                const smH = res.summary || {};
                hSlot.textContent = "";
                hSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Firing Alerts", String(smH.firingAlerts || 0), "Active Prometheus alerts"),
                  kpiCard("Fleet Rollouts", `${smH.rolloutsReadyPct ?? 100}%`, `${smH.stalledRollouts || 0} stalled`),
                  kpiCard("Argo CD Convergence", `${smH.argocdFleetSyncPct ?? 100}%`, `${smH.criticalStuckPods || 0} critical stuck pods`),
                ));
                hSlot.appendChild(el("pre", { class: "code-box", style: "max-height:50vh;overflow:auto;font-size:11.5px", text: cachedMd }));
              } catch (e) {
                hSlot.textContent = "";
                hSlot.appendChild(renderActionableError(e));
              }
            },
          })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Executive Report", onclick: () => openExecutiveReportModal() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn", type: "button", text: "Export Diagnostics", onclick: () => downloadLiveDiagnosticsSnapshot() })
        : null,
      (state.me && state.me.live_k8s)
        ? el("button", { class: "btn btn-primary", type: "button", text: "Live Cluster Ops", onclick: () => navigate("live-cluster") })
        : el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => openCreateView("vm") }),
    ],
  ));

  // Enterprise Live Platform Command Center (shown prominently at top whenever live backends are active)
  const me = state.me || {};
  if (me.live_k8s || me.live_vault || me.live_keycloak || me.live_gitlab) {
    const liveKpiSlot = el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
      kpiCard("Live Cluster", "Loading…", "Nodes · Pods · ExternalSecrets"),
      kpiCard("Server Headroom", "Loading…", "CPU · RAM · Pod Budget"),
      kpiCard("Datastores & Storage", "Loading…", "PG · Redis · Kafka · Longhorn"),
      kpiCard("GitOps & Alerts", "Loading…", "Argo CD Fleet · Prometheus"),
      kpiCard("Live Compliance", "Loading…", "32 Checks · 9 EU Frameworks"),
      kpiCard("Live Metering", "Loading…", "Prometheus EUR Allocation"),
    );
    const liveHero = el("div", { class: "card", style: "margin-bottom:16px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Sovereign Platform Control Plane" }),
          el("div", { class: "card-sub", text: "Connected directly to live cluster APIs with least-privilege RBAC, write-only Vault policies, and append-only audit trails." }),
        ),
        el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;align-items:center" },
          el("button", { class: "btn btn-sm", type: "button", text: "Incident Triage", onclick: () => openLiveIncidentTriageModal() }),
          buildAutoRefreshControl(),
          el("span", { class: `pill ${me.live_k8s ? "pill-ok" : "pill-muted"}`, text: me.live_k8s ? "K8s LIVE" : "K8s Offline" }),
          el("span", { class: `pill ${me.live_vault ? "pill-ok" : "pill-muted"}`, text: me.live_vault ? "Vault LIVE" : "Vault Offline" }),
          el("span", { class: `pill ${me.live_keycloak ? "pill-ok" : "pill-muted"}`, text: me.live_keycloak ? "Keycloak IAM LIVE" : "IAM Offline" }),
          el("span", { class: `pill ${me.live_gitlab ? "pill-ok" : "pill-muted"}`, text: me.live_gitlab ? "GitLab GitOps LIVE" : "GitLab Offline" }),
        ),
      ),
      liveKpiSlot,
      el("div", { class: "grid-3" }, [
        { title: "Live Cluster & Audited Exec", tag: "K8s", desc: "Restart/scale workloads, stream logs, audited WebSocket shell, Argo CD sync & rollback.", run: () => navigate("live-cluster") },
        { title: "Backups & 1-Click DB Restore", tag: "DR", desc: "Longhorn snapshots, sandbox PVC restore, and PostgreSQL/MongoDB restore verification Jobs.", run: () => { state.liveTab = "backups"; navigate("live-cluster"); } },
        { title: "People & Access (IAM)", tag: "SSO", desc: "Live Keycloak users, groups, invites, password/MFA resets, and instant JML offboarding.", run: () => navigate("live-iam") },
        { title: "Write-Only Vault & Webhooks", tag: "KV", desc: "Write/patch app secrets without exposing plaintext and dispatch signed HMAC webhooks.", run: () => navigate("config-webhooks") },
        { title: "FinOps Invoices & Auto-Sleep", tag: "EUR", desc: "Live Prometheus EUR metering, SHA-256 sealed invoices, and non-prod office-hours CronJobs.", run: () => { state.finopsTab = "live-metering"; navigate("finops"); } },
        { title: "HYOK Kill-Switch & Auditor Room", tag: "SEC", desc: "Live Vault Transit HYOK lock/restore, K8s support-access RBAC, and external Auditor Portal.", run: () => navigate("security-trust") },
      ].map((c) => el("button", { class: "launcher-card", type: "button", onclick: c.run },
        el("div", { class: "choice-title" }, el("span", { text: c.title }), cellPill(c.tag, "ok")),
        el("div", { class: "choice-desc", text: c.desc }),
      ))),
    );
    container.appendChild(liveHero);

    // Live Prometheus Time-Series Telemetry Trends (1h / 6h / 24h / 7d)
    const trendsCard = el("div", { class: "card", style: "margin-bottom:16px" });
    const trendsGrid = el("div", { class: "grid-3" }, el("div", { class: "card-sub", text: "Loading live Prometheus time-series…" }));
    state.trendWindow = state.trendWindow || "6h";
    const winBtns = el("div", { class: "page-actions" });
    async function loadTrends(win) {
      state.trendWindow = win;
      winBtns.textContent = "";
      for (const wopt of ["1h", "6h", "24h", "7d"]) {
        winBtns.appendChild(el("button", {
          class: `filter-pill${state.trendWindow === wopt ? " active" : ""}`,
          type: "button",
          text: wopt,
          onclick: () => loadTrends(wopt),
        }));
      }
      const tr = await apiGet(`/v1/live/metrics/trends?window=${encodeURIComponent(win)}`).catch(() => ({ available: false, series: [] }));
      trendsGrid.textContent = "";
      if (!tr || !tr.available || !(tr.series || []).length) {
        trendsCard.style.display = "none";
        return;
      }
      trendsCard.style.display = "";
      for (const s of tr.series) {
        trendsGrid.appendChild(renderTrendChartCard(s));
      }
    }
    trendsCard.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Live Cluster Telemetry Trends (Prometheus Time-Series)" }),
        el("div", { class: "card-sub", text: "Real-time CPU, memory, Traefik ingress RPS, synthetic probe latency, network throughput, and NVMe disk utilization." }),
      ),
      winBtns,
    ));
    trendsCard.appendChild(trendsGrid);
    container.appendChild(trendsCard);
    loadTrends(state.trendWindow);

    const topCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    container.appendChild(topCard);
    apiGet("/v1/live/metrics/top?limit=8").then((topData) => {
      if (!topData || !topData.available) return;
      const modes = [
        { id: "topCpu", label: "Top CPU", field: "cpuMillicores", unit: "m", color: "#6a33a6" },
        { id: "topMemory", label: "Top Memory", field: "memoryMiB", unit: "MiB", color: "#e8650f" },
        { id: "topNetwork", label: "Top Network", field: "networkKiBs", unit: "KiB/s", color: "#16a34a" },
        { id: "topRestarts", label: "Top Restarts", field: "restarts", unit: "restarts", color: "#ef4444" },
      ];
      let activeMode = "topCpu";
      const tabsEl = el("div", { class: "filter-pills" });
      const bodyEl = el("div");
      function paintTop() {
        const m = modes.find((x) => x.id === activeMode) || modes[0];
        tabsEl.textContent = "";
        for (const opt of modes) {
          const cnt = (topData[opt.id] || []).length;
          tabsEl.appendChild(el("button", {
            class: `filter-pill${activeMode === opt.id ? " active" : ""}`,
            type: "button",
            text: `${opt.label} (${cnt})`,
            onclick: () => { activeMode = opt.id; paintTop(); },
          }));
        }
        const rows = topData[m.id] || [];
        const maxVal = Math.max(1, ...rows.map((r) => Number(r[m.field] || 0)));
        bodyEl.textContent = "";
        if (!rows.length) {
          bodyEl.appendChild(el("div", { class: "card-sub", text: `No pods reported for ${m.label}.` }));
          return;
        }
        bodyEl.appendChild(buildTable(["#", "Namespace", "Pod", m.label, "Actions"], rows.map((r, idx) => {
          const val = Number(r[m.field] || 0);
          const pct = Math.min(100, Math.round((val / maxVal) * 100));
          const podRef = { namespace: r.namespace, name: r.pod };
          return [
            el("span", { class: "mono", style: "color:var(--muted)", text: String(idx + 1) }),
            el("span", { class: "pill pill-muted mono", text: r.namespace }),
            cellMono(r.pod, true),
            el("div", { style: "min-width:160px" },
              el("div", { class: "mono", style: "font-size:12px;margin-bottom:3px", text: `${val} ${m.unit}` }),
              el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
                el("div", { style: `height:100%;width:${pct}%;background:${m.color}` }),
              ),
            ),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Inspect + Charts", onclick: () => openLivePodDetailModal(podRef) }),
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => openLivePodLogsModal(podRef) }),
            ),
          ];
        })));
      }
      paintTop();
      topCard.style.display = "";
      topCard.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live SRE Top-Consumers Leaderboard (kubectl top)" }),
          el("div", { class: "card-sub", text: "Highest live CPU, memory working set, network I/O, and container restart pods on swirl-node-01." }),
        ),
        el("div", { class: "page-actions" },
          tabsEl,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => {
              const m = modes.find((x) => x.id === activeMode) || modes[0];
              downloadCsv(`swirl-live-${m.id}.csv`, ["Namespace", "Pod", m.field], (topData[m.id] || []).map((r) => [r.namespace, r.pod, r[m.field]]));
            },
          }),
        ),
      ));
      topCard.appendChild(bodyEl);
    }).catch(() => {});

    Promise.all([
      apiGet("/v1/live/cluster/summary").catch(() => null),
      apiGet("/v1/live/capacity").catch(() => null),
      apiGet("/v1/live/datastores").catch(() => null),
      apiGet("/v1/live/argocd/applications").catch(() => null),
      apiGet("/v1/live/alerts").catch(() => null),
      apiGet("/v1/compliance/live").catch(() => null),
      apiGet("/v1/live/metering").catch(() => null),
    ]).then(([sum, capRes, dsRes, argoRes, alertsRes, comp, met]) => {
      liveKpiSlot.textContent = "";
      const nodes = (sum && sum.nodes) || [];
      const readyNodes = nodes.filter((n) => n.ready).length;
      const esList = Array.isArray(sum && sum.externalSecrets) ? sum.externalSecrets : [];
      const esReady = esList.filter((x) => x.ready).length;
      const podsCount = (met && met.totals && met.totals.pods) || (sum && sum.counts && sum.counts.podsRunning) || 0;
      liveKpiSlot.appendChild(kpiCard(
        "Live Cluster",
        `${readyNodes}/${nodes.length || 1} Ready`,
        `${podsCount} live pods · ES ${esList.length ? `${esReady}/${esList.length}` : "—"}`,
      ));

      const ct = (capRes && capRes.available && capRes.totals) || null;
      liveKpiSlot.appendChild(kpiCard(
        "Server Headroom",
        ct ? `${ct.cpuRequestPct}% CPU · ${ct.memoryRequestPct}% RAM` : "—",
        ct ? `${ct.activePods}/${ct.allocatablePods} pods · ${ct.headroomStatus}` : "Node capacity budget",
      ));

      const dsm = (dsRes && dsRes.available && dsRes.summary) || null;
      liveKpiSlot.appendChild(kpiCard(
        "Datastores & Storage",
        dsm ? `${dsm.servicesHealthy}/${dsm.servicesTotal} UP` : "—",
        dsm ? `LH ${dsm.longhornHealthy}/${dsm.longhornVolumes} · ${dsm.longhornDiskUsedGiB}/${dsm.longhornDiskCapacityGiB} GiB` : "PG · Redis · Kafka · Longhorn",
      ));

      const apps = (argoRes && argoRes.applications) || [];
      const healthyApps = apps.filter((a) => a.syncStatus === "Synced" && a.healthStatus === "Healthy").length;
      const alSum = (alertsRes && alertsRes.available && alertsRes.summary) || null;
      const alertMeta = alSum
        ? `${alSum.critical || 0} critical · ${alSum.firing || 0} firing (${alSum.totalRules || 0} rules)`
        : "Prometheus alerts";
      liveKpiSlot.appendChild(kpiCard(
        "Argo CD & Alerts",
        apps.length ? `${healthyApps}/${apps.length} Synced` : "—",
        alertMeta,
      ));

      const chkMap = (comp && comp.checks) || {};
      const chkVals = Object.values(chkMap);
      const chkPass = chkVals.filter((v) => v === 2).length;
      const isoPct = comp && comp.frameworks && comp.frameworks.iso27001 ? Math.round((comp.frameworks.iso27001.passing_ratio || 0) * 100) : null;
      liveKpiSlot.appendChild(kpiCard(
        "Live Compliance",
        chkVals.length ? `${chkPass}/${chkVals.length} Pass` : "—",
        isoPct !== null ? `ISO 27001: ${isoPct}% passing` : "9 EU frameworks monitored",
      ));

      const mt = (met && met.available && met.totals) ? met.totals : null;
      liveKpiSlot.appendChild(kpiCard(
        "Live Monthly Metering",
        mt ? formatEur(mt.estimatedMonthlyEur) : "—",
        mt ? `${mt.cpuCores} vCPU · ${mt.memoryGiB} GiB · ${mt.storageGiB} GiB` : "Prometheus metering",
      ));
    });
  }

  container.appendChild(el("div", { class: "kpi-grid" },
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Active Resources" }),
      el("div", { class: "kpi-value", text: String(state.resources.length) }),
      el("div", { class: "kpi-meta", text: `Limit: ${l.resources ?? "—"} · Recycle Bin: ${state.deletedResources.length}` }),
      meter(u.resources || 0, l.resources || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Fixed Monthly Commitment" }),
      el("div", { class: "kpi-value", text: formatEur(u.monthly_eur || 0) }),
      el("div", { class: "kpi-meta", text: `Ceiling: ${formatEur(l.monthly_ceiling_eur || 0)}` }),
      meter(u.monthly_eur || 0, l.monthly_ceiling_eur || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Compute Headroom" }),
      el("div", { class: "kpi-value", text: `${u.vcpu ?? 0} / ${l.vcpu ?? 0} vCPU` }),
      el("div", { class: "kpi-meta", text: `RAM: ${u.memory_mib ?? 0} / ${l.memory_mib ?? 0} MiB · Vol: ${u.volume_gib ?? 0}/${l.volume_gib ?? 0} GiB` }),
      meter(u.vcpu || 0, l.vcpu || 1),
    ),
    el("div", { class: "kpi-card" },
      el("div", { class: "kpi-label", text: "Governance & Guardrails" }),
      el("div", { class: "kpi-value", style: "font-size:18px;display:flex;gap:6px;align-items:center" },
        statusPill(frozen ? "frozen" : "open"),
        el("span", { style: "font-size:13px;font-weight:600;color:var(--muted)", text: `${pendingAppr} pending approvals` }),
      ),
      el("div", { class: "kpi-meta", text: "RBAC · Fixed EUR Lock · Audit Trail active" }),
    ),
  ));

  // Quick launchers
  const launchers = RESOURCE_CATALOG.filter((r) => ["vm", "network", "postgres", "kubernetes", "bucket"].includes(r.kind));
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Quick Launch" }),
        el("div", { class: "card-sub", text: "Pick a building block to preview its fixed EUR/mo cost and IaC output before ordering." }),
      ),
    ),
    el("div", { class: "grid-3" }, launchers.map((r) =>
      el("button", { class: "launcher-card", type: "button", onclick: () => openCreateView(r.kind) },
        el("div", { class: "choice-title" }, el("span", { text: loc(r.name) }), cellPill(r.icon)),
        el("div", { class: "choice-desc", text: loc(r.desc) }),
      )
    )),
  ));

  // Recent resources + activity
  const twoCol = el("div", { class: "grid-2" });
  const resCard = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Project Resources" }),
      el("button", { class: "btn btn-sm", type: "button", text: "View All", onclick: () => navigate("resources") }),
    ),
  );
  if (!state.resources.length) {
    resCard.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: t("emptyResourcesTitle") }),
      el("div", { class: "empty-desc", text: t("emptyResourcesDesc") }),
      el("button", { class: "btn btn-primary btn-sm", type: "button", text: t("newResource"), onclick: () => openCreateView("vm") }),
    ));
  } else {
    resCard.appendChild(buildTable(["Name", "Kind", "Size", "State", perMonthLabel()],
      state.resources.slice(0, 6).map((r) => ({
        raw: r,
        cells: [el("strong", { text: r.name }), r.kind, cellMono(r.size), statusPill(r.actual_state), formatEur(r.monthly_eur)],
      })),
      { onRowClick: (r) => openResourceDrawer(r) },
    ));
  }
  twoCol.appendChild(resCard);

  const actCard = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Recent Operations & Activity" }),
      el("button", { class: "btn btn-sm", type: "button", text: "Full Audit", onclick: () => navigate("audit") }),
    ),
  );
  const actBody = el("div", { text: t("loading") });
  actCard.appendChild(actBody);
  twoCol.appendChild(actCard);
  container.appendChild(twoCol);

  // Guided 10-Minute First Steps Checklist
  const hasVpc = state.resources.some((r) => r.kind === "network");
  const hasWorkload = state.resources.some((r) => ["vm", "postgres", "kubernetes", "valkey", "clickhouse"].includes(r.kind));
  const hasStorage = state.resources.some((r) => ["bucket", "volume"].includes(r.kind));
  const hasCustomCeil = Boolean(state.quota && state.quota.limits && state.quota.limits.monthly_ceiling_eur);
  const steps = [
    { done: hasVpc, label: "Create an isolated Private VPC (Kube-OVN)", action: "Launch VPC", run: () => openCreateView("network") },
    { done: hasWorkload, label: "Provision a VM, Managed PostgreSQL, or Kamaji K8s cluster", action: "Launch Workload", run: () => openCreateView("vm") },
    { done: hasStorage, label: "Attach encrypted Block Storage or S3 Object Bucket", action: "Open S3 Studio", run: () => navigate("storage-drains") },
    { done: hasCustomCeil, label: "Verify fixed EUR quotas, FOCUS 1.0 export & Office-Hours savings", action: "Open FinOps", run: () => navigate("finops") },
    { done: false, label: "Review live cluster compliance proof (NIS2 / ISO 27001 / DORA)", action: "Open Compliance", run: () => navigate("compliance") },
  ];
  const doneCnt = steps.filter((s) => s.done).length;
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Guided 10-Minute First Steps (${doneCnt}/${steps.length} complete)` }),
        el("div", { class: "card-sub", text: "Every step runs through the same /v1 API, fixed EUR catalog, and append-only audit log." }),
      ),
      el("span", { class: `pill ${state.sseConnected ? "pill-ok pill-pulse" : "pill-muted"}`, text: state.sseConnected ? "Live Stream Connected" : "Auto-Refresh Ready" }),
    ),
    meter(doneCnt, steps.length),
    el("div", { style: "display:flex;flex-direction:column;gap:8px;margin-top:12px" }, steps.map((s) =>
      el("div", { class: "toolbar", style: "margin-bottom:0;padding:8px 10px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg)" },
        el("div", { class: "check-row" },
          el("span", { class: `pill ${s.done ? "pill-ok" : "pill-muted"}`, text: s.done ? "Done" : "Next" }),
          el("span", { text: s.label }),
        ),
        el("button", { class: "btn btn-sm", type: "button", text: s.action, onclick: s.run }),
      )
    )),
  ));

  // Live Cluster Telemetry & Zero-CDN SVG Sparklines
  const obsSlot = el("div");
  container.appendChild(obsSlot);
  const drawSpark = (series, stroke) => {
    const pts = (series && series.length >= 2) ? series : [0, 0];
    const w = 160; const h = 34;
    const minV = Math.min(...pts, 0);
    const maxV = Math.max(...pts, 100);
    const span = (maxV - minV) || 1;
    const coords = pts.map((v, i) => `${((i / (pts.length - 1)) * w).toFixed(1)},${(h - ((v - minV) / span) * (h - 6) - 3).toFixed(1)}`).join(" ");
    const s = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, style: "display:block;margin-top:6px" });
    s.appendChild(svgEl("polyline", { fill: "none", stroke, "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", points: coords }));
    return s;
  };
  apiGet("/observability/cluster").then((obs) => {
    if (!obs || !obs.available) return;
    const alerts = obs.firing_alerts || [];
    const argoApps = obs.argocd_apps || [];
    obsSlot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Live Cluster Health, GitOps Fleet & 1h Telemetry Sparklines (Prometheus)" }),
        el("span", { class: `pill ${obs.targets_down ? "pill-err" : "pill-ok"}`, text: `${obs.targets_up} targets up · ${obs.targets_down} down` }),
      ),
      el("div", { class: "kpi-grid", style: "margin-bottom:0" },
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Cluster CPU Load" }),
          el("div", { class: "kpi-value", text: obs.cpu_pct !== null ? `${obs.cpu_pct}%` : "—" }),
          drawSpark(obs.cpu_series, "#b9a1de"),
        ),
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Cluster Memory Used" }),
          el("div", { class: "kpi-value", text: obs.memory_pct !== null ? `${obs.memory_pct}%` : "—" }),
          drawSpark(obs.memory_series, "#e8650f"),
        ),
        el("div", { class: "kpi-card" },
          el("div", { class: "kpi-label", text: "Firing Prometheus Alerts" }),
          el("div", { class: "kpi-value", text: String(alerts.length) }),
          el("div", { class: "kpi-meta", text: alerts.length ? alerts.slice(0, 2).map((a) => a.name).join(", ") : "All alerts clear" }),
        ),
      ),
      argoApps.length ? el("div", { style: "margin-top:14px;padding-top:12px;border-top:1px solid var(--border)" },
        el("div", { class: "kpi-label", style: "margin-bottom:8px", text: `Live Argo CD GitOps Applications (${argoApps.length})` }),
        el("div", { class: "page-actions" }, argoApps.map((app) => {
          const ok = app.sync_status === "Synced" && app.health_status === "Healthy";
          const warn = app.health_status === "Progressing";
          return el("span", {
            class: `pill ${ok ? "pill-ok" : warn ? "pill-warn" : "pill-err"}`,
            title: `${app.sync_status} / ${app.health_status}`,
            text: `${app.name}: ${app.sync_status} · ${app.health_status}`,
          });
        })),
      ) : null,
    ));
  }).catch(() => {});

  apiGet(`${scopeBase()}/events?limit=8`).then((ev) => {
    actBody.textContent = "";
    const items = ev.items || [];
    if (!items.length) {
      actBody.appendChild(el("div", { class: "empty-state", text: "No project events yet." }));
    } else {
      actBody.appendChild(buildTable(["Time", "Actor", "Action", "Result"],
        items.map((e) => [String(e.timestamp || "").slice(11, 19), e.actor, e.action, statusPill(e.result)])));
    }
  }).catch((e) => { actBody.textContent = ""; actBody.appendChild(renderActionableError(e)); });

  // Unified Ubicloud & Cozystack Cloud Parity Launchpad (direct links to every module & engine)
  const capMap = (state.driverCapabilities && state.driverCapabilities.kinds) || {};
  const liveReadyCnt = Object.values(capMap).filter((v) => v && v.available).length;
  const totalCapCnt = Object.keys(capMap).length || 17;
  const tofuSnippet = `terraform {\n  required_providers {\n    swirlcloud = { source = "registry.opentofu.org/swirl-cloud/swirlcloud", version = "~> 0.1" }\n  }\n}\nprovider "swirlcloud" {\n  endpoint = "${window.location ? window.location.origin : "https://console.example.eu"}/v1"\n  org      = "${state.org}"\n  project  = "${state.project}"\n}`;
  container.appendChild(el("div", { class: "card", style: "margin-top:14px" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Cloud IaaS & PaaS Parity Hub (Ubicloud + Cozystack)" }),
        el("div", { class: "card-sub", text: `Live driver: ${(state.driverCapabilities && state.driverCapabilities.driver) || "kubectl"} · ${liveReadyCnt}/${totalCapCnt} resource kinds ready · direct links to every compute, DBaaS, K8s, S3, LB, AI, RAG & IaC module.` }),
      ),
      el("div", { class: "page-actions" },
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Sync Live State",
          onclick: async () => {
            try {
              const s = await apiRequest("POST", "/sync/run", {});
              toast(`Synced ${(s.resources && s.resources.synced) || 0} live resource(s)`, "ok");
              await refreshCoreData();
              renderView();
            } catch (e) { toast(String(e.message || e), "err"); }
          },
        }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "OpenTofu Provider HCL",
          onclick: () => openModal("Real Go OpenTofu Provider (swirl-cloud/swirlcloud)", el("div", null,
            el("div", { class: "callout ok", style: "margin-bottom:8px", text: "Supports all 19 swirlcloud_* resources (vm, postgres, mariadb, kafka, rabbitmq, nats, opensearch, qdrant, ferretdb, clickhouse, valkey, kubernetes, bucket, loadbalancer, network, public_ip, volume, firewall, runner) + data.swirlcloud_capabilities." }),
            el("pre", { class: "code-box", text: tofuSnippet }),
          ), [
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy HCL", onclick: () => copyText(tofuSnippet, "OpenTofu provider HCL") }),
            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
          ]),
        }),
      ),
    ),
    el("div", { class: "page-actions", style: "flex-wrap:wrap;gap:8px" },
      el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ KVM VM", onclick: () => openCreateView("vm") }),
      el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ Managed K8s (Kamaji)", onclick: () => openCreateView("kubernetes") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ PostgreSQL (CNPG)", onclick: () => openCreateView("postgres") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ MariaDB", onclick: () => openCreateView("mariadb") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ ClickHouse", onclick: () => openCreateView("clickhouse") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Valkey", onclick: () => openCreateView("valkey") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Kafka", onclick: () => openCreateView("kafka") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ RabbitMQ", onclick: () => openCreateView("rabbitmq") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ NATS", onclick: () => openCreateView("nats") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ OpenSearch", onclick: () => openCreateView("opensearch") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Qdrant Vector DB", onclick: () => openCreateView("qdrant") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ FerretDB (MongoDB)", onclick: () => openCreateView("ferretdb") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ L4/L7 HTTPS LB", onclick: () => openCreateView("loadbalancer") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Dual-Stack VPC", onclick: () => openCreateView("network") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ Floating IP", onclick: () => openCreateView("public_ip") }),
      el("button", { class: "btn btn-sm", type: "button", text: "+ S3 Bucket (COSI)", onclick: () => openCreateView("bucket") }),
      el("button", { class: "btn btn-sm", type: "button", text: "S3 & SeaweedFS", onclick: () => navigate("storage-drains") }),
      el("button", { class: "btn btn-sm", type: "button", text: "CI Runners & Cache", onclick: () => { state.devTab = "runners"; navigate("dev-studio"); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "AI Playground & RAG", onclick: () => navigate("ai-hub") }),
      el("button", { class: "btn btn-sm", type: "button", text: "Catalog Packages", onclick: () => navigate("apps") }),
      el("button", { class: "btn btn-sm", type: "button", text: "Hosts & Multi-Node", onclick: () => navigate("hosts") }),
    ),
  ));
}

function renderCreatePanel(parent) {
  const card = el("div", { class: "card" });
  card.appendChild(el("div", { class: "card-header" },
    el("div", null,
      el("h3", { class: "card-title", text: "Guided Resource Provisioner" }),
      el("div", { class: "card-sub", text: "Choose a service, size, and EU region. Review fixed EUR impact and CLI parity before creating." }),
    ),
    el("button", { class: "btn btn-ghost btn-sm", type: "button", text: t("close"), onclick: () => { state.createOpen = false; renderView(); } }),
  ));

  const errSlot = el("div");
  card.appendChild(errSlot);

  // Step 1: Resource kind grid
  // Live driver: kinds whose operator API is not installed cannot be ordered yet.
  const kindCap = (kind) => state.driverCaps[kind] || { available: true, missing: [] };
  const kindGrid = el("div", { class: "grid-3", style: "margin-bottom:14px" }, RESOURCE_CATALOG.map((item) =>
    el("button", {
      class: `choice-card${state.createKind === item.kind ? " selected" : ""}`,
      type: "button",
      onclick: () => { state.createKind = item.kind; state.createSize = ""; renderView(); },
    },
      el("div", { class: "choice-title" }, el("span", { text: loc(item.name) }),
        kindCap(item.kind).available
          ? cellPill(item.icon)
          : cellPill("operator missing", "warn")),
      el("div", { class: "choice-desc", text: loc(item.desc) }),
    )
  ));
  card.appendChild(kindGrid);
  if (!kindCap(state.createKind).available) {
    card.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px",
      text: `This cluster cannot provision this service yet: it does not serve ${kindCap(state.createKind).missing.join(", ")}. Install the operator, then retry; orders are refused until then.` }));
  }

  // Step 2: Size cards
  const sizes = state.sizes[state.createKind] || [{ name: "standard", monthlyEur: 0 }];
  if (!state.createSize || !sizes.some((s) => s.name === state.createSize)) {
    state.createSize = sizes[0].name;
  }
  const activeSizeObj = sizes.find((s) => s.name === state.createSize) || sizes[0];

  const sizeGrid = el("div", { class: "grid-3", style: "margin-bottom:14px" }, sizes.map((s) => {
    const specs = [];
    if (s.vcpu) specs.push(`${s.vcpu} vCPU (${s.cpuClass || "shared"})`);
    if (s.memoryMiB) specs.push(`${Math.round(s.memoryMiB / 1024 * 10) / 10} GiB RAM`);
    if (s.storageGiB) specs.push(`${s.storageGiB} GiB disk`);
    if (s.instances) specs.push(`${s.instances}x HA`);
    return el("button", {
      class: `choice-card${state.createSize === s.name ? " selected" : ""}`,
      type: "button",
      onclick: () => { state.createSize = s.name; renderView(); },
    },
      el("div", { class: "choice-title" }, cellMono(s.name), el("span", { class: "choice-price", text: formatEur(s.monthlyEur) })),
      el("div", { class: "choice-desc", text: specs.join(" · ") || "Standard tier" }),
    );
  }));
  card.appendChild(sizeGrid);

  // Step 3: Details form
  const nameIn = el("input", { type: "text", placeholder: `e.g. app-${state.createKind}-01`, required: true });
  const regSel = el("select", null,
    ...Object.entries(state.regions).map(([rid, m]) => el("option", { value: rid, text: `${rid} — ${m.name} (${m.country})` })),
  );
  const tagsIn = el("input", { type: "text", placeholder: "env=dev, team=core (optional)" });
  const cidrIn = el("input", { type: "text", value: "10.60.0.0/24", placeholder: "10.60.0.0/24" });
  const cidrV6In = el("input", { type: "text", placeholder: "fd00:5312::/64 (optional dual-stack IPv6)" });
  const lbModeSel = el("select", null,
    el("option", { value: "l4", text: "L4 TCP/UDP (MetalLB LoadBalancer)" }),
    el("option", { value: "l7", text: "L7 HTTPS TLS/ACME (Traefik Ingress + cert-manager)" }),
  );
  if (state.createSize === "lb-l7-https") lbModeSel.value = "l7";
  const lbHostIn = el("input", { type: "text", placeholder: "app.example.eu (for L7 HTTPS TLS)" });
  const lbStickyCb = el("input", { type: "checkbox" });
  const lbDualCb = el("input", { type: "checkbox", checked: true });
  const imgSel = el("select", null,
    ...Object.entries(state.images).map(([id, m]) => el("option", { value: id, text: `${id} (${m.format}, EOL ${m.eolDate})` })),
  );
  const pitrIn = el("input", { type: "text", placeholder: "s3://backups/my-db (enables minute-level WAL PITR)" });
  const vpcs = state.resources.filter((r) => r.kind === "network");
  const vpcSel = el("select", null,
    el("option", { value: "", text: "(None / default)" }),
    ...vpcs.map((v) => el("option", { value: v.id, text: `${v.name} (${(v.spec && v.spec.cidr) || v.id})` })),
  );
  const sshSel = el("select", null,
    el("option", { value: "", text: state.sshKeys.length ? "(Select saved OpenSSH public key)" : "(No saved SSH keys — add under API Keys & Access)" }),
    ...state.sshKeys.map((k) => el("option", { value: k.public_key, text: `${k.name} (${k.fingerprint})` })),
  );
  const sevSnpCb = el("input", { type: "checkbox" });
  const cloudInitIn = el("textarea", { rows: "2", placeholder: "#cloud-config (optional, ssh_pwauth: false enforced)" });
  const pgVerSel = el("select", null,
    el("option", { value: "18", text: "PostgreSQL 18 (recommended)" }),
    el("option", { value: "17", text: "PostgreSQL 17" }),
    el("option", { value: "16", text: "PostgreSQL 16 LTS" }),
  );
  const pgPoolCb = el("input", { type: "checkbox", checked: true });
  const pgMaintSel = el("select", null,
    el("option", { value: "sun-03:00-utc", text: "Sun 03:00 UTC (low traffic)" }),
    el("option", { value: "sat-03:00-utc", text: "Sat 03:00 UTC" }),
    el("option", { value: "wed-03:00-utc", text: "Wed 03:00 UTC" }),
  );
  const pgExtBoxes = {};
  ["pgvector", "pg_stat_statements", "postgis"].forEach((ext) => {
    pgExtBoxes[ext] = el("input", { type: "checkbox", checked: ext === "pg_stat_statements" });
  });
  const volClassSel = el("select", null,
    el("option", { value: "replicated", text: "Longhorn Replicated (3x HA + off-site snapshots)" }),
    el("option", { value: "linstor-nvme", text: "LINSTOR/DRBD NVMe (low-latency high-IOPS)" }),
  );
  const volEncSel = el("select", null,
    el("option", { value: "cluster-vault", text: "Cluster Vault KMS (LUKS2 AES-256-XTS)" }),
    el("option", { value: "org-hyok-kms", text: "Org HYOK External KMS (customer-owned key)" }),
  );

  const formRow1 = el("div", { class: "form-row" },
    el("div", { class: "field" }, el("label", { text: "Resource Name" }), nameIn),
    el("div", { class: "field" }, el("label", { text: "EU Region" }), regSel),
    el("div", { class: "field" }, el("label", { text: "Tags (key=value, ...)" }), tagsIn),
  );
  const formRow2 = el("div", { class: "form-row" });
  if (state.createKind === "network") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Private RFC1918 IPv4 CIDR" }), cidrIn));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Dual-Stack IPv6 CIDR (optional)" }), cidrV6In));
  }
  if (state.createKind === "loadbalancer") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Load Balancer Mode" }), lbModeSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "L7 HTTPS Hostname (cert-manager TLS)" }), lbHostIn));
  }
  const lbExtra = state.createKind === "loadbalancer" ? el("div", { class: "check-row", style: "margin-bottom:12px;gap:14px" },
    el("label", { class: "check-row" }, lbStickyCb, el("span", { text: "Enable sticky session cookies" })),
    el("label", { class: "check-row" }, lbDualCb, el("span", { text: "Prefer Dual-Stack (IPv4 + IPv6)" })),
  ) : null;
  if (state.createKind === "vm") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Verified OS Image" }), imgSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Attach to Private VPC" }), vpcSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Authorized SSH Key (ssh_pwauth: false)" }), sshSel));
  }
  const vmExtra = state.createKind === "vm" ? el("div", { style: "margin-bottom:12px" },
    el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px" },
      el("label", { class: "check-row" }, sevSnpCb, el("span", { text: "Enable AMD SEV-SNP Confidential VM hardware memory encryption" })),
      el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "CDI Golden Image Manifests",
        onclick: async () => {
          try {
            const res = await apiGet("/images/manifests");
            const yamlTxt = res.yaml || "";
            openModal("CDI Golden VM Image Manifests (swirl-vm-images)", el("div", null,
              el("div", { class: "card-sub", style: "margin-bottom:8px", text: `${(res.images || []).length} digest-pinned non-EOL image(s) · ${(res.skipped_eol || []).length} EOL skipped · apply once on KubeVirt+CDI hypervisors before booting VMs.` }),
              el("pre", { class: "code-box", style: "max-height:360px;overflow:auto", text: yamlTxt }),
            ), [
              el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy YAML", onclick: () => copyText(yamlTxt, "CDI golden image YAML") }),
              el("button", { class: "btn btn-sm", type: "button", text: "Download .yaml", onclick: () => {
                const blob = new Blob([yamlTxt], { type: "text/yaml;charset=utf-8" });
                const url = URL.createObjectURL(blob);
                const a = el("a", { href: url, download: "swirl-vm-images-cdi.yaml" });
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
              } }),
              el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
            ]);
          } catch (e) { toast(String(e.message || e), "err"); }
        },
      }),
    ),
    el("div", { class: "field" }, el("label", { text: "Optional cloud-init snippet" }), cloudInitIn),
  ) : null;
  if (state.createKind === "postgres") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "PostgreSQL Version" }), pgVerSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Maintenance Window" }), pgMaintSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Barman WAL PITR S3 Destination (optional)" }), pitrIn));
  }
  const pgExtra = state.createKind === "postgres" ? el("div", { class: "check-row", style: "margin-bottom:12px;gap:14px" },
    el("label", { class: "check-row" }, pgPoolCb, el("span", { text: "Enable PgBouncer transaction pooler (30 conn/role cap)" })),
    ...Object.entries(pgExtBoxes).map(([ext, cb]) => el("label", { class: "check-row" }, cb, cellMono(ext))),
  ) : null;
  if (state.createKind === "volume") {
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Block Storage Engine" }), volClassSel));
    formRow2.appendChild(el("div", { class: "field" }, el("label", { text: "Volume Encryption Custody" }), volEncSel));
  }

  // Live pre-flight impact + CLI preview
  const usedEur = Number((state.quota && state.quota.used && state.quota.used.monthly_eur) || 0);
  const ceilEur = Number((state.quota && state.quota.limits && state.quota.limits.monthly_ceiling_eur) || 0);
  const deltaEur = Number(activeSizeObj.monthlyEur || 0);
  const cliPre = el("pre", { class: "code-box" });
  const tofuPre = el("pre", { class: "code-box", style: "margin-top:6px" });
  function updateCli() {
    const nm = nameIn.value.trim() || `app-${state.createKind}-01`;
    const tfId = nm.toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_|_$/g, "") || "res";
    cliPre.textContent = `python3 scripts/swirl-cli.py --org ${state.org} --project ${state.project} create --kind ${state.createKind} --name ${nm} --size ${state.createSize} --region ${regSel.value || "eu-west-1"}`;
    tofuPre.textContent = `resource "swirlcloud_${state.createKind}" "${tfId}" {\n  name   = "${nm}"\n  size   = "${state.createSize}"\n  region = "${regSel.value || "eu-west-1"}"\n}`;
  }
  nameIn.addEventListener("input", updateCli);
  regSel.addEventListener("change", updateCli);
  updateCli();

  const impact = el("div", { class: "impact-box" },
    el("div", { class: "card-header", style: "margin-bottom:6px" },
      el("strong", { text: `Pre-Flight Impact: +${formatEur(deltaEur)}  (Project total: ${usedEur.toFixed(2)} → ${(usedEur + deltaEur).toFixed(2)} / ${ceilEur.toFixed(2)} ${perMonthLabel()})` }),
      el("div", { class: "page-actions" },
        el("button", { class: "btn btn-sm", type: "button", text: `${t("copy")} CLI`, onclick: () => copyText(cliPre.textContent) }),
        el("button", { class: "btn btn-sm", type: "button", text: "Copy OpenTofu", onclick: () => copyText(tofuPre.textContent, "OpenTofu HCL") }),
      ),
    ),
    meter(usedEur + deltaEur, ceilEur || 1),
    cliPre,
    tofuPre,
  );

  const form = el("form", {
    onsubmit: async (ev) => {
      ev.preventDefault();
      errSlot.textContent = "";
      const name = nameIn.value.trim();
      if (!name) return;
      const spec = {};
      if (state.createKind === "network") {
        if (cidrIn.value.trim()) spec.cidr = cidrIn.value.trim();
        if (cidrV6In.value.trim()) spec.cidrV6 = cidrV6In.value.trim();
      }
      if (state.createKind === "loadbalancer") {
        spec.mode = lbModeSel.value;
        if (lbHostIn.value.trim()) spec.hostname = lbHostIn.value.trim();
        if (lbStickyCb.checked) spec.stickySessions = true;
        if (lbDualCb.checked) spec.dualStack = true;
      }
      if (state.createKind === "vm") {
        if (imgSel.value) spec.image = imgSel.value;
        if (vpcSel.value) spec.networkId = vpcSel.value;
        if (sshSel.value) spec.sshAuthorizedKeys = [sshSel.value];
        if (sevSnpCb.checked) spec.confidentialVm = "amd-sev-snp";
        if (cloudInitIn.value.trim()) spec.cloudInit = cloudInitIn.value.trim();
      }
      if (state.createKind === "postgres") {
        spec.pgVersion = pgVerSel.value;
        spec.postgresVersion = pgVerSel.value;
        spec.pgbouncer = pgPoolCb.checked;
        spec.maintenanceWindow = pgMaintSel.value;
        spec.extensions = Object.entries(pgExtBoxes).filter(([, cb]) => cb.checked).map(([k]) => k);
        if (pitrIn.value.trim()) spec.backupDestinationPath = pitrIn.value.trim();
      }
      if (state.createKind === "volume") {
        spec.storageClass = volClassSel.value;
        spec.encryption = volEncSel.value;
      }
      const tags = {};
      tagsIn.value.split(",").map((s) => s.trim()).filter(Boolean).forEach((pair) => {
        const [k, ...rest] = pair.split("=");
        if (k && rest.length) tags[k.trim()] = rest.join("=").trim();
      });
      const payload = { kind: state.createKind, name, size: state.createSize, region: regSel.value || "eu-west-1", spec, tags, reconcile: true };
      try {
        const idem = `console-${state.createKind}-${name}-${Date.now()}`;
        const created = await apiRequest("POST", `${scopeBase()}/resources`, payload, { "Idempotency-Key": idem });
        toast(`Created ${created.resource.name} (${created.resource.actual_state})`, "ok");
        state.createOpen = false;
        await refreshCoreData();
        renderView();
        openResourceDrawer(created.resource, "overview");
      } catch (err) {
        errSlot.appendChild(renderActionableError(err, payload));
      }
    },
  },
    formRow1,
    formRow2.childNodes.length ? formRow2 : null,
    vmExtra,
    pgExtra,
    lbExtra,
    impact,
    el("div", { class: "page-actions", style: "margin-top:14px;justify-content:flex-end" },
      el("button", { class: "btn", type: "button", text: t("cancel"), onclick: () => { state.createOpen = false; renderView(); } }),
      el("button", { class: "btn btn-primary", type: "submit", text: `${t("create")} ${state.createKind} (+${formatEur(deltaEur)})` }),
    ),
  );
  card.appendChild(form);
  parent.appendChild(card);
}

function renderResources(container) {
  container.appendChild(pageHeader(
    t("navResources"),
    t("resourcesDesc"),
    "resources",
    [
      el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Sync Live State",
        onclick: async () => {
          try {
            const s = await apiRequest("POST", "/sync/run", {});
            const r = s.resources || {};
            toast(`Synced ${r.synced || 0} live resource(s) via ${s.driver || "driver"} (${r.errors || 0} errors)`, "ok");
            await refreshCoreData();
            renderView();
          } catch (e) { toast(String(e.message || e), "err"); }
        },
      }),
      el("button", { class: "btn btn-sm", type: "button", text: t("exportJson"), onclick: () => downloadBlob(`${state.org}-${state.project}-resources.json`, JSON.stringify(state.resources, null, 2), "application/json") }),
      el("button", { class: "btn btn-sm", type: "button", text: t("exportCsv"), onclick: () => {
        downloadCsv(
          `${state.org}-${state.project}-resources.csv`,
          ["id", "kind", "name", "size", "region", "state", "monthly_eur"],
          state.resources.map((r) => [r.id, r.kind, r.name, r.size, r.region, r.actual_state, r.monthly_eur]),
        );
      } }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => { state.createOpen = !state.createOpen; renderView(); } }),
    ],
  ));

  const syncBar = el("div", { class: "card", style: "margin-bottom:14px;padding:10px 14px" });
  const capsMap = (state.driverCapabilities && state.driverCapabilities.kinds) || {};
  const readyKinds = Object.entries(capsMap).filter(([, v]) => v && v.available).map(([k]) => k);
  const totalKinds = Object.keys(capsMap).length;
  const syncMeta = el("span", { class: "card-sub", text: "Checking live reconciler…" });
  syncBar.appendChild(el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap" },
    el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" },
      el("span", { class: `pill ${state.driverCapabilities && state.driverCapabilities.driver === "kubectl" ? "pill-ok" : "pill-warn"}`, text: `Driver: ${(state.driverCapabilities && state.driverCapabilities.driver) || "memory"}` }),
      el("span", { class: "pill pill-info", text: totalKinds ? `${readyKinds.length}/${totalKinds} Resource Kinds LIVE` : "Catalogue Ready" }),
      syncMeta,
    ),
    el("span", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: readyKinds.length ? readyKinds.sort().join(", ") : "" }),
  ));
  container.appendChild(syncBar);
  apiGet("/sync/status").then((st) => {
    const lr = (st && st.last_resources) || {};
    syncMeta.textContent = lr.checkedAt
      ? `Last live sync: ${formatDate(lr.checkedAt)} · ${lr.synced || 0} synced · ${lr.errors || 0} errors`
      : `Background sync active (${st.driver || "kubectl"})`;
  }).catch(() => { syncMeta.textContent = "On-demand sync available"; });

  if (state.createOpen) renderCreatePanel(container);

  const liveResSlot = el("div");
  container.appendChild(liveResSlot);
  if (state.me && state.me.live_k8s) {
    liveResSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" }, el("div", { class: "card-sub", text: "Loading live Kubernetes workloads & namespace quotas…" })));
    Promise.all([
      apiGet("/v1/live/workloads").catch(() => ({ available: false, deployments: [], statefulSets: [], daemonSets: [], pods: [] })),
      apiGet("/v1/live/quotas").catch(() => ({ available: false, quotas: [] })),
    ]).then(([wl, qt]) => {
      liveResSlot.textContent = "";
      if (!wl || !wl.available) return;
      const deps = wl.deployments || [];
      const stsList = wl.statefulSets || wl.statefulsets || [];
      const dsList = wl.daemonSets || wl.daemonsets || [];
      const quotas = (qt && qt.quotas) || [];
      const rowsAll = [
        ...deps.map((d) => ({ kind: "Deployment", namespace: d.namespace, name: d.name, ready: d.readyReplicas, desired: d.replicas, canRestart: d.canRestart, images: d.images || [] })),
        ...stsList.map((s) => ({ kind: "StatefulSet", namespace: s.namespace, name: s.name, ready: s.readyReplicas, desired: s.replicas, canRestart: false, images: s.images || [] })),
        ...dsList.map((d) => ({ kind: "DaemonSet", namespace: d.namespace, name: d.name, ready: d.ready ?? d.numberReady ?? 0, desired: d.desired ?? d.desiredNumberScheduled ?? 0, canRestart: false, images: d.images || [] })),
      ];
      const nsSet = Array.from(new Set(rowsAll.map((r) => r.namespace))).sort();
      const nsSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: `All namespaces (${rowsAll.length})` }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const qLive = el("input", { type: "search", placeholder: "Search live workloads…", style: "max-width:220px" });
      const tblHost = el("div");
      function paintLiveWorkloads() {
        const nf = nsSel.value;
        const ql = qLive.value.trim().toLowerCase();
        const vis = rowsAll.filter((r) => (!nf || r.namespace === nf) && (!ql || `${r.namespace} ${r.kind} ${r.name}`.toLowerCase().includes(ql)));
        tblHost.textContent = "";
        tblHost.appendChild(vis.length ? buildTable(
          ["Namespace", "Kind", "Workload", "Ready", "Primary Image", "Actions"],
          vis.slice(0, 60).map((r) => {
            const ok = r.ready >= r.desired && r.desired > 0;
            const img = (r.images[0] || "—").split("@")[0].split("/").slice(-2).join("/");
            return [
              el("span", { class: "pill pill-muted mono", text: r.namespace }),
              cellPill(r.kind),
              cellMono(r.name, true),
              el("span", { class: `pill ${ok ? "pill-ok" : "pill-warn"}`, text: `${r.ready}/${r.desired}` }),
              el("span", { class: "mono", style: "font-size:11.5px;color:var(--muted)", text: img }),
              el("div", { class: "page-actions" },
                el("button", { class: "btn btn-sm", type: "button", text: "Spec", onclick: () => openLiveWorkloadDetailModal(r.namespace, r.kind.toLowerCase(), r.name) }),
                r.kind === "Deployment" ? el("button", { class: "btn btn-sm", type: "button", text: "Rollout", onclick: () => openLiveRolloutWatchModal(r.namespace, r.name) }) : null,
                r.kind === "Deployment" ? el("button", { class: "btn btn-sm", type: "button", text: "All Logs", onclick: () => openLiveDeploymentLogsModal(r.namespace, r.name) }) : null,
                r.canRestart ? el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "Restart",
                  onclick: async () => {
                    try {
                      await apiRequest("POST", `/v1/live/workloads/${encodeURIComponent(r.namespace)}/${encodeURIComponent(r.name)}/restart`, {});
                      toast(`Triggered live rollout restart on ${r.namespace}/${r.name}`, "ok");
                    } catch (e) { toast(e.message, "err"); }
                  },
                }) : null,
              ),
            ];
          }),
        ) : el("div", { class: "card-sub", text: "No live workloads match the filter." }));
      }
      nsSel.addEventListener("change", paintLiveWorkloads);
      qLive.addEventListener("input", paintLiveWorkloads);
      paintLiveWorkloads();

      const quotaStrip = quotas.length ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px" },
        ...quotas.map((q) => {
          const usedPods = (q.used && q.used.pods) || "0";
          const hardPods = (q.hard && q.hard.pods) || "∞";
          const pct = Number(hardPods) > 0 ? Math.round((Number(usedPods) / Number(hardPods)) * 100) : 0;
          return el("span", { class: `pill ${pct >= 85 ? "pill-warn" : "pill-muted"} mono`, text: `${q.namespace}: ${usedPods}/${hardPods} pods (${pct}%)` });
        }),
      ) : null;

      liveResSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Kubernetes Workloads (${deps.length} Deployments · ${stsList.length} StatefulSets · ${dsList.length} DaemonSets)` }),
            el("div", { class: "card-sub", text: "Real running workloads on swirl-node-01 — inspect specs, aggregate multi-pod logs, or trigger rolling restarts directly." }),
          ),
          el("div", { class: "page-actions" },
            nsSel,
            qLive,
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-workloads.csv", ["Namespace", "Kind", "Name", "Ready", "Desired", "Image"], rowsAll.map((r) => [r.namespace, r.kind, r.name, r.ready, r.desired, r.images[0] || ""])),
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Open Live Cluster Ops", onclick: () => navigate("live-cluster") }),
          ),
        ),
        quotaStrip,
        tblHost,
      ));
    });
  }

  const card = el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Project IaaS Resources & Blueprints (${state.resources.length})` }),
        el("div", { class: "card-sub", text: "Declarative Cozystack IaaS definitions (VMs, VPCs, Managed Databases) scoped to the selected project." }),
      ),
    ),
  );
  const kinds = ["all", ...Array.from(new Set(state.resources.map((r) => r.kind))).sort()];
  const searchIn = el("input", { class: "search-input", type: "text", value: state.resSearch, placeholder: "Filter by name, ID, region..." });
  searchIn.addEventListener("input", () => { state.resSearch = searchIn.value; renderView(); });

  card.appendChild(el("div", { class: "toolbar" },
    el("div", { class: "filter-pills" }, kinds.map((k) =>
      el("button", {
        class: `filter-pill${state.resFilterKind === k ? " active" : ""}`,
        type: "button",
        text: k === "all" ? `All (${state.resources.length})` : k,
        onclick: () => { state.resFilterKind = k; renderView(); },
      })
    )),
    searchIn,
  ));

  const term = state.resSearch.trim().toLowerCase();
  const filtered = state.resources.filter((r) => {
    if (state.resFilterKind !== "all" && r.kind !== state.resFilterKind) return false;
    if (term && !`${r.name} ${r.id} ${r.kind} ${r.size} ${r.region}`.toLowerCase().includes(term)) return false;
    return true;
  });

  if (!filtered.length) {
    card.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: t("emptyResourcesTitle") }),
      el("div", { class: "empty-desc", text: t("emptyResourcesDesc") }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newResource"), onclick: () => { state.createOpen = true; renderView(); } }),
    ));
  } else {
    const selectedList = filtered.filter((r) => state.selectedIds.has(r.id));
    if (selectedList.length) {
      const bulkLifecycle = async (action) => {
        let okCount = 0;
        for (const r of selectedList) {
          if (r.kind !== "vm") continue;
          try {
            await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(r.id)}/${action}`, {});
            okCount += 1;
          } catch (_) { /* skip individual failures */ }
        }
        if (okCount) await apiRequest("POST", `${scopeBase()}/reconcile`, {}).catch(() => {});
        toast(`Bulk ${action}: applied to ${okCount} VM(s)`, "ok");
        state.selectedIds.clear();
        await refreshCoreData();
        renderView();
      };
      card.appendChild(el("div", { class: "bulk-bar" },
        el("strong", { text: `${selectedList.length} resource(s) selected` }),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm btn-ok", type: "button", text: "Start Selected VMs", onclick: () => bulkLifecycle("start") }),
          el("button", { class: "btn btn-sm", type: "button", text: "Stop Selected VMs", onclick: () => bulkLifecycle("stop") }),
          el("button", { class: "btn btn-sm", type: "button", text: "Export Selected JSON", onclick: () => downloadFile(`${state.org}-${state.project}-selected.json`, JSON.stringify(selectedList, null, 2), "application/json") }),
          el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Clear", onclick: () => { state.selectedIds.clear(); renderView(); } }),
        ),
      ));
    }
    const allChecked = filtered.every((r) => state.selectedIds.has(r.id));
    const selAllCb = el("input", { type: "checkbox", checked: allChecked, "aria-label": "Select all visible resources" });
    selAllCb.addEventListener("change", () => {
      if (selAllCb.checked) filtered.forEach((r) => state.selectedIds.add(r.id));
      else filtered.forEach((r) => state.selectedIds.delete(r.id));
      renderView();
    });
    card.appendChild(buildTable(
      [selAllCb, "Name", "ID", "Kind", "Size", "Region", "State", "Fixed Price", "Actions"],
      filtered.map((r) => {
        const cb = el("input", { type: "checkbox", checked: state.selectedIds.has(r.id), "aria-label": `Select ${r.name}` });
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedIds.add(r.id);
          else state.selectedIds.delete(r.id);
          renderView();
        });
        return {
          raw: r,
          cells: [
            cb,
            el("strong", { text: r.name }),
            cellMono(r.id),
            cellPill(r.kind),
            cellMono(r.size),
            r.region,
            statusPill(r.actual_state),
            formatEur(r.monthly_eur),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Details", onclick: () => openResourceDrawer(r, "overview") }),
              el("button", { class: "btn btn-sm", type: "button", text: "YAML", onclick: () => openResourceDrawer(r, "yaml") }),
              el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("delete"), onclick: () => openConfirmDeleteModal(r) }),
            ),
          ],
        };
      }),
      { onRowClick: (r) => openResourceDrawer(r, "overview") },
    ));
  }
  container.appendChild(card);
}

function renderDirectory(container) {
  container.appendChild(pageHeader(t("navDirectory"), t("directoryDesc"), "overview", [
    el("button", { class: "btn btn-primary", type: "button", text: t("newProject"), onclick: openNewProjectModal }),
  ]));
  if (!state.directory.length) {
    container.appendChild(el("div", { class: "empty-state" },
      el("div", { class: "empty-title", text: "No projects registered yet" }),
      el("div", { class: "empty-desc", text: "Create your first project to organize resources, quotas, and API keys." }),
      el("button", { class: "btn btn-primary", type: "button", text: t("newProject"), onclick: openNewProjectModal }),
    ));
    return;
  }
  state.directory.forEach((org) => {
    const card = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title" },
            el("span", { text: `Organization: ${org.org_id}` }),
            org.suspended ? statusPill("suspended") : statusPill("active"),
          ),
          el("div", { class: "card-sub", text: `${org.active_resources} active resources · ${formatEur(org.monthly_eur)}` }),
        ),
      ),
      buildTable(["Project", "Environment", "Region", "Active", "Recycle Bin", perMonthLabel(), "Actions"],
        org.projects.map((p) => [
          el("div", null, el("strong", { text: p.display_name || p.project_id }), el("div", { class: "mono", style: "color:var(--muted)", text: p.project_id })),
          cellPill(p.environment || "dev"),
          p.default_region || "eu-west-1",
          p.active_resources,
          p.deleted_resources,
          formatEur(p.monthly_eur),
          el("button", {
            class: `btn btn-sm${(state.org === p.org_id && state.project === p.project_id) ? " btn-ok" : " btn-primary"}`,
            type: "button",
            text: (state.org === p.org_id && state.project === p.project_id) ? "Active" : "Switch",
            onclick: async () => {
              try {
                state.org = p.org_id;
                state.project = p.project_id;
                safeStorageSet("swirl_console_org", state.org);
                safeStorageSet("swirl_console_project", state.project);
                await refreshCoreData();
                navigate("overview");
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
      ),
    );
    container.appendChild(card);
  });
}

async function renderSnapshots(container) {
  container.appendChild(pageHeader(t("navSnapshots"), t("snapshotsDesc"), "resources", [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Open Longhorn Backup & Restore Studio", onclick: () => { state.liveTab = "backups"; navigate("live-cluster"); } }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, liveBk, drRes] = await Promise.all([
      apiGet(`${scopeBase()}/snapshots`).catch(() => ({ items: [] })),
      apiGet("/v1/live/backups").catch(() => ({ available: false, backupVolumes: [], snapshots: [], pvcs: [] })),
      apiGet("/v1/live/dr/readiness").catch(() => ({ available: false, controls: [], volumes: [], summary: {} })),
    ]);
    const items = data.items || [];
    slot.textContent = "";
    if (drRes && drRes.available) {
      const ds = drRes.summary || {};
      const drTone = drRes.drScore >= 85 ? "pill-ok" : (drRes.drScore >= 60 ? "pill-warn" : "pill-err");
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("DR Confidence Score", `${drRes.drScore ?? 0} / 100`, `Status: ${(drRes.status || "unknown").toUpperCase()}`),
        kpiCard("RPO Controls Passing", `${ds.controlsPassed || 0} / ${ds.controlsTotal || 0}`, "Automated DR & backup proofs"),
        kpiCard("Off-Site Volumes Fresh", `${ds.backupVolumesFresh24h || 0} / ${ds.backupVolumesTotal || 0}`, `${ds.offsiteStoredMiB || 0} MiB stored off-site`),
        kpiCard("Local CSI Snapshots", String(ds.csiSnapshotsTotal || 0), `${ds.pvcsTotal || 0} live Longhorn PVCs`),
      ));
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Disaster Recovery & RPO Readiness Scorecard" }),
            el("div", { class: "card-sub", text: `Last evaluated ${formatDate(drRes.checkedAt)} — live Longhorn off-site backups, weekly restore drill proof, cryptographic audit seal, and host backup timers.` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: `pill ${drTone}`, text: `DR Score ${drRes.drScore}/100` }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export DR Proof CSV",
              onclick: () => downloadCsv(
                "swirl-dr-readiness-proof.csv",
                ["ControlID", "Control", "TargetSLA", "Observed", "Status", "Detail"],
                (drRes.controls || []).map((c) => [c.id, c.label, c.target, c.observed, c.status, c.detail]),
              ),
            }),
          ),
        ),
        buildTable(
          ["DR Control", "Target SLA / RPO", "Observed Live", "Status", "Detail"],
          (drRes.controls || []).map((c) => [
            el("strong", { text: c.label }),
            el("span", { class: "mono", style: "font-size:12px", text: c.target }),
            el("span", { class: "mono", style: "font-size:12px", text: c.observed }),
            el("span", { class: `pill ${c.status === "pass" ? "pill-ok" : (c.status === "warn" ? "pill-warn" : "pill-err")}`, text: c.status.toUpperCase() }),
            c.detail || "—",
          ]),
        ),
      ));
    }
    if (liveBk && liveBk.available) {
      const bvs = (drRes && drRes.volumes && drRes.volumes.length) ? drRes.volumes : (liveBk.backupVolumes || []);
      const snaps = liveBk.snapshots || [];
      const pvcs = liveBk.pvcs || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Longhorn Off-Site Backup Volumes (${bvs.length}) & CSI VolumeSnapshots (${snaps.length})` }),
            el("div", { class: "card-sub", text: `${pvcs.length} live Longhorn PVCs attached. Take live CSI snapshots or launch sandboxed volume restores directly in Live Cluster Ops.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-backups.csv", ["Volume", "LastBackup", "LastBackupAt", "AgeHours", "Fresh", "DataStoredBytes"], bvs.map((b) => [b.name, b.lastBackupName, b.lastBackupAt, b.ageHours ?? "", b.fresh ? "yes" : "no", b.dataStoredBytes ?? b.dataStored ?? ""])),
            }),
            el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Manage Backups & Restores", onclick: () => { state.liveTab = "backups"; navigate("live-cluster"); } }),
          ),
        ),
        bvs.length ? buildTable(["Longhorn Volume / PVC", "Latest Off-Site Backup", "Last Backup / Freshness", "Stored Size"], bvs.slice(0, 25).map((b) => {
          const sz = b.dataStoredBytes ?? b.sizeBytes ?? b.dataStored ?? 0;
          return [
            el("div", null,
              cellMono(b.pvcRef || b.name, true),
              b.pvcRef ? el("div", { class: "mono card-sub", text: b.name }) : null,
            ),
            cellMono(b.lastBackupName || "—"),
            el("div", { style: "display:flex;gap:6px;align-items:center;flex-wrap:wrap" },
              el("span", { text: formatDate(b.lastBackupAt) }),
              b.ageHours != null ? el("span", { class: `pill ${b.fresh ? "pill-ok" : "pill-warn"}`, text: `${b.ageHours}h ago` }) : null,
            ),
            sz ? `${(Number(sz) / (1024 * 1024)).toFixed(1)} MiB` : "—",
          ];
        })) : el("div", { class: "card-sub", text: "No off-site Longhorn backup volumes reported yet." }),
      ));
    }
    const projCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Project IaaS Volume & VM Snapshots (${items.length})` }),
      ),
    );
    if (!items.length) {
      projCard.appendChild(el("div", { class: "empty-state" },
        el("div", { class: "empty-title", text: "No IaaS project snapshots yet" }),
        el("div", { class: "empty-desc", text: "Open any VM or Block Volume detail drawer and click Snapshot to take a point-in-time backup." }),
      ));
      slot.appendChild(projCard);
      return;
    }
    projCard.appendChild(buildTable(["ID", "Name", "Source", "Kind", "Size", "Expires", "Actions"],
      items.map((s) => [
        cellMono(s.id),
        el("strong", { text: s.name }),
        cellMono(s.source_resource_id),
        s.source_kind,
        s.size,
        s.expires_at,
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Clone Restore",
          onclick: async () => {
            const newName = `${s.name}-clone`;
            try {
              await apiRequest("POST", `${scopeBase()}/snapshots/${encodeURIComponent(s.id)}/restore`, { name: newName });
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Restored snapshot into ${newName}`, "ok");
              await refreshCoreData();
              navigate("resources");
            } catch (err) { toast(err.message, "err"); }
          },
        }),
      ]),
    ));
    slot.appendChild(projCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderPeerings(container) {
  const vpcs = state.resources.filter((r) => r.kind === "network");
  container.appendChild(pageHeader(t("navPeerings"), t("peeringsDesc"), "resources", [
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Request Peering",
      onclick: () => {
        const srcSel = el("select", null, ...vpcs.map((v) => el("option", { value: v.id, text: `${v.name} (${v.id})` })));
        const dstIn = el("input", { type: "text", placeholder: "Target VPC resource ID (net_...)" });
        const errSlot = el("div");
        openModal("Request VPC Peering", el("div", null,
          errSlot,
          el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Source VPC (this project)" }), srcSel),
          el("div", { class: "field" }, el("label", { text: "Target VPC ID" }), dstIn),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Request",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                await apiRequest("POST", `${scopeBase()}/peerings`, { source_network_id: srcSel.value, target_network_id: dstIn.value.trim() });
                closeModal();
                toast("VPC peering requested (awaits target owner approval)", "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));
  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet(`${scopeBase()}/peerings`);
    const items = data.items || [];
    slot.textContent = "";
    if (!items.length) {
      slot.appendChild(el("div", { class: "empty-state", text: "No VPC peerings in this project." }));
      return;
    }
    slot.appendChild(buildTable(["ID", "Direction", "Source VPC", "Target VPC", "Status", "Action"],
      items.map((p) => [
        cellMono(p.id),
        cellPill(p.direction),
        `${p.source_org_id}/${p.source_project_id} (${p.source_network_id})`,
        `${p.target_org_id}/${p.target_project_id} (${p.target_network_id})`,
        statusPill(p.status),
        (p.status === "pending" && p.direction !== "outgoing")
          ? el("button", {
            class: "btn btn-sm btn-ok",
            type: "button",
            text: t("approve"),
            onclick: async () => {
              try {
                await apiRequest("POST", `${scopeBase()}/peerings/${encodeURIComponent(p.id)}/approve`, {});
                toast("VPC peering approved & NetworkPolicy reconciled", "ok");
                renderView();
              } catch (e) { toast(e.message, "err"); }
            },
          })
          : "—",
      ]),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderHosts(container) {
  container.appendChild(pageHeader(t("navHosts"), t("hostsDesc"), "overview", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Sync Cluster Nodes",
      onclick: async () => {
        try {
          const s = await apiRequest("POST", "/sync/run", {});
          const n = s.nodes || {};
          toast(`Synced ${n.nodes || 0} Kubernetes node(s) (${n.enrolled || 0} enrolled, ${n.updated || 0} updated)`, "ok");
          await refreshCoreData();
          renderView();
        } catch (e) { toast(String(e.message || e), "err"); }
      },
    }),
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Enroll Host",
      onclick: () => {
        const nameIn = el("input", { type: "text", placeholder: "hv-eu-west-01" });
        const regSel = el("select", null, ...Object.keys(state.regions).map((r) => el("option", { value: r, text: r })));
        const cpuIn = el("input", { type: "number", value: "32" });
        const memIn = el("input", { type: "number", value: "131072" });
        const diskIn = el("input", { type: "number", value: "2000" });
        const errSlot = el("div");
        openModal("Enroll Hypervisor Host", el("div", null,
          errSlot,
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Host Name" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "EU Region" }), regSel),
          ),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Total vCPU" }), cpuIn),
            el("div", { class: "field" }, el("label", { text: "Total RAM (MiB)" }), memIn),
            el("div", { class: "field" }, el("label", { text: "Total Disk (GiB)" }), diskIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Enroll",
            onclick: async () => {
              errSlot.textContent = "";
              try {
                await apiRequest("POST", "/hosts", {
                  name: nameIn.value.trim(),
                  region: regSel.value || "eu-west-1",
                  total_vcpu: Number(cpuIn.value),
                  total_memory_mib: Number(memIn.value),
                  total_disk_gib: Number(diskIn.value),
                });
                closeModal();
                toast(`Host ${nameIn.value.trim()} enrolled`, "ok");
                renderView();
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, liveSum, liveCap, livePost, liveGov, liveStor] = await Promise.all([
      apiGet("/hosts").catch(() => ({ items: [] })),
      apiGet("/v1/live/cluster/summary").catch(() => ({ available: false, nodes: [] })),
      apiGet("/v1/live/capacity").catch(() => ({ available: false })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      apiGet("/v1/live/governance").catch(() => ({ available: false, summary: {}, priorityClasses: [], podDisruptionBudgets: [], limitRanges: [], storageClasses: [] })),
      apiGet("/v1/live/host/storage").catch(() => ({ available: false, summary: {}, filesystems: [], nvmeDrives: [], thermals: {} })),
    ]);
    const items = data.items || [];
    slot.textContent = "";
    if (liveSum && liveSum.available && (liveSum.nodes || []).length) {
      const ct = (liveCap && liveCap.totals) || {};
      const hw = (livePost && livePost.hardware) || {};
      const nvmes = hw.nvmeDevices || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Kubernetes Cluster Nodes (${liveSum.nodes.length})` }),
            el("div", { class: "card-sub", text: `Headroom: ${ct.headroomStatus || "—"} · CPU ${ct.requestedCpuCores ?? "—"}/${ct.allocatableCpuCores ?? "—"}c (${ct.cpuRequestPct ?? "—"}%) · RAM ${ct.requestedMemoryGiB ?? "—"}/${ct.allocatableMemoryGiB ?? "—"} GiB (${ct.memoryRequestPct ?? "—"}%) · Pods ${ct.activePods ?? "—"}/${ct.allocatablePods ?? "—"}` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: "pill pill-ok", text: nvmes.length ? `NVMe ${nvmes.filter((x) => x.smartHealthy).length}/${nvmes.length} SMART OK` : "Live K3s" }),
            el("button", { class: "btn btn-sm", type: "button", text: "Open Node & Hardware Telemetry", onclick: () => { state.liveTab = "nodes"; navigate("live-cluster"); } }),
          ),
        ),
        buildTable(["Node", "Status", "K3s Version", "OS / Kernel", "Arch", "Allocatable Capacity", "Lynis / Firewall"], liveSum.nodes.map((n) => [
          cellMono(n.name, true),
          el("span", { class: `pill ${n.ready ? "pill-ok" : "pill-err"}`, text: n.ready ? "Ready" : "NotReady" }),
          cellMono(n.kubeletVersion || "—"),
          n.osImage || "—",
          n.arch || "—",
          `${n.cpu} CPU · ${n.memory}`,
          hw.lynisHardeningIndex != null ? `${Math.round(hw.lynisHardeningIndex)}/100 · ${hw.hostFirewallActive ? "FW Active" : "FW Check"}` : "—",
        ])),
      ));
    }
    slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Multi-Node Production Cutover & Operator Substrate Kits" }),
        cellPill("Declarative · Idempotent · Flannel-Safe"),
      ),
      buildTable(["Kit", "Enables", "Command"], [
        [el("strong", { text: "IaaS Operator Substrate" }), "CNPG, COSI, KubeVirt, CDI, MetalLB, ClickHouse, Kamaji, CAPI, Kueue", el("button", { class: "btn btn-sm", type: "button", text: "Copy --status", onclick: () => copyText("bash scripts/reconcile-iaas-substrate.sh --status", "Substrate status CLI") })],
        [el("strong", { text: "Multi-Node SDN / Storage / MicroVM" }), "Kube-OVN VPC (17/17 kinds), LINSTOR/DRBD, Kata microVM, MetalLB Dual-Stack, HA CNPG", el("button", { class: "btn btn-sm", type: "button", text: "Copy --dry-run", onclick: () => copyText("bash scripts/configure-multi-node-sdn.sh --dry-run kube-ovn linstor kata metallb cnpg-ha", "Multi-node cutover CLI") })],
      ]),
    ));
    if (liveGov && liveGov.available && ((liveGov.priorityClasses || []).length || (liveGov.podDisruptionBudgets || []).length || (liveGov.storageClasses || []).length)) {
      const gs = liveGov.summary || {};
      const pcs = liveGov.priorityClasses || [];
      const pdbs = liveGov.podDisruptionBudgets || [];
      const lrs = liveGov.limitRanges || [];
      const scs = liveGov.storageClasses || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Cluster Scheduling Governance, Disruption Guards & Storage Classes" }),
            el("div", { class: "card-sub", text: `${gs.priorityClassesTotal || 0} PriorityClasses · ${gs.pdbsTotal || 0} PodDisruptionBudgets · ${gs.limitRangesTotal || 0} LimitRanges · ${gs.storageClassesTotal || 0} StorageClasses (${gs.encryptedStorageClasses || 0} encrypted)` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Governance CSV",
            onclick: () => downloadCsv(
              "swirl-cluster-governance.csv",
              ["Category", "Namespace", "Name", "ValueOrSpec", "StatusOrCount"],
              [
                ...pcs.map((p) => ["PriorityClass", "cluster", p.name, String(p.value), `${p.activePods} pods (${p.preemptionPolicy})`]),
                ...pdbs.map((p) => ["PodDisruptionBudget", p.namespace, p.name, `min=${p.minAvailable ?? "—"} maxUnavail=${p.maxUnavailable ?? "—"}`, `${p.currentHealthy}/${p.desiredHealthy} healthy, ${p.disruptionsAllowed} allowed`]),
                ...scs.map((s) => ["StorageClass", "cluster", s.name, s.provisioner, `${s.reclaimPolicy} / expand=${s.allowVolumeExpansion} / enc=${s.encrypted}`]),
              ],
            ),
          }),
        ),
        pcs.length ? el("div", { style: "margin-bottom:12px" },
          el("h4", { style: "margin:0 0 6px", text: `Workload Priority Tiers (${pcs.length})` }),
          buildTable(["PriorityClass", "Priority Value", "Preemption Policy", "Active Pods"], pcs.map((p) => [
            cellMono(p.name, true),
            el("span", { class: `pill ${p.value >= 500000 ? "pill-info" : (p.value < 0 ? "pill-muted" : "pill-ok")} mono`, text: String(p.value) }),
            p.preemptionPolicy,
            cellMono(String(p.activePods)),
          ])),
        ) : null,
        pdbs.length ? el("div", { style: "margin-bottom:12px" },
          el("h4", { style: "margin:0 0 6px", text: `PodDisruptionBudgets (${pdbs.length})` }),
          buildTable(["Namespace", "PDB", "Policy", "Healthy / Desired", "Allowed Disruptions"], pdbs.map((p) => [
            el("span", { class: "pill pill-muted mono", text: p.namespace }),
            cellMono(p.name, true),
            el("span", { class: "mono", text: p.minAvailable != null ? `minAvailable=${p.minAvailable}` : `maxUnavailable=${p.maxUnavailable}` }),
            `${p.currentHealthy} / ${p.desiredHealthy}`,
            el("span", { class: `pill ${p.disruptionsAllowed > 0 ? "pill-ok" : "pill-info"}`, text: String(p.disruptionsAllowed) }),
          ])),
        ) : null,
        scs.length ? el("div", { style: "margin-bottom:10px" },
          el("h4", { style: "margin:0 0 6px", text: `StorageClasses (${scs.length}) & Namespace LimitRanges (${lrs.length})` }),
          buildTable(["StorageClass", "Provisioner", "Reclaim / Binding", "Expansion", "Encryption"], scs.map((s) => [
            el("div", { style: "display:flex;gap:6px;align-items:center" }, cellMono(s.name, true), s.isDefault ? cellPill("default") : null),
            cellMono(s.provisioner),
            `${s.reclaimPolicy} · ${s.volumeBindingMode}`,
            el("span", { class: `pill ${s.allowVolumeExpansion ? "pill-ok" : "pill-muted"}`, text: s.allowVolumeExpansion ? "Online Expand" : "Fixed" }),
            el("span", { class: `pill ${s.encrypted ? "pill-ok" : "pill-muted"}`, text: s.encrypted ? "LUKS Encrypted" : "Standard" }),
          ])),
        ) : null,
        lrs.length ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
          ...lrs.map((lr) => {
            const first = (lr.limits && lr.limits[0]) || {};
            const defLim = Object.entries(first.default || {}).map(([k, v]) => `${k}=${v}`).join(", ");
            const defReq = Object.entries(first.defaultRequest || {}).map(([k, v]) => `${k}=${v}`).join(", ");
            return el("span", { class: "pill pill-muted mono", text: `LimitRange ${lr.namespace}/${lr.name}: req(${defReq || "—"}) lim(${defLim || "—"})` });
          }),
        ) : null,
      ));
    }
    if (liveStor && liveStor.available && ((liveStor.filesystems || []).length || (liveStor.nvmeDrives || []).length)) {
      const ss = liveStor.summary || {};
      const th = liveStor.thermals || {};
      const fss = liveStor.filesystems || [];
      const nvs = liveStor.nvmeDrives || [];
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Bare-Metal Host Filesystems (${fss.length}), NVMe Drives (${nvs.length}) & Thermals` }),
            el("div", { class: "card-sub", text: `Max mount fill: ${ss.maxFilesystemUsedPct ?? 0}% · Max NVMe wear: ${ss.maxNvmeWearPct != null ? `${ss.maxNvmeWearPct}%` : "—"} · Thermals: ${th.avgC != null ? `${th.avgC}°C avg / ${th.maxC}°C max (${th.sensorCount} sensors)` : "—"}` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export Hardware CSV",
            onclick: () => downloadCsv(
              "swirl-host-storage-hardware.csv",
              ["Kind", "Node", "DeviceOrMount", "Detail", "UsedOrWearPct", "Extra"],
              [
                ...fss.map((f) => ["Filesystem", f.node, f.mountpoint, `${f.device} (${f.fstype})`, String(f.usedPct), `${f.usedGiB}/${f.sizeGiB} GiB`]),
                ...nvs.map((n) => ["NVMe", n.node, n.device, `${n.model} fw=${n.firmware}`, String(n.wearPct ?? ""), `R=${n.readMBs}MB/s W=${n.writeMBs}MB/s`]),
              ],
            ),
          }),
        ),
        fss.length ? el("div", { style: "margin-bottom:12px" },
          buildTable(["Node", "Mountpoint", "Device / FS", "Used / Total", "Fill %"], fss.map((f) => [
            cellMono(f.node),
            cellMono(f.mountpoint, true),
            el("span", { class: "mono", style: "font-size:12px", text: `${f.device} (${f.fstype})` }),
            el("span", { class: "mono", text: `${f.usedGiB} / ${f.sizeGiB} GiB (${f.availGiB} free)` }),
            el("span", { class: `pill ${f.usedPct >= 85 ? "pill-err" : (f.usedPct >= 70 ? "pill-warn" : "pill-ok")} mono`, text: `${f.usedPct}%` }),
          ])),
        ) : null,
        nvs.length ? buildTable(["NVMe Device", "Model / Firmware", "State", "Endurance Wear", "Live I/O (5m)"], nvs.map((n) => [
          el("strong", { class: "mono", text: `/dev/${n.device}` }),
          el("div", null, el("div", { text: n.model || "—" }), el("div", { class: "mono card-sub", text: `FW ${n.firmware || "—"} · S/N ${n.serial || "—"}` })),
          el("span", { class: `pill ${n.state === "live" ? "pill-ok" : "pill-warn"}`, text: (n.state || "live").toUpperCase() }),
          n.wearPct != null
            ? el("span", { class: `pill ${n.wearPct >= 80 ? "pill-err" : (n.wearPct >= 50 ? "pill-warn" : "pill-ok")} mono`, text: `${n.wearPct}% used (${n.remainingLifePct}% left)` })
            : "—",
          el("span", { class: "mono", text: `R ${n.readMBs} MB/s · W ${n.writeMBs} MB/s` }),
        ])) : null,
      ));
    }
    const hvCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Enrolled KVM / Cozystack Hypervisor Hosts (${items.length})` }),
      ),
    );
    if (!items.length) {
      hvCard.appendChild(el("div", { class: "empty-state" },
        el("div", { class: "empty-title", text: "No additional KVM/Cozystack hypervisor hosts enrolled yet" }),
        el("div", { class: "empty-desc", text: "Enroll a KVM/Cozystack hypervisor node to schedule live bare-metal VMs alongside the active K3s cluster nodes above." }),
      ));
      slot.appendChild(hvCard);
      return;
    }
    hvCard.appendChild(buildTable(["Name", "Region/Zone", "Arch", "vCPU", "RAM (MiB)", "Disk (GiB)", "Status", "Actions"],
      items.map((h) => [
        el("strong", { text: h.name }),
        `${h.region}/${h.zone}`,
        cellMono(h.arch),
        el("div", null, el("span", { text: `${h.used_vcpu ?? 0}/${h.total_vcpu}` }), meter(h.used_vcpu || 0, h.total_vcpu || 1)),
        `${h.used_memory_mib ?? 0}/${h.total_memory_mib}`,
        `${h.used_disk_gib ?? 0}/${h.total_disk_gib}`,
        statusPill(h.status),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm", type: "button", text: t("drain"), onclick: async () => { try { await apiRequest("POST", `/hosts/${encodeURIComponent(h.id)}/drain`, {}); toast(`Drained ${h.name}`, "warn"); renderView(); } catch (e) { toast(e.message, "err"); } } }),
          el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("retire"), onclick: async () => { try { await apiRequest("POST", `/hosts/${encodeURIComponent(h.id)}/retire`, {}); toast(`Retired ${h.name}`, "ok"); renderView(); } catch (e) { toast(e.message, "err"); } } }),
        ),
      ]),
    ));
    slot.appendChild(hvCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

const RATE_CARD_CATEGORY_LABELS = {
  vm: "Virtual machines", volume: "Block volumes", postgres: "Managed PostgreSQL", kubernetes: "Managed Kubernetes",
  bucket: "S3 buckets", runner: "CI runners", loadbalancer: "Load balancers", public_ip: "Public IPs",
  valkey: "Managed Valkey", clickhouse: "Managed ClickHouse",
};

async function refreshSizesAfterRateCard() {
  const sz = await apiGet("/sizes").catch(() => null);
  if (sz) {
    state.sizes = sz.sizes || state.sizes;
    state.currency = sz.currency || "EUR";
  }
}

async function renderRateCard(container) {
  const canEdit = ["owner", "admin"].includes(state.me && state.me.role);
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  let card;
  try {
    card = await apiGet("/pricing/rate-card");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(el("div", { class: "callout err", text: `Rate card unavailable: ${e.message}` }));
    return;
  }
  slot.textContent = "";

  const priceInputs = new Map();
  const meterInputs = new Map();
  const currencyIn = el("input", { type: "text", value: card.currency, maxlength: "3", style: "width:90px;text-transform:uppercase", disabled: !canEdit, "aria-label": "Currency code" });
  const filterIn = el("input", { class: "search-input", type: "search", placeholder: "Filter sizes…", "aria-label": "Filter sizes" });
  const status = el("div", { class: "card-sub", style: "margin-top:8px" });

  const changedPayload = () => {
    const prices = [];
    card.sizes.forEach((s) => {
      const inp = priceInputs.get(`${s.category}/${s.name}`);
      const raw = inp.value.trim();
      const val = raw === "" ? null : Number(raw);
      if (val === null && s.overridden) prices.push({ category: s.category, name: s.name, monthlyEur: null });
      else if (val !== null && Math.abs(val - s.monthlyEur) > 1e-9) prices.push({ category: s.category, name: s.name, monthlyEur: val });
    });
    const metering = {};
    card.metering.forEach((m) => {
      const raw = meterInputs.get(m.key).value.trim();
      const val = raw === "" ? null : Number(raw);
      if (val === null && m.overridden) metering[m.key] = null;
      else if (val !== null && Math.abs(val - m.value) > 1e-9) metering[m.key] = val;
    });
    const body = {};
    if (prices.length) body.prices = prices;
    if (Object.keys(metering).length) body.metering = metering;
    const cur = currencyIn.value.trim().toUpperCase();
    if (cur && cur !== card.currency) body.currency = cur;
    return body;
  };

  const updateStatus = () => {
    const body = changedPayload();
    const n = (body.prices || []).length + Object.keys(body.metering || {}).length + (body.currency ? 1 : 0);
    status.textContent = n ? `${n} unsaved change${n === 1 ? "" : "s"}` : `${card.overrideCount} active override${card.overrideCount === 1 ? "" : "s"} · ${card.pricePromise}`;
    saveBtn.disabled = !canEdit || n === 0;
  };

  async function submit(body, label) {
    try {
      await apiRequest("PUT", "/pricing/rate-card", body);
      await refreshSizesAfterRateCard();
      toast(label, "ok");
      renderView();
    } catch (e) { toast(e.message, "err"); }
  }

  const saveBtn = el("button", {
    class: "btn btn-primary btn-sm", type: "button", text: "Save changes", disabled: true,
    onclick: () => submit(changedPayload(), "Rate card saved and audited"),
  });
  const resetBtn = el("button", {
    class: "btn btn-sm btn-danger", type: "button", text: "Reset to catalogue", disabled: !canEdit || card.overrideCount === 0,
    onclick: () => openConfirmModal("Reset rate card", "Every price, metering rate and currency override returns to the published catalogue. Existing resources keep their locked prices.", "reset", async () => {
      await apiRequest("DELETE", "/pricing/rate-card");
      await refreshSizesAfterRateCard();
      toast("Rate card reset to the published catalogue", "ok");
      renderView();
    }),
  });
  const exportBtn = el("button", {
    class: "btn btn-sm", type: "button", text: "Export JSON",
    onclick: () => downloadFile("swirl-rate-card.json", JSON.stringify({
      currency: card.currency,
      metering: Object.fromEntries(card.metering.map((m) => [m.key, m.value])),
      prices: card.sizes.filter((s) => s.overridden).map((s) => ({ category: s.category, name: s.name, monthlyEur: s.monthlyEur })),
    }, null, 2) + "\n", "application/json"),
  });
  const fileIn = el("input", { type: "file", accept: "application/json,.json", style: "display:none" });
  fileIn.addEventListener("change", async () => {
    const f = fileIn.files && fileIn.files[0];
    if (!f) return;
    try {
      const parsed = JSON.parse(await f.text());
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("expected a JSON object");
      const body = { replace: true };
      ["currency", "metering", "prices"].forEach((k) => { if (k in parsed) body[k] = parsed[k]; });
      await submit(body, "Rate card imported and audited");
    } catch (e) { toast(`Import failed: ${e.message}`, "err"); }
    fileIn.value = "";
  });
  const importBtn = el("button", { class: "btn btn-sm", type: "button", text: "Import JSON", disabled: !canEdit, onclick: () => fileIn.click() });

  container.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
    el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: "Enterprise Rate Card" }),
        el("div", { class: "card-sub", text: "Set your own currency, monthly size prices and live metering unit rates. Changes apply to new orders, quotes, resizes, namespace metering and sealed invoices." }),
      ),
      el("div", { class: "page-actions" }, exportBtn, importBtn, fileIn, resetBtn, saveBtn),
    ),
    canEdit ? null : el("div", { class: "callout info", style: "margin-bottom:10px", text: "Read-only: only owners and administrators can change the rate card." }),
    el("div", { class: "check-row", style: "margin-bottom:12px" },
      el("label", { class: "card-sub", text: "Currency (ISO 4217)" }), currencyIn,
      el("span", { class: "card-sub", text: "Labels every price; amounts are not converted." }),
    ),
    el("h4", { style: "margin:6px 0", text: "Live metering unit rates" }),
    buildTable(["Rate", "Default", "Effective", "Status"], card.metering.map((m) => {
      const inp = el("input", { type: "number", min: "0", step: "0.01", value: String(m.value), style: "width:120px", disabled: !canEdit, "aria-label": m.label });
      inp.addEventListener("input", updateStatus);
      meterInputs.set(m.key, inp);
      return [m.label, cellMono(m.default.toFixed(2)), inp,
        el("span", { class: `pill ${m.overridden ? "pill-warn" : "pill-muted"}`, text: m.overridden ? "custom" : "default" })];
    })),
    status,
  ));
  currencyIn.addEventListener("input", updateStatus);

  const sizesCard = el("div", { class: "card" });
  const tableSlot = el("div");
  const drawSizes = () => {
    const q = filterIn.value.trim().toLowerCase();
    tableSlot.textContent = "";
    const rows = card.sizes.filter((s) => !q || `${s.category} ${s.name} ${RATE_CARD_CATEGORY_LABELS[s.category] || ""}`.toLowerCase().includes(q));
    tableSlot.appendChild(buildTable(["Service", "Size", "Catalogue price", "Your price / month", "Status"], rows.map((s) => {
      const inp = priceInputs.get(`${s.category}/${s.name}`);
      return [RATE_CARD_CATEGORY_LABELS[s.category] || s.category, cellMono(s.name),
        cellMono(s.catalogueMonthlyEur.toFixed(2)), inp,
        el("span", { class: `pill ${s.overridden ? "pill-warn" : "pill-muted"}`, text: s.overridden ? "custom" : "catalogue" })];
    })));
  };
  card.sizes.forEach((s) => {
    const key = `${s.category}/${s.name}`;
    const inp = el("input", { type: "number", min: "0.01", step: "0.01", value: String(s.monthlyEur), style: "width:120px", disabled: !canEdit, "aria-label": `${key} monthly price` });
    inp.addEventListener("input", updateStatus);
    priceInputs.set(key, inp);
  });
  filterIn.addEventListener("input", drawSizes);
  sizesCard.appendChild(el("div", { class: "card-header" },
    el("div", null,
      el("h3", { class: "card-title", text: `Size prices (${card.sizes.length})` }),
      el("div", { class: "card-sub", text: `Prices in ${card.currency} per month. Larger sizes in a family may not cost less than smaller ones.` }),
    ),
    filterIn,
  ));
  sizesCard.appendChild(tableSlot);
  drawSizes();
  container.appendChild(sizesCard);
  updateStatus();
}

async function renderFinops(container) {
  container.appendChild(pageHeader(t("navFinops"), t("finopsDesc"), "finops", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download FOCUS 1.0 CSV",
      onclick: async () => {
        try {
          const f = await apiGet(`${scopeBase()}/focus`);
          downloadFile(`${state.org}-${state.project}-focus-1.0.csv`, f.csv || "", "text/csv");
          toast(`Exported ${(f.records || []).length} FOCUS 1.0 metering records`, "ok");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
  ]));

  const tabs = [
    ["quotas", "Quotas, Invoice & Price Promise"],
    ["live-metering", "Live Cluster Metering (Prometheus)"],
    ["rightsizing", "Right-Sizing & OOM Advisor"],
    ["quote", "Hyperscaler Bill-to-Swirl Quote"],
    ["office-hours", "Office-Hours Non-Prod Scheduler"],
    ["rate-card", "Rate Card & Pricing"],
  ];
  container.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px" }, tabs.map(([id, lbl]) =>
    el("button", {
      class: `filter-pill${state.finopsTab === id ? " active" : ""}`,
      type: "button",
      text: lbl,
      onclick: () => { state.finopsTab = id; renderView(); },
    })
  )));

  if (state.finopsTab === "live-metering") {
    const mSlot = el("div", { text: t("loading") });
    const cbSlot = el("div");
    const invSlot = el("div");
    container.appendChild(mSlot);
    container.appendChild(cbSlot);
    const effSlot = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
    container.appendChild(effSlot);
    apiGet("/v1/live/workloads/efficiency").then((ef) => {
      if (!ef || !ef.available || !(ef.namespaces || []).length) return;
      const es = ef.summary || {};
      const erows = ef.namespaces || [];
      effSlot.style.display = "";
      effSlot.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Namespace CPU & Memory Allocation Efficiency Matrix" }),
          el("div", { class: "card-sub", text: `Cluster efficiency: CPU ${es.clusterCpuEfficiencyPct ?? "—"}% · RAM ${es.clusterMemEfficiencyPct ?? "—"}% · Unutilized slack: ${es.totalSlackCpuCores ?? 0} cores / ${es.totalSlackMemGiB ?? 0} GiB` }),
        ),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export CSV",
          onclick: () => downloadCsv("swirl-namespace-efficiency.csv", ["Namespace", "ActualCpuCores", "RequestedCpuCores", "SlackCpuCores", "CpuEffPct", "ActualMemGiB", "RequestedMemGiB", "SlackMemGiB", "MemEffPct"], erows.map((r) => [r.namespace, r.actualCpuCores, r.requestedCpuCores, r.slackCpuCores, r.cpuEfficiencyPct ?? "", r.actualMemGiB, r.requestedMemGiB, r.slackMemGiB, r.memEfficiencyPct ?? ""])),
        }),
      ));
      effSlot.appendChild(buildTable(["Namespace", "CPU (Act / Req)", "CPU Eff %", "RAM (Act / Req)", "RAM Eff %", "Slack RAM"], erows.map((r) => [
        cellMono(r.namespace, true),
        el("span", { class: "mono", text: `${r.actualCpuCores}c / ${r.requestedCpuCores}c` }),
        el("span", { class: `pill ${r.cpuEfficiencyPct != null && r.cpuEfficiencyPct >= 30 ? "pill-ok" : "pill-muted"} mono`, text: r.cpuEfficiencyPct != null ? `${r.cpuEfficiencyPct}%` : "—" }),
        el("span", { class: "mono", text: `${r.actualMemGiB} / ${r.requestedMemGiB} GiB` }),
        el("span", { class: `pill ${r.memEfficiencyPct != null && r.memEfficiencyPct >= 40 ? "pill-ok" : "pill-warn"} mono`, text: r.memEfficiencyPct != null ? `${r.memEfficiencyPct}%` : "—" }),
        el("span", { class: "mono", text: `${r.slackMemGiB} GiB` }),
      ])));
    }).catch(() => {});
    container.appendChild(invSlot);

    async function loadChargeback(eurVal = 149) {
      const cb = await apiGet(`/v1/live/finops/chargeback?monthlyEur=${encodeURIComponent(eurVal)}`).catch(() => ({ available: false, summary: {}, namespaces: [] }));
      cbSlot.textContent = "";
      if (!cb || !cb.available || !(cb.namespaces || []).length) return;
      const cs = cb.summary || {};
      const cur = cb.currency || state.currency || "EUR";
      const fmtCur = (n) => `${Number(n || 0).toFixed(2)} ${cur}/mo`;
      const rows = cb.namespaces || [];
      const eurIn = el("input", { type: "number", value: String(cs.monthlyBaselineEur || eurVal), min: "10", max: "50000", style: "max-width:110px" });
      cbSlot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Namespace Showback & Cost Attribution (${rows.length} namespaces)` }),
            el("div", { class: "card-sub", text: `Weighted 40% CPU · 45% RAM · 15% PVC storage · Sovereign baseline ${fmtCur(cs.monthlyBaselineEur)} vs ~${fmtCur(cs.hyperscalerEquivalentEur)} hyperscaler (~${fmtCur(cs.monthlySavingsEur)} saved).` }),
          ),
          el("div", { class: "page-actions" },
            el("span", { class: "card-sub", text: `Monthly ${cur}:` }),
            eurIn,
            el("button", { class: "btn btn-sm", type: "button", text: "Recalculate", onclick: () => loadChargeback(Number(eurIn.value) || 149) }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-finops-chargeback.csv", ["Namespace", "Pods", "CpuCores", "MemoryGiB", "StorageGiB", "SharePct", "Currency", "MonthlyCost", "HyperscalerEst", "SavingsEst"], rows.map((r) => [r.namespace, r.pods, r.cpuCores, r.memoryGiB, r.storageGiB, r.sharePct, cur, r.monthlyEur, r.hyperscalerEquivalentEur, r.monthlySavingsEur])),
            }),
          ),
        ),
        buildTable(["Namespace", "Pods", "CPU / RAM / Storage", "Cluster Share", `Sovereign ${cur}/mo`, "Hyperscaler Est."], rows.map((r) => [
          cellMono(r.namespace, true),
          String(r.pods),
          el("span", { class: "mono", style: "font-size:12px", text: `${r.cpuCores}c · ${r.memoryGiB} GiB · ${r.storageGiB} GiB` }),
          el("div", { style: "min-width:120px" },
            el("div", { class: "mono", style: "font-size:11.5px;margin-bottom:3px", text: `${r.sharePct}%` }),
            el("div", { style: "height:6px;border-radius:3px;background:var(--border);overflow:hidden" },
              el("div", { style: `height:100%;width:${Math.min(100, r.sharePct)}%;background:var(--primary)` }),
            ),
          ),
          cellMono(fmtCur(r.monthlyEur), true),
          el("span", { class: "mono card-sub", text: `${fmtCur(r.hyperscalerEquivalentEur)} (-${fmtCur(r.monthlySavingsEur)})` }),
        ])),
      ));
    }
    loadChargeback(149);

    async function loadSealedInvoices() {
      invSlot.textContent = "";
      try {
        const res = await apiGet("/v1/live/finops/invoices");
        const invs = res.invoices || [];
        invSlot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `Sealed Monthly Metered Invoices (${invs.length})` }),
              el("div", { class: "card-sub", text: "SHA-256 sealed monthly EUR invoice snapshots persisted in the control-plane database from live Prometheus cluster usage." }),
            ),
          ),
          invs.length ? buildTable(
            ["Invoice ID", "Period", "Source", "Namespaces / Pods", "Total", "SHA-256 Seal", "Issued", "Export"],
            invs.map((inv) => [
              cellMono(inv.invoice_id, true),
              cellMono(inv.billing_period),
              el("span", { class: `pill ${inv.source === "live-prometheus" ? "pill-ok" : "pill-info"}`, text: inv.source }),
              `${(inv.totals || {}).namespaces || 0} ns · ${(inv.totals || {}).pods || 0} pods`,
              el("span", { class: "pill pill-info", text: `${Number(inv.total_eur || 0).toFixed(2)} ${inv.currency || state.currency || "EUR"}` }),
              el("code", { class: "mono", text: String(inv.sha256 || "").slice(0, 12) + "…" }),
              `${inv.created_by} · ${String(inv.created_at || "").slice(0, 16).replace("T", " ")}`,
              el("div", { style: "display:flex;gap:6px" },
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "CSV",
                  onclick: () => {
                    downloadCsv(
                      `${inv.invoice_id}.csv`,
                      ["InvoiceId", "BillingPeriod", "Namespace", "Pods", "CpuCores", "MemoryWorkingSetGiB", "StoragePvcGiB", "MonthlyEur", "Sha256Seal"],
                      (inv.namespaces || []).map((r) => [inv.invoice_id, inv.billing_period, r.namespace, r.pods, r.cpuCores, r.memoryGiB, r.storageGiB, r.estimatedMonthlyEur, inv.sha256]),
                    );
                  },
                }),
                el("button", {
                  class: "btn btn-sm",
                  type: "button",
                  text: "JSON",
                  onclick: () => downloadFile(`${inv.invoice_id}.json`, JSON.stringify(inv, null, 2), "application/json"),
                }),
              ),
            ]),
          ) : el("div", { class: "callout info", text: "No sealed monthly metered invoices yet. Click 'Seal & Issue Monthly Invoice' above to snapshot live Prometheus usage." }),
        ));
      } catch (e) { invSlot.appendChild(renderActionableError(e)); }
    }

    try {
      const [m, posture] = await Promise.all([
        apiGet("/v1/live/metering"),
        apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false })),
      ]);
      mSlot.textContent = "";
      if (!m.available) {
        mSlot.appendChild(el("div", { class: "card" }, el("div", { class: "callout info", text: `Live Prometheus metering unavailable: ${m.reason || "prometheus not connected"}` })));
        await loadSealedInvoices();
        return;
      }
      const tot = m.totals || {};
      const rows = m.namespaces || [];
      const fc = (posture && posture.available && posture.finopsComparison) || {};
      const periodIn = el("input", { type: "text", value: new Date().toISOString().slice(0, 7), style: "width:104px" });
      mSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Metered Namespaces", String(tot.namespaces || 0), `${tot.pods || 0} live pods`),
        kpiCard("CPU Requests", `${tot.cpuCores || 0} cores`, "Live Prometheus"),
        kpiCard("RAM Working Set", `${tot.memoryGiB || 0} GiB`, "Actual consumption"),
        kpiCard("PVC Storage", `${tot.storageGiB || 0} GiB`, `Est. ${formatEur(tot.estimatedMonthlyEur || 0)}/mo`),
      ));
      if (fc.awsEuWest3AllocatedEur || fc.gridCarbonGco2PerKwh) {
        const bareMetalEur = Number(tot.estimatedMonthlyEur || 0);
        const awsAlloc = Number(fc.awsEuWest3AllocatedEur || 0);
        const savePct = awsAlloc > 0 ? Math.max(0, Math.round((1 - bareMetalEur / awsAlloc) * 100)) : 0;
        mSlot.appendChild(el("div", { class: "callout ok", style: "margin-bottom:14px" },
          el("strong", { text: "Live Hyperscaler Savings & Carbon Benchmark (Prometheus): " }),
          el("span", {
            text: `AWS eu-west-3 equivalent is ${formatEur(awsAlloc)}/mo allocated (${formatEur(fc.awsEuWest3CapacityEur || 0)}/mo capacity · ${fc.exchangeRate || "ECB"}) vs ${formatEur(bareMetalEur)}/mo transparent bare-metal (~${savePct}% lower). Grid intensity: ${fc.gridCarbonGco2PerKwh || "—"} gCO2/kWh (${fc.gridCarbonSource || "EU-27"}).`,
          }),
        ));
      }
      mSlot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Per-Namespace Kubernetes Metering & Transparent Cost Allocation" }),
            el("div", { class: "card-sub", text: "Measured from live in-cluster Prometheus (transparent reference rates: €5/vCPU-mo · €2/GiB RAM-mo · €0.10/GiB NVMe-mo)." }),
          ),
          el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" },
            periodIn,
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Seal & Issue Monthly Invoice",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/v1/live/finops/invoices", { billing_period: periodIn.value.trim() });
                  const inv = res.invoice || {};
                  toast(`Issued ${inv.invoice_id} (${formatEur(inv.total_eur)}) · SHA-256 ${String(inv.sha256 || "").slice(0, 10)}…`, "ok");
                  await loadSealedInvoices();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Metering CSV",
              onclick: () => {
                downloadCsv(
                  "swirl-live-namespace-metering.csv",
                  ["Namespace", "Pods", "CpuCores", "MemoryWorkingSetGiB", "StoragePvcGiB", "EstimatedMonthlyEur"],
                  rows.map((r) => [r.namespace, r.pods, r.cpuCores, r.memoryGiB, r.storageGiB, r.estimatedMonthlyEur]),
                );
                toast("Downloaded live namespace metering CSV", "ok");
              },
            }),
          ),
        ),
        buildTable(
          ["Namespace", "Live Pods", "CPU Requests", "RAM Working Set", "PVC Storage", "Est. Monthly Cost"],
          rows.map((r) => [
            cellMono(r.namespace, true),
            String(r.pods),
            `${r.cpuCores} vCPU`,
            `${r.memoryGiB} GiB`,
            `${r.storageGiB} GiB`,
            cellPill(formatEur(r.estimatedMonthlyEur)),
          ]),
        ),
      ));
      await loadSealedInvoices();
    } catch (e) { mSlot.textContent = ""; mSlot.appendChild(renderActionableError(e)); }
    return;
  }

  if (state.finopsTab === "rightsizing") {
    const rSlot = el("div", { class: "card", text: t("loading") });
    container.appendChild(rSlot);
    try {
      const rs = await apiGet("/v1/live/finops/rightsizing");
      rSlot.textContent = "";
      if (!rs || !rs.available) {
        rSlot.appendChild(el("div", { class: "callout info", text: "Live container right-sizing requires in-cluster Kubernetes & Prometheus metrics." }));
        return;
      }
      const sm = rs.summary || {};
      const list = rs.containers || [];
      const stSel = el("select", { style: "max-width:190px" },
        el("option", { value: "", text: `All containers (${list.length})` }),
        el("option", { value: "oom-risk", text: `OOM Risk (${sm.oomRisk || 0})` }),
        el("option", { value: "cpu-throttled", text: `CPU Throttled (${sm.cpuThrottled || 0})` }),
        el("option", { value: "over-provisioned", text: `Over-Provisioned (${sm.overProvisioned || 0})` }),
        el("option", { value: "missing-limits", text: `Missing Limits (${sm.missingLimits || 0})` }),
        el("option", { value: "right-sized", text: `Right-Sized (${sm.rightSized || 0})` }),
      );
      const nsSet = Array.from(new Set(list.map((x) => x.namespace))).sort();
      const nsSel = el("select", { style: "max-width:160px" },
        el("option", { value: "", text: "All namespaces" }),
        ...nsSet.map((n) => el("option", { value: n, text: n })),
      );
      const tblSlot = el("div");
      const statusCls = (st) => st === "right-sized" ? "pill-ok" : (st === "oom-risk" ? "pill-err" : (st === "over-provisioned" ? "pill-info" : "pill-warn"));
      function paintRs() {
        const sf = stSel.value;
        const nf = nsSel.value;
        const rows = list.filter((x) => (!sf || x.status === sf) && (!nf || x.namespace === nf));
        tblSlot.textContent = "";
        tblSlot.appendChild(rows.length ? buildTable(["Namespace", "Pod / Container", "Status", "RAM (Act / Req / Lim)", "CPU (Act / Req / Lim)", "Advice"], rows.map((x) => [
          el("span", { class: "pill pill-muted", text: x.namespace }),
          el("strong", { class: "mono", text: `${x.pod} (${x.container})` }),
          el("span", { class: `pill ${statusCls(x.status)}`, text: x.status }),
          el("span", { class: "mono", style: "font-size:12px", text: `${x.actualMemoryMiB ?? "—"} / ${x.reqMemoryMiB} / ${x.limMemoryMiB} MiB${x.memLimitPct != null ? ` (${x.memLimitPct}%)` : ""}` }),
          el("span", { class: "mono", style: "font-size:12px", text: `${x.actualCpuMillicores ?? "—"} / ${x.reqCpuMillicores} / ${x.limCpuMillicores}m` }),
          el("span", { style: "font-size:12px", text: x.advice }),
        ])) : el("div", { class: "callout ok", text: "No containers match the selected filter." }));
      }
      stSel.addEventListener("change", paintRs);
      nsSel.addEventListener("change", paintRs);
      paintRs();
      rSlot.appendChild(el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live FinOps Pod Right-Sizing & OOM-Risk Advisor (${sm.totalContainers || 0} containers)` }),
          el("div", { class: "card-sub", text: "Compares live Prometheus CPU/RAM working-set usage against Kubernetes requests & limits across all running pods." }),
        ),
        el("div", { class: "page-actions" },
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Sovereign ROI",
            onclick: async () => {
              const sSlot = el("div", { class: "card-sub", text: "Computing Sovereign Cloud ROI & annual EUR savings vs hyperscalers…" });
              openModal("Swirl Cloud — Sovereign Bare-Metal ROI & Hyperscaler Savings", sSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/finops/savings-summary?monthlyEur=180");
                const sm = res.summary || {};
                const cur = res.currency || state.currency || "EUR";
                const rows = res.breakdown || [];
                sSlot.textContent = "";
                sSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Sovereign Cost", `${sm.bareMetalMonthlyEur} ${cur}/mo`, "Bare-metal K3s cluster"),
                  kpiCard("Hyperscaler Equiv.", `${sm.hyperscalerMonthlyEur} ${cur}/mo`, `${sm.savingsPct}% lower cost`),
                  kpiCard("Annual Savings", `${Number(sm.annualSavingsEur || 0).toLocaleString()} ${cur}/yr`, `${sm.monthlySavingsEur} ${cur}/mo saved`),
                ));
                sSlot.appendChild(buildTable(["Equivalent Hyperscaler Managed Service", `Est. Monthly (${cur})`], rows.map((r) => [r.service, el("strong", { class: "mono", text: `${r.hyperscalerEur} ${cur}` })])));
              } catch (e) {
                sSlot.textContent = "";
                sSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Limit Headroom",
            onclick: async () => {
              const hSlot = el("div", { class: "card-sub", text: "Classifying container memory limit headroom across all running pods…" });
              openModal("Live Container Memory Limit Headroom Heatmap", hSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/workloads/headroom");
                const sm = res.summary || {};
                const rows = res.containers || [];
                hSlot.textContent = "";
                hSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Tight (>=80% limit)", String(sm.tightOver80Pct || 0), `${sm.containersEvaluated || 0} containers evaluated`),
                  kpiCard("Healthy / Under (<15%)", `${sm.healthyBand || 0} / ${sm.underutilizedUnder15Pct || 0}`, "Right-size opportunities"),
                ));
                hSlot.appendChild(buildTable(["Namespace / Pod", "Container", "Used / Limit MiB", "Limit %", "Band"], rows.slice(0, 50).map((c) => [
                  el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.pod}` }),
                  cellMono(c.container),
                  `${c.usedMiB} / ${c.limitMiB}`,
                  el("span", { class: `pill ${c.band === "tight" ? "pill-err" : (c.band === "underutilized" ? "pill-warn" : "pill-ok")} mono`, text: `${c.memLimitPct}%` }),
                  c.band,
                ])));
              } catch (e) {
                hSlot.textContent = "";
                hSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Waste & Reclaim Report",
            onclick: async () => {
              const wSlot = el("div", { class: "card-sub", text: "Scanning namespace CPU/RAM slack and detached Longhorn volumes…" });
              openModal("Live FinOps Idle Capacity & Waste Report", wSlot, [
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const res = await apiGet("/v1/live/finops/waste");
                wSlot.textContent = "";
                const smW = res.summary || {};
                const opps = res.opportunities || [];
                wSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Reclaimable CPU", `${smW.reclaimableCpuCores ?? 0} cores`, "Above 35% safe headroom"),
                  kpiCard("Reclaimable RAM", `${smW.reclaimableRamGiB ?? 0} GiB`, "Over-requested container slack"),
                  kpiCard("Detached Volumes", `${smW.detachedVolumesCount || 0} vols`, `${smW.detachedVolumesGiB ?? 0} GiB nominal`),
                  kpiCard("Hyperscaler Value", `€${smW.estMonthlyHyperscalerSavingsEur ?? 0}/mo`, `${smW.opportunitiesCount || 0} opportunities`),
                ));
                if (opps.length) {
                  wSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                    el("button", {
                      class: "btn btn-sm",
                      type: "button",
                      text: "Export CSV",
                      onclick: () => downloadCsv("swirl-finops-waste.csv", ["Category", "Target", "Reclaimable", "EstMonthlyEur", "Action"], opps.map((o) => [o.category, o.target, o.reclaimable, o.estMonthlySavingsEur, o.action])),
                    }),
                  ));
                  wSlot.appendChild(buildTable(["Category", "Target", "Reclaimable", "Est. Value", "Recommended Action"], opps.map((o) => [
                    cellPill(o.category, "warn"),
                    el("strong", { class: "mono", style: "font-size:12px", text: o.target }),
                    el("span", { class: "mono", style: "font-size:12px", text: o.reclaimable }),
                    el("strong", { text: `€${o.estMonthlySavingsEur}/mo` }),
                    el("span", { style: "font-size:12px;color:var(--muted)", text: o.action }),
                  ])));
                } else {
                  wSlot.appendChild(el("div", { class: "callout ok", text: "Minimal idle capacity — cluster requests and Longhorn volumes are tightly packed." }));
                }
              } catch (e) {
                wSlot.textContent = "";
                wSlot.appendChild(renderActionableError(e));
              }
            },
          }),
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Generate YAML Patches",
            onclick: async () => {
              const holder = el("div", { class: "card-sub", text: "Computing Kubernetes resources YAML patches with safe 35% headroom…" });
              let cachedY = "";
              openModal("Live FinOps Kubernetes Right-Sizing YAML Patches", holder, [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy All YAML", onclick: () => { if (cachedY) copyText(cachedY, "rightsizing-patches.yaml"); } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Download .yaml", onclick: () => { if (cachedY) downloadFile("swirl-rightsizing-patches.yaml", cachedY, "text/yaml"); } }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
              try {
                const pr = await apiGet("/v1/live/finops/rightsizing/patches");
                const ps = pr.summary || {};
                const plist = pr.patches || [];
                cachedY = plist.map((p) => p.yaml).join("\n\n");
                holder.textContent = "";
                holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                  kpiCard("Actionable Patches", String(ps.patchesCount || 0), "Non-right-sized containers"),
                  kpiCard("Reclaimable RAM", `${ps.reclaimableMemoryMiB ?? 0} MiB`, "From over-provisioned requests"),
                  kpiCard("Reclaimable CPU", `${ps.reclaimableCpuCores ?? 0} cores`, "Safe 35% headroom preserved"),
                ));
                holder.appendChild(el("pre", { class: "code-box", style: "max-height:52vh;overflow:auto;font-size:11.5px", text: cachedY || "# All containers are already right-sized!" }));
              } catch (e) {
                holder.textContent = "";
                holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate patches" }));
              }
            },
          }),
          stSel,
          nsSel,
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-finops-rightsizing.csv", ["Namespace", "Pod", "Container", "Status", "ActualMemMiB", "ReqMemMiB", "LimMemMiB", "MemLimitPct", "ActualCpuMc", "ReqCpuMc", "LimCpuMc", "Advice"], list.map((x) => [x.namespace, x.pod, x.container, x.status, x.actualMemoryMiB ?? "", x.reqMemoryMiB, x.limMemoryMiB, x.memLimitPct ?? "", x.actualCpuMillicores ?? "", x.reqCpuMillicores, x.limCpuMillicores, x.advice])),
          }),
        ),
      ));
      rSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("OOM / CPU Risk", `${sm.oomRisk || 0} OOM · ${sm.cpuThrottled || 0} CPU`, ">=80% of container limit"),
        kpiCard("Over-Provisioned", String(sm.overProvisioned || 0), `${sm.rightSized || 0} right-sized`),
        kpiCard("Reclaimable RAM", `${sm.reclaimableMemoryGiB ?? 0} GiB`, "Request headroom above 2× actual"),
        kpiCard("Reclaimable CPU", `${sm.reclaimableCpuCores ?? 0} cores`, "Request headroom above 2.5× actual"),
      ));
      rSlot.appendChild(tblSlot);
    } catch (err) { rSlot.textContent = ""; rSlot.appendChild(renderActionableError(err)); }
    return;
  }

  if (state.finopsTab === "quote") {
    const sampleCsv = [
      "ServiceName,ResourceId,vCPU,MemoryGiB,StorageGiB,HA,BilledCost,BillingCurrency",
      "Amazon EC2,web-01,4,8,80,false,118.00,USD",
      "Amazon EC2,api-02,8,16,120,false,236.00,USD",
      "Amazon RDS PostgreSQL,orders-db,4,16,200,true,420.00,USD",
      "Amazon S3,media-bucket,0,0,1000,false,55.00,USD",
      "Amazon ElastiCache Redis,session-cache,2,4,20,false,95.00,USD",
      "AWS Lambda,cron-fn,0,0,0,false,18.00,USD",
    ].join("\n");
    const csvIn = el("textarea", { rows: "7", placeholder: "Paste AWS/GCP/Azure CSV bill rows..." });
    csvIn.value = sampleCsv;
    const fxIn = el("input", { type: "number", value: "0.90", step: "0.01" });
    const qErr = el("div");
    const qOut = el("div");

    async function runQuote() {
      qErr.textContent = "";
      qOut.textContent = "";
      try {
        const res = await apiRequest("POST", "/finops/bill-quote", {
          csv_text: csvIn.value,
          usd_to_eur: Number(fxIn.value) || 0.90,
        });
        qOut.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Current Mapped Bill" }), el("div", { class: "kpi-value", text: formatEur(res.current_mapped_monthly_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Swirl Fixed Price" }), el("div", { class: "kpi-value", text: formatEur(res.swirl_fixed_monthly_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Estimated Monthly Savings" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: formatEur(res.estimated_monthly_savings_eur) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Bare-Metal Footprint" }), el("div", { class: "kpi-value", text: `${res.estimated_servers_16c_128g}x 16c/128G` })),
        ));
        qOut.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Mapped Services (${(res.mapped || []).length})` })),
          buildTable(["Source Service", "Resource", `Current ${res.currency || activeCurrency()}`, "Swirl Target", `Swirl ${res.currency || activeCurrency()}`, "Savings"],
            (res.mapped || []).map((m) => [
              m.source_service,
              cellMono(m.source_resource),
              formatEur(m.current_monthly_eur),
              el("span", { class: "mono", text: `${m.swirl_kind}/${m.swirl_size}` }),
              formatEur(m.swirl_monthly_eur),
              el("span", { class: `pill ${m.monthly_savings_eur >= 0 ? "pill-ok" : "pill-warn"}`, text: formatEur(m.monthly_savings_eur) }),
            ])),
        ));
        if ((res.unmapped || []).length) {
          qOut.appendChild(el("div", { class: "card" },
            el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Unmapped Proprietary Services (${res.unmapped.length})` })),
            buildTable(["Service", "Resource", `Current ${res.currency || activeCurrency()}`, "Note"],
              res.unmapped.map((u) => [u.service, u.resource, formatEur(u.current_monthly_eur), u.reason])),
          ));
        }
        toast("Hyperscaler bill mapped to fixed Swirl Cloud prices", "ok");
      } catch (e) { qErr.appendChild(renderActionableError(e)); }
    }

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Offline Hyperscaler Bill-to-Swirl Fixed-Price Quote" }),
        cellPill("100% Local · Zero External Calls", "ok"),
      ),
      qErr,
      el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Bill CSV (ServiceName, ResourceId, vCPU, MemoryGiB, StorageGiB, HA, BilledCost, BillingCurrency)" }), csvIn),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "USD -> EUR Exchange Rate" }), fxIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", { class: "btn btn-primary", type: "button", text: "Calculate Fixed-Price Quote", onclick: runQuote }),
        ),
      ),
    ), qOut);
    return;
  }

  if (state.finopsTab === "rate-card") {
    await renderRateCard(container);
    return;
  }

  if (state.finopsTab === "office-hours") {
    const tzIn = el("input", { type: "text", value: "Europe/Paris" });
    const startIn = el("input", { type: "number", value: "8", min: "0", max: "23" });
    const endIn = el("input", { type: "number", value: "19", min: "1", max: "24" });
    const atIn = el("input", { type: "text", value: "2026-12-13T21:00:00Z" });
    const ohErr = el("div");
    const ohOut = el("div");

    async function runSim() {
      ohErr.textContent = "";
      ohOut.textContent = "";
      try {
        const res = await apiRequest("POST", "/finops/office-hours/simulate", {
          name: "eu-office-hours",
          timezone: tzIn.value.trim() || "Europe/Paris",
          start_hour: Number(startIn.value),
          end_hour: Number(endIn.value),
          at_utc: atIn.value.trim() || undefined,
        });
        const rec = res.reclaimed_monthly || {};
        ohOut.appendChild(el("div", { class: "kpi-grid", style: "margin-top:12px" },
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Schedule State" }), el("div", { class: "kpi-value", text: res.within_office_hours ? "Active" : "Off-Hours" })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Off-Hours / Month" }), el("div", { class: "kpi-value", text: `${rec.off_hours_per_month ?? 0}h` })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Reclaimed vCPU-Hours" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: String(rec.monthly_reclaimed_vcpu_hours ?? 0) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Reclaimed RAM GiB-Hours" }), el("div", { class: "kpi-value", style: "color:var(--ok)", text: String(rec.monthly_reclaimed_gib_hours ?? 0) })),
        ));
        ohOut.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Per-Workload Scaling Decisions (Prod Strictly Protected)" })),
          buildTable(["Workload", "Environment", "Base Replicas", "Target Replicas", "Decision"],
            (res.decisions || []).map((d) => [
              el("strong", { text: d.name }),
              cellMono(d.env),
              String(d.base_replicas),
              String(d.target_replicas),
              el("span", { class: `pill ${d.action === "keep_prod_running" ? "pill-ok" : (d.action === "scale_to_zero" ? "pill-info" : "pill-warn")}`, text: d.action }),
            ])),
        ));
      } catch (e) { ohErr.appendChild(renderActionableError(e)); }
    }

    const liveOhSlot = el("div", { style: "margin-top:14px" });
    const ohNsSel = el("select", null,
      el("option", { value: "apps-int", text: "apps-int (Integration — Non-Prod)" }),
      el("option", { value: "apps-uat", text: "apps-uat (UAT — Non-Prod)" }),
    );
    const ohDepIn = el("input", { type: "text", placeholder: "e.g. storefront-web" });
    const ohRepIn = el("input", { type: "number", value: "1", min: "1", max: "10" });
    const ohLiveErr = el("div");
    const ohLiveTableSlot = el("div");

    async function loadLiveOfficeHours() {
      ohLiveTableSlot.textContent = "";
      try {
        const res = await apiGet("/v1/live/finops/office-hours");
        if (!res.available) {
          ohLiveTableSlot.appendChild(el("div", { class: "callout info", text: "Live Kubernetes API unavailable — switch to in-cluster mode to schedule real CronJobs." }));
          return;
        }
        const items = res.items || [];
        if (!items.length) {
          ohLiveTableSlot.appendChild(el("div", { class: "callout info", text: "No active office-hours CronJobs in apps-int or apps-uat yet." }));
          return;
        }
        ohLiveTableSlot.appendChild(buildTable(
          ["Namespace", "CronJob", "Deployment", "Action", "Replicas", "Schedule (TZ)", "Last Scheduled", ""],
          items.map((c) => [
            cellMono(c.namespace),
            cellMono(c.name, true),
            cellMono(c.deployment),
            el("span", { class: `pill ${c.action === "wake" ? "pill-ok" : "pill-info"}`, text: c.action || "—" }),
            String(c.targetReplicas),
            `${c.schedule} (${c.timeZone})`,
            c.lastScheduleTime ? String(c.lastScheduleTime).slice(0, 16).replace("T", " ") : "pending",
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/finops/office-hours/${encodeURIComponent(c.namespace)}/${encodeURIComponent(c.name)}`);
                  toast(`Deleted live CronJob ${c.namespace}/${c.name}`, "ok");
                  await loadLiveOfficeHours();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ]),
        ));
      } catch (e) { ohLiveTableSlot.appendChild(renderActionableError(e)); }
    }

    if (state.me && state.me.live_k8s) {
      apiGet("/v1/live/workloads").then((w) => {
        const deps = (w.deployments || []).filter((d) => d.namespace === "apps-int" || d.namespace === "apps-uat");
        if (deps.length && !ohDepIn.value) {
          ohNsSel.value = deps[0].namespace;
          ohDepIn.value = deps[0].name;
        }
      }).catch(() => {});
    }

    liveOhSlot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Live Non-Prod Office-Hours Execution (Real Kubernetes CronJobs)" }),
          el("div", { class: "card-sub", text: "Creates PSS-restricted wake & sleep CronJobs in apps-int or apps-uat using least-privilege ServiceAccount swirl-office-hours-scaler. Production namespaces (apps, corp, infra) are permanently blocked." }),
        ),
        cellPill("Live K8s Mutation", "ok"),
      ),
      ohLiveErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Non-Prod Namespace" }), ohNsSel),
        el("div", { class: "field" }, el("label", { text: "Deployment Name" }), ohDepIn),
        el("div", { class: "field" }, el("label", { text: "Wake Replicas (1-10)" }), ohRepIn),
        el("div", { class: "field", style: "justify-content:flex-end" },
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: "Apply Live Sleep/Wake CronJobs",
            onclick: async () => {
              ohLiveErr.textContent = "";
              try {
                const res = await apiRequest("POST", "/v1/live/finops/office-hours/apply", {
                  namespace: ohNsSel.value,
                  deployment: ohDepIn.value.trim(),
                  wake_replicas: Number(ohRepIn.value) || 1,
                  timezone: tzIn.value.trim() || "Europe/Paris",
                  start_hour: Number(startIn.value),
                  end_hour: Number(endIn.value),
                });
                toast(`Applied live CronJobs ${res.wake.name} (${res.wake.schedule}) & ${res.sleep.name} (${res.sleep.schedule})`, "ok");
                await loadLiveOfficeHours();
              } catch (e) { ohLiveErr.appendChild(renderActionableError(e)); }
            },
          }),
        ),
      ),
      ohLiveTableSlot,
    ));

    container.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Office-Hours Non-Prod Auto-Stop Simulator" }),
        cellPill("Prod Always Protected", "ok"),
      ),
      ohErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "IANA Timezone" }), tzIn),
        el("div", { class: "field" }, el("label", { text: "Start Hour (0-23)" }), startIn),
        el("div", { class: "field" }, el("label", { text: "End Hour (1-24)" }), endIn),
        el("div", { class: "field" }, el("label", { text: "Simulate At (UTC ISO)" }), atIn),
      ),
      el("button", { class: "btn btn-primary", type: "button", text: "Simulate Reclaimed Capacity", onclick: runSim }),
    ), ohOut, liveOhSlot);
    runSim();
    loadLiveOfficeHours();
    return;
  }

  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [quota, pp, inv] = await Promise.all([
      apiGet(`${scopeBase()}/quotas`),
      apiGet("/price-promise"),
      apiGet(`${scopeBase()}/invoice`).catch(() => null),
    ]);
    slot.textContent = "";
    const u = quota.used || {};
    const l = quota.limits || {};

    // Quota gauges + inline ceiling editor
    const ceilIn = el("input", { type: "number", value: String(l.monthly_ceiling_eur ?? 500) });
    const vcpuIn = el("input", { type: "number", value: String(l.vcpu ?? 16) });
    const ramIn = el("input", { type: "number", value: String(l.memory_mib ?? 32768) });
    const qErr = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Project Quotas & Spending Ceiling (${state.org}/${state.project})` })),
      qErr,
      el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Monthly Spend" }), el("div", { class: "kpi-value", text: formatEur(u.monthly_eur) }), meter(u.monthly_eur || 0, l.monthly_ceiling_eur || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "vCPU" }), el("div", { class: "kpi-value", text: `${u.vcpu ?? 0} / ${l.vcpu ?? 0}` }), meter(u.vcpu || 0, l.vcpu || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Memory (MiB)" }), el("div", { class: "kpi-value", text: `${u.memory_mib ?? 0} / ${l.memory_mib ?? 0}` }), meter(u.memory_mib || 0, l.memory_mib || 1)),
        el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Block Storage (GiB)" }), el("div", { class: "kpi-value", text: `${u.volume_gib ?? 0} / ${l.volume_gib ?? 0}` }), meter(u.volume_gib || 0, l.volume_gib || 1)),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: `Monthly Ceiling (${activeCurrency()})` }), ceilIn),
        el("div", { class: "field" }, el("label", { text: "Max vCPU" }), vcpuIn),
        el("div", { class: "field" }, el("label", { text: "Max RAM (MiB)" }), ramIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Project Limits",
        onclick: async () => {
          qErr.textContent = "";
          try {
            await apiRequest("PUT", `${scopeBase()}/quotas`, {
              monthly_ceiling_eur: Number(ceilIn.value),
              vcpu: Number(vcpuIn.value),
              memory_mib: Number(ramIn.value),
            });
            toast("Project quotas updated", "ok");
            await refreshCoreData();
            renderView();
          } catch (e) { qErr.appendChild(renderActionableError(e)); }
        },
      }),
    ));

    if (inv) {
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Current Month ${inv.currency || activeCurrency()} Invoice Preview (${inv.period || "MTD"})` }),
          el("span", { class: "pill pill-ok", text: `Total incl. VAT: ${Number(inv.total_eur ?? 0).toFixed(2)} ${inv.currency || activeCurrency()}` }),
        ),
        el("div", { class: "card-sub", text: `Subtotal: ${Number(inv.subtotal_eur ?? 0).toFixed(2)} ${inv.currency || activeCurrency()} · VAT (${inv.vat_rate_pct ?? 0}%): ${Number(inv.vat_eur ?? 0).toFixed(2)} ${inv.currency || activeCurrency()}` }),
      ));
    }

    const rows = Object.entries(pp.history || {}).map(([k, v]) => {
      const latest = v[v.length - 1] || {};
      return [cellMono(k), formatEur(latest.monthlyEur), latest.effectiveDate, latest.note];
    });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Published Fixed-Price Promise Ledger" })),
      buildTable(["Size", "Fixed EUR/mo", "Effective Date", "Price Promise Note"], rows),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderApprovals(container) {
  container.appendChild(pageHeader(t("navApprovals"), t("approvalsDesc"), "approvals", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Run Drift Check",
      onclick: async () => {
        try {
          const d = await apiRequest("POST", `${scopeBase()}/drift`, {});
          toast(d.in_sync ? "Control plane & driver are 100% in sync" : `Drift detected: missing=${d.missing_in_driver.length}, orphaned=${d.orphaned_in_driver.length}`, d.in_sync ? "ok" : "warn");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [appr, freeze, drift] = await Promise.all([
      apiGet(`${scopeBase()}/approvals`),
      apiGet(`${scopeBase()}/freeze?env=prod`),
      apiGet("/drift/status").catch(() => ({ available: false })),
    ]);
    slot.textContent = "";
    const missing = (drift && drift.missing_in_driver) || [];
    const orphaned = (drift && drift.orphaned_in_driver) || [];
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title" },
          el("span", { text: "Scheduled Control-Plane Drift Sweep" }),
          statusPill(!drift || !drift.available ? "unavailable" : (drift.in_sync ? "in-sync" : "drift")),
        ),
        el("span", { class: "mono", style: "font-size:12px;color:var(--muted)", text: `driver: ${(drift && drift.driver) || "unknown"} · checked: ${(drift && drift.checked_at) ? formatDate(drift.checked_at) : "never"}` }),
      ),
      el("div", { class: "kpi-grid", style: "margin-top:8px" },
        kpiCard("Sync State", !drift || !drift.available ? "N/A" : (drift.in_sync ? "In Sync" : "Drift"), "5-minute background sweep"),
        kpiCard("Missing in Driver", String(missing.length), missing.length ? missing.slice(0, 3).join(", ") : "All running DB resources present"),
        kpiCard("Orphaned in Driver", String(orphaned.length), orphaned.length ? orphaned.slice(0, 3).join(", ") : "Zero unowned cluster objects"),
      ),
    ));
    const reasonIn = el("input", { type: "text", value: freeze.reason || "scheduled release freeze", placeholder: "Freeze reason" });
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title" }, el("span", { text: "Production Release Freeze" }), statusPill(freeze.frozen ? "frozen" : "open")),
        el("button", {
          class: `btn btn-sm ${freeze.frozen ? "btn-ok" : "btn-danger"}`,
          type: "button",
          text: freeze.frozen ? "Lift Prod Freeze" : "Enable Prod Freeze",
          onclick: async () => {
            try {
              await apiRequest("PUT", `${scopeBase()}/freeze`, { env: "prod", frozen: !freeze.frozen, reason: reasonIn.value.trim() || "operator freeze" });
              toast(!freeze.frozen ? "Prod release freeze ENABLED" : "Prod release freeze lifted", "warn");
              await refreshCoreData();
              renderView();
            } catch (e) { toast(e.message, "err"); }
          },
        }),
      ),
      el("div", { class: "field" }, el("label", { text: "Freeze Reason" }), reasonIn),
    ));

    const items = appr.items || [];
    const apprCard = el("div", { class: "card" },
      el("div", { class: "card-header" }, el("h3", { class: "card-title", text: `Dual-Approval Order Inbox (${items.length})` })),
    );
    if (!items.length) {
      apprCard.appendChild(el("div", { class: "empty-state", text: "No pending or historical dual-approval requests." }));
    } else {
      apprCard.appendChild(buildTable(["ID", "Kind", "Name", "Size", perMonthLabel(), "Requested By", "Status", "Decision"],
        items.map((a) => [
          cellMono(a.id),
          a.kind,
          a.name,
          a.size,
          formatEur(a.monthly_eur),
          a.requested_by,
          statusPill(a.status),
          a.status === "pending" ? el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm btn-ok", type: "button", text: t("approve"), onclick: async () => { try { await apiRequest("POST", `${scopeBase()}/approvals/${encodeURIComponent(a.id)}/approve`, {}); await apiRequest("POST", `${scopeBase()}/reconcile`, {}); toast("Approved & provisioned", "ok"); await refreshCoreData(); renderView(); } catch (e) { toast(e.message, "err"); } } }),
            el("button", { class: "btn btn-sm btn-danger", type: "button", text: t("reject"), onclick: async () => { try { await apiRequest("POST", `${scopeBase()}/approvals/${encodeURIComponent(a.id)}/reject`, { reason: "rejected in console" }); toast("Order rejected", "warn"); await refreshCoreData(); renderView(); } catch (e) { toast(e.message, "err"); } } }),
          ) : (a.approved_by || a.reason || "—"),
        ]),
      ));
    }
    slot.appendChild(apprCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderKeys(container) {
  container.appendChild(pageHeader(t("navKeys"), t("keysDesc"), "overview", [
    el("button", {
      class: "btn btn-primary",
      type: "button",
      text: "+ Create API Key",
      onclick: () => {
        const nameIn = el("input", { type: "text", placeholder: "ci-deploy-key" });
        const roleSel = el("select", null, ...["viewer", "developer", "agent", "billing", "owner", "admin"].map((r) => el("option", { value: r, text: r })));
        const expIn = el("input", { type: "number", value: "90" });
        const errSlot = el("div");
        openModal("Create Scoped Project API Key", el("div", null,
          errSlot,
          el("div", { class: "callout warn", text: "The plaintext key is shown ONCE and stored only as a SHA-256 hash." }),
          el("div", { class: "form-row" },
            el("div", { class: "field" }, el("label", { text: "Key Name" }), nameIn),
            el("div", { class: "field" }, el("label", { text: "Role" }), roleSel),
            el("div", { class: "field" }, el("label", { text: "Expires (days)" }), expIn),
          ),
        ), [
          el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
          el("button", {
            class: "btn btn-primary",
            type: "button",
            text: t("create"),
            onclick: async () => {
              errSlot.textContent = "";
              try {
                const res = await apiRequest("POST", `${scopeBase()}/keys`, {
                  name: nameIn.value.trim(),
                  role: roleSel.value,
                  expires_days: Number(expIn.value) || 90,
                });
                const secret = res.plaintext_key || res.key || res.token || JSON.stringify(res);
                openModal("API Key Created — Copy Now (Shown Once)", el("div", null,
                  el("div", { class: "callout ok", text: "Store this key safely in your password manager or CI Vault. It cannot be retrieved again." }),
                  el("pre", { class: "code-box", text: secret }),
                ), [
                  el("button", { class: "btn btn-primary", type: "button", text: t("copy"), onclick: () => copyText(secret) }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: () => { closeModal(); renderView(); } }),
                ]);
              } catch (e) { errSlot.appendChild(renderActionableError(e)); }
            },
          }),
        ]);
      },
    }),
  ]));

  // Active session & optional bearer token override (memory only)
  const tokIn = el("input", { type: "password", value: state.token, placeholder: "Optional swirl_k_* or OIDC JWT override (kept in memory only)" });
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" }, el("h3", { class: "card-title", text: "Current Session & Authentication" })),
    el("div", { class: "form-row" },
      el("div", { class: "field" },
        el("label", { text: "Active Identity (/v1/me)" }),
        el("div", { class: "mono", text: state.me ? `${state.me.actor} · role=${state.me.role} · auth=${state.me.auth_mode} · driver=${state.me.driver}` : "Not authenticated" }),
      ),
      el("div", { class: "field" },
        el("label", { text: "Bearer Token Override (Optional)" }),
        el("div", { style: "display:flex;gap:6px" },
          tokIn,
          el("button", { class: "btn btn-sm", type: "button", text: "Apply", onclick: async () => { state.token = tokIn.value.trim(); await boot(); toast("Session refreshed", "ok"); } }),
        ),
      ),
    ),
  ));

  const liveKeySlot = el("div");
  container.appendChild(liveKeySlot);
  if (state.me && (state.me.live_k8s || state.me.live_vault || state.me.live_keycloak)) {
    Promise.all([
      apiGet("/v1/live/iam/oidc-status").catch(() => ({ available: false, keys: [] })),
      apiGet("/v1/live/db-access/roles").catch(() => ({ available: false, roles: [] })),
      apiGet("/v1/live/vault/status").catch(() => ({ available: false, vault: {}, eso: {}, externalSecrets: [] })),
      apiGet("/v1/live/certificates").catch(() => ({ available: false, summary: {} })),
    ]).then(([oidc, dbr, vst, certs]) => {
      const hasAny = (oidc && oidc.available) || (dbr && dbr.available) || (vst && vst.available) || (certs && certs.available);
      if (!hasAny) return;
      const jwks = (oidc && oidc.keys) || [];
      const roles = (dbr && dbr.roles) || [];
      const vk = (vst && vst.vault) || {};
      const eso = (vst && vst.eso) || {};
      const esList = (vst && vst.externalSecrets) || [];
      const cm = (certs && certs.summary) || {};
      const vState = vk.sealed === false ? `UNSEALED ${vk.version ? `v${vk.version}` : ""}`.trim() : (vk.sealed === true ? "SEALED" : "Vault KMS");
      liveKeySlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live Platform Cryptographic Identity, Vault KMS & PKI Posture" }),
            el("div", { class: "card-sub", text: `${vState}${vk.runtimeAllocMiB != null ? ` · ${vk.runtimeAllocMiB} MiB heap` : ""} · ESO ${eso.syncCalls24h != null ? `${eso.syncCalls24h} syncs/24h (${eso.syncErrors24h || 0} errors, ${eso.syncSuccessPct ?? 100}%)` : "zero plaintext secret reads"}.` }),
          ),
          el("div", { class: "page-actions" },
            el("button", { class: "btn btn-sm", type: "button", text: "Vault DB Access", onclick: () => { state.liveTab = "db-access"; navigate("live-cluster"); } }),
            el("button", { class: "btn btn-sm", type: "button", text: "Live IAM / OIDC", onclick: () => navigate("live-iam") }),
          ),
        ),
        el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
          kpiCard("Vault KMS Core", vState, vk.active ? "Active leader · Audit enabled" : "Check Vault status"),
          kpiCard("Vault ExternalSecrets", `${eso.readyTotal || 0} / ${eso.total || 0}`, eso.syncCalls24h != null ? `${eso.syncCalls24h} syncs/24h · ${eso.syncErrors24h || 0} err` : "Synced via ESO"),
          kpiCard("OIDC JWKS / DB Roles", `${jwks.length} keys · ${roles.length} DB roles`, (oidc && oidc.issuer) ? String(oidc.issuer).replace("https://", "") : "Keycloak + Vault JIT"),
          kpiCard("TLS & K3s PKI Certs", String((cm.httpsTotal || 0) + (cm.k3sTotal || 0)), cm.minHttpsDays != null ? `Earliest cert: ${cm.minHttpsDays}d · ${cm.tls13Count || 0}/${cm.httpsTotal || 0} TLS 1.3` : "Live TLS inventory"),
        ),
        jwks.length ? el("div", { style: "margin-bottom:12px" }, buildTable(["JWKS Key ID (kid)", "Algorithm", "Key Type", "Use"], jwks.map((k) => [
          cellMono(String(k.kid || "—").slice(0, 24)),
          cellPill(k.alg || "—"),
          cellMono(k.kty || "—"),
          k.use || "—",
        ]))) : null,
        esList.length ? el("div", null,
          el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:6px" },
            el("h4", { style: "margin:0", text: `Live ExternalSecrets Vault Sync Matrix (${eso.readyTotal || 0}/${esList.length} Ready)` }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv("swirl-live-externalsecrets.csv", ["Namespace", "Name", "Ready", "Reason", "CanForceSync"], esList.map((e) => [e.namespace, e.name, e.ready ? "yes" : "no", e.reason, e.canSync ? "yes" : "no"])),
            }),
          ),
          buildTable(["Namespace", "ExternalSecret", "Status", "Reason", "Action"], esList.map((e) => [
            el("span", { class: "pill pill-muted mono", text: e.namespace }),
            cellMono(e.name, true),
            el("span", { class: `pill ${e.ready ? "pill-ok" : "pill-err"}`, text: e.ready ? "SecretSynced" : "Error" }),
            e.reason || "—",
            e.canSync ? el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Force Sync",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/v1/live/externalsecrets/${encodeURIComponent(e.namespace)}/${encodeURIComponent(e.name)}/sync`, {});
                  toast(`Triggered Vault force-sync on ${e.namespace}/${e.name}`, "ok");
                } catch (err) { toast(err.message, "err"); }
              },
            }) : el("span", { class: "card-sub", text: "Infra protected" }),
          ])),
        ) : null,
      ));
    });
  }

  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet(`${scopeBase()}/keys`);
    const items = data.items || [];
    slot.textContent = "";
    if (!items.length) {
      slot.appendChild(el("div", { class: "empty-state", text: "No project API keys created yet." }));
      return;
    }
    slot.appendChild(buildTable(["Name", "Prefix", "Role", "Expires", "Status", "Action"],
      items.map((k) => [
        el("strong", { text: k.name }),
        cellMono(k.key_prefix),
        cellPill(k.role),
        k.expires_at,
        statusPill(k.revoked_at ? "revoked" : "active"),
        !k.revoked_at ? el("button", {
          class: "btn btn-sm btn-danger",
          type: "button",
          text: t("revoke"),
          onclick: async () => {
            try { await apiRequest("DELETE", `${scopeBase()}/keys/${encodeURIComponent(k.id)}`); toast(`Revoked ${k.name}`, "warn"); renderView(); }
            catch (e) { toast(e.message, "err"); }
          },
        }) : "—",
      ]),
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }

  // Personal OpenSSH Public Keys Card
  const sshSlot = el("div", { class: "card", text: t("loading") });
  container.appendChild(sshSlot);
  try {
    const sshData = await apiGet("/me/ssh-keys").catch(() => ({ items: [] }));
    const sshKeys = sshData.items || [];
    sshSlot.textContent = "";
    const sshErr = el("div");
    const sshNameIn = el("input", { type: "text", placeholder: "e.g. laptop-ed25519" });
    const sshPubIn = el("input", { type: "text", placeholder: "ssh-ed25519 AAAA... user@host" });
    sshSlot.appendChild(el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: `Personal OpenSSH Public Keys (${sshKeys.length})` }),
      cellPill("ssh_pwauth: false Enforced on VMs", "ok"),
    ));
    sshSlot.appendChild(sshErr);
    sshSlot.appendChild(el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Key Label" }), sshNameIn),
      el("div", { class: "field" }, el("label", { text: "OpenSSH Public Key" }), sshPubIn),
      el("div", { class: "field", style: "justify-content:flex-end" },
        el("button", {
          class: "btn btn-primary",
          type: "button",
          text: "+ Add SSH Key",
          onclick: async () => {
            sshErr.textContent = "";
            try {
              await apiRequest("POST", "/me/ssh-keys", { name: sshNameIn.value.trim(), public_key: sshPubIn.value.trim() });
              toast(`Added SSH key ${sshNameIn.value.trim()}`, "ok");
              renderView();
            } catch (e) { sshErr.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ));
    if (sshKeys.length) {
      sshSlot.appendChild(buildTable(["Name", "SHA-256 Fingerprint", "Added", "Action"],
        sshKeys.map((k) => [
          el("strong", { text: k.name }),
          cellMono(k.fingerprint),
          formatDate(k.created_at),
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: t("delete"),
            onclick: async () => {
              try { await apiRequest("DELETE", `/me/ssh-keys/${encodeURIComponent(k.id)}`); toast(`Deleted SSH key ${k.name}`, "warn"); renderView(); }
              catch (e) { toast(e.message, "err"); }
            },
          }),
        ])));
    } else {
      sshSlot.appendChild(el("div", { class: "card-sub", text: "No personal SSH keys registered yet." }));
    }
  } catch (err) { sshSlot.textContent = ""; sshSlot.appendChild(renderActionableError(err)); }

  // Working-Day (<=8h) OpenSSH CA Short-Lived Certificate Validator
  const caPrinIn = el("input", { type: "text", value: "ubuntu" });
  const caTtlIn = el("input", { type: "number", value: "28800", min: "60", max: "28800" });
  const caOut = el("div");
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Working-Day (<=8h) OpenSSH CA Certificate Request (Vault SSH Signer)" }),
      cellPill("Zero Standing Root Keys · 8h Max TTL", "ok"),
    ),
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Linux Principals (comma-separated)" }), caPrinIn),
      el("div", { class: "field" }, el("label", { text: "TTL Seconds (60..28800)" }), caTtlIn),
      el("div", { class: "field", style: "justify-content:flex-end" },
        el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Validate & Generate Vault Sign CLI",
          onclick: async () => {
            caOut.textContent = "";
            try {
              const r = await apiRequest("POST", "/me/ssh-ca/validate", {
                principals: caPrinIn.value.split(",").map((s) => s.trim()).filter(Boolean),
                ttl_seconds: Number(caTtlIn.value) || 28800,
              });
              caOut.appendChild(el("div", { style: "margin-top:10px" },
                el("div", { class: "page-actions", style: "margin-bottom:6px" },
                  el("span", { class: "pill pill-ok", text: `Key ID: ${r.request.key_id}` }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Copy Vault CLI", onclick: () => copyText(r.vault_cli, "Vault SSH CA CLI") }),
                ),
                el("pre", { class: "code-box", text: r.vault_cli }),
              ));
            } catch (e) { caOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
    ),
    caOut,
  ));
}

async function renderAudit(container) {
  const mode = state.auditMode || (state.auditOnlyAgents ? "agents" : "live");
  container.appendChild(pageHeader(t("navAudit"), t("auditDesc"), "transparency", [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Activity Analytics",
      onclick: async () => {
        const aSlot = el("div", { class: "card-sub", text: "Aggregating platform audit activity by actor and action…" });
        openModal("Live Platform Audit Activity Digest", aSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const res = await apiGet("/v1/live/audit/summary");
          const smA = res.summary || {};
          aSlot.textContent = "";
          aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
            kpiCard("Events Analyzed", String(smA.eventsAnalyzed || 0), `Scope: ${res.scope || "self"}`),
            kpiCard("Allowed / Denied", `${smA.allowedCount || 0} / ${smA.deniedCount || 0}`, `${smA.distinctActors || 0} actors · ${smA.distinctActions || 0} actions`),
          ));
          if ((res.topActors || []).length) {
            aSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: "Top Actors" }));
            aSlot.appendChild(buildTable(["Actor", "Role", "Total", "Allowed", "Denied"], res.topActors.map((a) => [
              cellMono(a.actor, true),
              el("span", { class: "pill pill-muted", text: a.role }),
              String(a.total),
              String(a.allowed),
              el("span", { class: `pill ${a.denied > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(a.denied) }),
            ])));
          }
          if ((res.topActions || []).length) {
            aSlot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Top Actions" }));
            aSlot.appendChild(buildTable(["Action", "Count"], res.topActions.map((x) => [cellMono(x.action), String(x.count)])));
          }
        } catch (e) {
          aSlot.textContent = "";
          aSlot.appendChild(renderActionableError(e));
        }
      },
    }),
    el("button", {
      class: `filter-pill${mode === "live" ? " active" : ""}`,
      type: "button",
      text: "Live Platform & Cluster Ops",
      onclick: () => { state.auditMode = "live"; state.auditOnlyAgents = false; renderView(); },
    }),
    el("button", {
      class: `filter-pill${mode === "project" ? " active" : ""}`,
      type: "button",
      text: "Project Events",
      onclick: () => { state.auditMode = "project"; state.auditOnlyAgents = false; renderView(); },
    }),
    el("button", {
      class: `filter-pill${mode === "agents" ? " active" : ""}`,
      type: "button",
      text: "AI Agents Only (role=agent)",
      onclick: () => { state.auditMode = "agents"; state.auditOnlyAgents = true; renderView(); },
    }),
  ]));
  const slot = el("div", { class: "card", text: t("loading") });
  container.appendChild(slot);
  try {
    const url = mode === "live"
      ? "/v1/live/audit?limit=150"
      : (mode === "agents"
        ? ((state.me && state.me.live_k8s) ? "/v1/live/audit?limit=150&role=agent" : `${scopeBase()}/events?role=agent`)
        : `${scopeBase()}/events?limit=100`);
    const data = await apiGet(url);
    const items = data.items || [];
    slot.textContent = "";
    const qIn = el("input", { type: "search", placeholder: "Filter actor, action, resource…", style: "max-width:240px" });
    const actCategories = Array.from(new Set(items.map((e) => String(e.action || "").split(".").slice(0, 2).join(".")).filter(Boolean))).sort();
    const catSel = el("select", { style: "max-width:180px" },
      el("option", { value: "", text: `All actions (${actCategories.length})` }),
      ...actCategories.map((c) => el("option", { value: c, text: c })),
    );
    let resFilter = "all";
    const resPills = el("div", { class: "filter-pills" });
    const tblSlot = el("div");
    let visibleRows = items;
    const allowedCnt = items.filter((e) => String(e.result || "").toLowerCase() === "allowed").length;
    const deniedCnt = items.filter((e) => String(e.result || "").toLowerCase() !== "allowed").length;
    const uniqActors = new Set(items.map((e) => e.actor).filter(Boolean)).size;

    function openAuditDetailModal(ev) {
      const pre = el("pre", { class: "code-box", style: "max-height:55vh;overflow:auto;font-size:11.5px", text: JSON.stringify(ev, null, 2) });
      openModal(`Audit Event — ${ev.action || "event"}`, el("div", null,
        el("div", { class: "card-sub", style: "margin-bottom:8px", text: `${formatDate(ev.timestamp)} · Actor: ${ev.actor} (${ev.role}) · Result: ${ev.result}` }),
        pre,
      ), [
        el("button", { class: "btn btn-sm", type: "button", text: "Copy JSON", onclick: () => copyText(JSON.stringify(ev, null, 2)) }),
        el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
      ]);
    }

    function paintAudit() {
      const q = qIn.value.trim().toLowerCase();
      const cf = catSel.value;
      visibleRows = items.filter((e) => {
        if (resFilter === "allowed" && String(e.result || "").toLowerCase() !== "allowed") return false;
        if (resFilter === "denied" && String(e.result || "").toLowerCase() === "allowed") return false;
        if (cf && !String(e.action || "").startsWith(cf)) return false;
        if (q && !`${e.actor} ${e.role} ${e.action} ${e.org_id || ""} ${e.project_id || ""} ${e.resource_id || ""} ${e.reason || ""}`.toLowerCase().includes(q)) return false;
        return true;
      });
      resPills.textContent = "";
      for (const [fid, flbl] of [["all", `All (${items.length})`], ["allowed", `Allowed (${allowedCnt})`], ["denied", `Denied (${deniedCnt})`]]) {
        resPills.appendChild(el("button", {
          class: `filter-pill${resFilter === fid ? " active" : ""}`,
          type: "button",
          text: flbl,
          onclick: () => { resFilter = fid; paintAudit(); },
        }));
      }
      tblSlot.textContent = "";
      if (!visibleRows.length) {
        tblSlot.appendChild(el("div", { class: "empty-state", text: mode === "agents" ? "No AI agent actions recorded yet." : "No matching audit events." }));
        return;
      }
      tblSlot.appendChild(buildTable(["Timestamp", "Actor", "Role", "Action", "Scope / Resource", "Result", "Reason", "Detail"],
        visibleRows.map((e) => [
          formatDate(e.timestamp),
          el("strong", { text: e.actor }),
          cellPill(e.role),
          cellMono(e.action),
          el("span", { class: "mono", text: e.resource_id || `${e.org_id || ""}/${e.project_id || ""}` || "—" }),
          statusPill(e.result),
          e.reason || "—",
          el("button", { class: "btn btn-sm", type: "button", text: "JSON", onclick: () => openAuditDetailModal(e) }),
        ])));
    }
    qIn.addEventListener("input", paintAudit);
    catSel.addEventListener("change", paintAudit);
    paintAudit();
    slot.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h3", { class: "card-title", text: `Append-Only Audit Log (${items.length} events · scope: ${data.scope || mode})` }),
        el("div", { class: "card-sub", text: "Every live K8s mutation, audited pod exec, Vault DB credential grant, IAM change, and MCP agent call is immutably recorded." }),
      ),
      el("div", { class: "page-actions" },
        el("button", { class: "btn btn-sm", type: "button", text: "Export JSON", onclick: () => downloadFile(`swirl-audit-${mode}.json`, JSON.stringify(visibleRows, null, 2), "application/json") }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Export CSV",
          onclick: () => downloadCsv(`swirl-audit-${mode}.csv`, ["Timestamp", "Actor", "Role", "Action", "Resource", "Result", "Reason"], visibleRows.map((e) => [e.timestamp, e.actor, e.role, e.action, e.resource_id || `${e.org_id || ""}/${e.project_id || ""}`, e.result, e.reason || ""])),
        }),
      ),
    ));
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Events Loaded", String(items.length), `Scope: ${data.scope || mode}`),
      kpiCard("Allowed", String(allowedCnt), `${items.length ? Math.round((allowedCnt / items.length) * 100) : 100}% authorized`),
      kpiCard("Denied / Refused", String(deniedCnt), "RBAC & safety guardrails"),
      kpiCard("Distinct Actors", String(uniqActors), `${actCategories.length} action categories`),
    ));
    slot.appendChild(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px" }, resPills, catSel, qIn));
    slot.appendChild(tblSlot);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderTransparency(container) {
  container.appendChild(pageHeader(t("navTransparency"), t("transparencyDesc"), "transparency", []));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [doc, maint, liveAud] = await Promise.all([
      apiGet(`/orgs/${encodeURIComponent(state.org)}/transparency-log`),
      apiGet("/v1/live/host/maintenance").catch(() => ({ available: false, backups: {} })),
      apiGet("/v1/live/audit?limit=100").catch(() => ({ items: [] })),
    ]);
    const entries = doc.entries || [];
    const bk = (maint && maint.backups) || {};
    const liveOps = (liveAud && liveAud.items) || [];
    slot.textContent = "";
    if (maint && maint.available) {
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Daily Audit Log Seal", bk.auditSealAgeHours != null ? `${bk.auditSealAgeHours}h ago` : "—", bk.auditSealDayDocuments != null ? `${bk.auditSealDayDocuments} sealed docs` : "SHA-256 hash chain"),
        kpiCard("Weekly Evidence Pack", bk.evidencePackAgeDays != null ? `${bk.evidencePackAgeDays}d ago` : "—", formatDate(bk.evidencePackLastSuccessAt)),
        kpiCard("Live Audited Actions", String(liveOps.length), "Recorded in SQLite ledger"),
        kpiCard("Org Hash Chain", doc.chain_valid !== false ? "VERIFIED" : "BROKEN", `${entries.length} org entries`),
      ));
    }
    if (liveOps.length) {
      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Platform Operator Action Ledger (${liveOps.length} recent)` }),
            el("div", { class: "card-sub", text: "Immutable record of every authenticated live cluster, GitOps, Vault, IAM, and ConfigMap action." }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-transparency-live-actions.csv", ["Timestamp", "Actor", "Role", "Action", "Resource", "Result", "Reason"], liveOps.map((a) => [a.timestamp, a.actor, a.role, a.action, a.resource_id, a.result, a.reason])),
          }),
        ),
        buildTable(["Timestamp", "Actor", "Role", "Action", "Target", "Result", "Detail"], liveOps.slice(0, 35).map((a) => [
          formatDate(a.timestamp),
          cellMono(a.actor || "—"),
          el("span", { class: "pill pill-muted", text: a.role || "—" }),
          cellMono(a.action || "—"),
          cellMono(a.resource_id || "—"),
          el("span", { class: `pill ${a.result === "allowed" ? "pill-ok" : "pill-err"}`, text: a.result || "—" }),
          a.reason || "—",
        ])),
      ));
    }
    const orgCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: `Organization Cryptographic Transparency Log (${state.org})` }),
      ),
      el("div", { class: "callout ok", text: `Hash-chain status: ${doc.chain_valid !== false ? "VERIFIED" : "BROKEN"} · Entries: ${entries.length} · Org: ${state.org}` }),
    );
    if (!entries.length) {
      orgCard.appendChild(el("div", { class: "card-sub", style: "margin-top:8px", text: "Zero break-glass organization interventions recorded on this tenant." }));
    } else {
      orgCard.appendChild(buildTable(["Seq", "Timestamp", "Operator", "Action", "Target", "Ticket / Reason", "Hash"],
        entries.map((e) => [e.seq, e.timestamp, e.operator, e.action, e.target_resource, e.reason_or_ticket, cellMono(String(e.entry_hash || "").slice(0, 14))])));
    }
    slot.appendChild(orgCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

function renderRegions(container) {
  container.appendChild(pageHeader(t("navRegions"), t("regionsDesc"), "overview", []));
  const liveRegSlot = el("div");
  container.appendChild(liveRegSlot);
  Promise.all([
    apiGet("/v1/live/cluster/summary").catch(() => ({ available: false, nodes: [] })),
    apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, finopsComparison: {} })),
    apiGet("/v1/live/capacity").catch(() => ({ available: false, totals: {} })),
  ]).then(([sum, post, cap]) => {
    if (!sum || !sum.available || !(sum.nodes || []).length) return;
    const fc = (post && post.finopsComparison) || {};
    const ct = (cap && cap.totals) || {};
    liveRegSlot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Live Sovereign Bare-Metal Cluster Footprint (${sum.nodes.length} Active Node${sum.nodes.length === 1 ? "" : "s"})` }),
          el("div", { class: "card-sub", text: `Nodes: ${sum.nodes.map((n) => `${n.name} (${n.kubeletVersion})`).join(", ")} · EU Jurisdiction · Zero US-cloud control-plane dependency.` }),
        ),
        el("span", { class: "pill pill-ok", text: `Headroom: ${ct.headroomStatus || "healthy"}` }),
      ),
      el("div", { class: "kpi-grid" },
        kpiCard("Active Compute", `${ct.requestedCpuCores ?? "—"} / ${ct.allocatableCpuCores ?? "—"} CPU`, `${ct.requestedMemoryGiB ?? "—"} / ${ct.allocatableMemoryGiB ?? "—"} GiB RAM`),
        kpiCard("Grid Carbon Intensity", fc.gridCarbonGco2PerKwh != null ? `${Math.round(fc.gridCarbonGco2PerKwh)} gCO2/kWh` : "—", fc.gridCarbonSource || "EU low-carbon grid"),
        kpiCard("AWS eu-west-3 Equiv.", fc.awsEuWest3CapacityEur != null ? `${fc.awsEuWest3CapacityEur} EUR/mo` : "—", fc.awsEuWest3AllocatedEur != null ? `Allocated equiv: ${fc.awsEuWest3AllocatedEur} EUR/mo` : "Hyperscaler benchmark"),
        kpiCard("Active Pods", `${ct.activePods ?? "—"} / ${ct.allocatablePods ?? "—"}`, `${ct.podUsagePct ?? "—"}% of cluster slots`),
      ),
    ));
  }).catch(() => {});
  const grid = el("div", { class: "grid-3" }, Object.entries(state.regions).map(([rid, r]) =>
    el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: rid }),
        el("span", { class: `pill ${r.secnumcloud_qualified ? "pill-ok" : "pill-info"}`, text: r.secnumcloud_qualified ? "SecNumCloud Partner" : "EU Sovereign" }),
      ),
      el("div", { style: "font-weight:600;margin-bottom:4px", text: `${r.name} (${r.country})` }),
      el("div", { class: "card-sub", text: `Zones: ${(r.zones || ["a"]).join(", ")} · Jurisdiction: European Union` }),
    )
  ));
  container.appendChild(grid);
}

function renderRecycleBin(container) {
  container.appendChild(pageHeader(t("navRecycle"), t("recycleDesc"), "resources", []));
  const card = el("div", { class: "card" });
  if (!state.deletedResources.length) {
    card.appendChild(el("div", { class: "empty-state", text: "Recycle Bin is empty. Soft-deleted resources appear here for 7 days before permanent purge." }));
  } else {
    card.appendChild(buildTable(["Name", "ID", "Kind", "Size", "Deleted At", "Purge After", "Action"],
      state.deletedResources.map((r) => [
        el("strong", { text: r.name }),
        cellMono(r.id),
        r.kind,
        r.size,
        r.deleted_at,
        r.purge_after,
        el("button", {
          class: "btn btn-sm btn-ok",
          type: "button",
          text: t("restore"),
          onclick: async () => {
            try {
              await apiRequest("POST", `${scopeBase()}/resources/${encodeURIComponent(r.id)}/restore`, {});
              await apiRequest("POST", `${scopeBase()}/reconcile`, {});
              toast(`Restored ${r.name} from Recycle Bin`, "ok");
              await refreshCoreData();
              renderView();
            } catch (e) { toast(e.message, "err"); }
          },
        }),
      ]),
    ));
  }
  container.appendChild(card);
}

function docHeadingSlug(text) {
  return String(text || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function resolveDocTarget(href, currentSection) {
  const raw = String(href || "").trim();
  if (!raw) return null;
  if (raw.startsWith("https://")) return { kind: "external", url: raw };
  if (raw.startsWith("#")) return { kind: "anchor", anchor: docHeadingSlug(raw.slice(1)) };
  const hashIdx = raw.indexOf("#");
  const pathPart = hashIdx >= 0 ? raw.slice(0, hashIdx) : raw;
  const anchor = hashIdx >= 0 ? docHeadingSlug(raw.slice(hashIdx + 1)) : "";
  if (!pathPart.endsWith(".md")) return null;
  const clean = pathPart.replace(/^\.\//, "");
  let targetId = "";
  if (clean.startsWith("../")) {
    targetId = clean.slice(3).replace(/\.md$/, "");
  } else if (clean.includes("/")) {
    targetId = clean.replace(/\.md$/, "");
  } else if (currentSection) {
    targetId = `${currentSection}/${clean.replace(/\.md$/, "")}`;
  } else {
    targetId = clean.replace(/\.md$/, "");
  }
  return { kind: "internal", articleId: targetId, anchor };
}

function renderInlineMarkdown(text, currentSection = "", allowLinks = true) {
  const frag = document.createDocumentFragment();
  const re = allowLinks
    ? /(`[^`]+`|\[[^\]]+\]\([^)\s]+\)|\*\*[^*]+\*\*)/g
    : /(`[^`]+`|\*\*[^*]+\*\*)/g;
  const parts = String(text || "").split(re);
  parts.forEach((p) => {
    if (!p) return;
    if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
      frag.appendChild(el("code", { class: "inline-code", text: p.slice(1, -1) }));
      return;
    }
    if (p.startsWith("**") && p.endsWith("**") && p.length > 4) {
      const strong = el("strong");
      strong.appendChild(renderInlineMarkdown(p.slice(2, -2), currentSection, false));
      frag.appendChild(strong);
      return;
    }
    if (allowLinks && p.startsWith("[") && p.includes("](") && p.endsWith(")")) {
      const mid = p.indexOf("](");
      const label = p.slice(1, mid);
      const href = p.slice(mid + 2, -1);
      const resolved = resolveDocTarget(href, currentSection);
      if (resolved && resolved.kind === "external") {
        const a = el("a", { class: "doc-link", href: resolved.url, target: "_blank", rel: "noopener noreferrer" });
        a.appendChild(renderInlineMarkdown(label, currentSection, false));
        frag.appendChild(a);
        return;
      }
      if (resolved && resolved.kind === "anchor") {
        const a = el("a", {
          class: "doc-link",
          href: `#doc-h-${resolved.anchor}`,
          onclick: (ev) => {
            ev.preventDefault();
            const node = document.getElementById(`doc-h-${resolved.anchor}`);
            if (node && typeof node.scrollIntoView === "function") node.scrollIntoView({ behavior: "smooth", block: "start" });
          },
        });
        a.appendChild(renderInlineMarkdown(label, currentSection, false));
        frag.appendChild(a);
        return;
      }
      if (resolved && resolved.kind === "internal") {
        const a = el("a", {
          class: "doc-link",
          href: `#doc:${resolved.articleId}${resolved.anchor ? "#" + resolved.anchor : ""}`,
          onclick: (ev) => {
            ev.preventDefault();
            openDocArticle(resolved.articleId, resolved.anchor);
          },
        });
        a.appendChild(renderInlineMarkdown(label, currentSection, false));
        frag.appendChild(a);
        return;
      }
      frag.appendChild(renderInlineMarkdown(label, currentSection, false));
      return;
    }
    frag.appendChild(document.createTextNode(p));
  });
  return frag;
}

function renderSafeMarkdown(md, currentSection = "") {
  const wrap = el("div", { class: "docs-article" });
  const lines = String(md || "").split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const lang = line.slice(3).trim() || "snippet";
      const buf = [];
      i += 1;
      while (i < lines.length && !lines[i].startsWith("```")) {
        buf.push(lines[i]);
        i += 1;
      }
      const codeTxt = buf.join("\n");
      wrap.appendChild(el("div", { class: "code-header" },
        el("span", { class: "mono", style: "color:var(--muted)", text: lang }),
        el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(codeTxt) }),
      ));
      wrap.appendChild(el("pre", { class: "code-box", text: codeTxt }));
      i += 1;
      continue;
    }
    if (line.trim() === "---") {
      wrap.appendChild(el("hr", { class: "doc-hr" }));
      i += 1;
      continue;
    }
    if (line.startsWith("#### ")) {
      const heading = line.slice(5).trim();
      wrap.appendChild(el("h4", { id: "doc-h-" + docHeadingSlug(heading), text: heading }));
      i += 1;
      continue;
    }
    if (line.startsWith("### ")) {
      const heading = line.slice(4).trim();
      wrap.appendChild(el("h3", { id: "doc-h-" + docHeadingSlug(heading), text: heading }));
      i += 1;
      continue;
    }
    if (line.startsWith("## ")) {
      const heading = line.slice(3).trim();
      wrap.appendChild(el("h2", { id: "doc-h-" + docHeadingSlug(heading), text: heading }));
      i += 1;
      continue;
    }
    if (line.startsWith("> ")) {
      const qLines = [];
      while (i < lines.length && lines[i].startsWith("> ")) {
        qLines.push(lines[i].slice(2));
        i += 1;
      }
      const bq = el("blockquote", { class: "doc-quote" });
      bq.appendChild(renderInlineMarkdown(qLines.join(" "), currentSection));
      wrap.appendChild(bq);
      continue;
    }
    const imgMatch = line.trim().match(/^<img\s+[^>]*alt="([^"]+)"[^>]*\/?>$/i);
    if (imgMatch) {
      wrap.appendChild(el("div", { class: "doc-diagram-note" },
        cellPill("Diagram"),
        el("span", { text: imgMatch[1] }),
      ));
      i += 1;
      continue;
    }
    if (line.startsWith("| ") && i + 1 < lines.length && lines[i + 1].startsWith("| ---")) {
      const headers = line.split("|").slice(1, -1).map((s) => s.trim());
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) {
        rows.push(lines[i].split("|").slice(1, -1).map((s) => renderInlineMarkdown(s.trim(), currentSection)));
        i += 1;
      }
      wrap.appendChild(buildTable(headers, rows));
      continue;
    }
    if (line.startsWith("- ") || line.startsWith("* ")) {
      const ul = el("ul");
      while (i < lines.length && (lines[i].startsWith("- ") || lines[i].startsWith("* "))) {
        ul.appendChild(el("li", null, renderInlineMarkdown(lines[i].slice(2), currentSection)));
        i += 1;
      }
      wrap.appendChild(ul);
      continue;
    }
    if (/^\d+\.\s+/.test(line)) {
      const ol = el("ol");
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
        ol.appendChild(el("li", null, renderInlineMarkdown(lines[i].replace(/^\d+\.\s+/, ""), currentSection)));
        i += 1;
      }
      wrap.appendChild(ol);
      continue;
    }
    if (line.trim()) {
      const p = el("p");
      p.appendChild(renderInlineMarkdown(line, currentSection));
      wrap.appendChild(p);
    }
    i += 1;
  }
  return wrap;
}

async function openDocArticle(articleId, anchor = "") {
  state.docsActiveId = articleId;
  state.view = "docs";
  try {
    const res = await apiGet(`/docs/${articleId}`);
    state.docsActiveArticle = res.article;
  } catch (e) {
    state.docsActiveArticle = { title: "Error", description: e.message, body: "" };
  }
  renderView();
  if (anchor && typeof requestAnimationFrame === "function") {
    requestAnimationFrame(() => {
      const node = document.getElementById(`doc-h-${anchor}`);
      if (node && typeof node.scrollIntoView === "function") node.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }
}

async function renderDocs(container) {
  container.appendChild(pageHeader(t("navDocs"), t("docsDesc"), "overview", []));
  if (!state.docsArticles.length && !state.docsQuery && !state.docsSection) {
    const d = await apiGet("/docs").catch(() => ({ sections: [], articles: [] }));
    state.docsSections = d.sections || [];
    state.docsArticles = d.articles || [];
  }

  const totalArticles = state.docsSections.reduce((acc, s) => acc + Number(s.count || 0), 0) || state.docsArticles.length;
  const listTitleEl = el("div", { class: "card-title", style: "margin-bottom:10px", text: `Articles (${state.docsArticles.length})` });
  const listBodyEl = el("div", { class: "docs-list" });
  const populateDocsList = () => {
    listTitleEl.textContent = `Articles (${state.docsArticles.length})`;
    listBodyEl.textContent = "";
    if (!state.docsArticles.length) {
      listBodyEl.appendChild(el("div", { class: "empty-state", text: "No help articles match your filter." }));
      return;
    }
    state.docsArticles.forEach((a) => {
      listBodyEl.appendChild(el("button", {
        class: `nav-item${state.docsActiveId === a.id ? " active" : ""}`,
        type: "button",
        onclick: () => openDocArticle(a.id),
      }, el("div", null,
        el("div", { style: "font-weight:600", text: a.title }),
        el("div", { class: "mono", style: "font-size:11px;color:var(--muted)", text: a.section }),
      )));
    });
  };
  populateDocsList();

  let docsSearchSeq = 0;
  const searchIn = el("input", { class: "search-input", type: "search", value: state.docsQuery, placeholder: `Search all ${totalArticles} help pages...` });
  searchIn.addEventListener("input", async () => {
    const seq = ++docsSearchSeq;
    state.docsQuery = searchIn.value;
    const q = state.docsQuery.trim();
    const res = await apiGet(`/docs?q=${encodeURIComponent(q)}&section=${encodeURIComponent(state.docsSection)}`).catch(() => ({ articles: [] }));
    if (seq !== docsSearchSeq) return;
    state.docsArticles = res.articles || [];
    populateDocsList();
  });

  const secPills = el("div", { class: "filter-pills" },
    el("button", {
      class: `filter-pill${!state.docsSection ? " active" : ""}`,
      type: "button",
      text: "All Sections",
      onclick: async () => {
        state.docsSection = "";
        const res = await apiGet(`/docs?q=${encodeURIComponent(state.docsQuery)}`).catch(() => ({ articles: [] }));
        state.docsArticles = res.articles || [];
        renderView();
      },
    }),
    ...state.docsSections.map((s) => el("button", {
      class: `filter-pill${state.docsSection === s.id ? " active" : ""}`,
      type: "button",
      text: `${s.title} (${s.count})`,
      onclick: async () => {
        state.docsSection = s.id;
        const res = await apiGet(`/docs?q=${encodeURIComponent(state.docsQuery)}&section=${encodeURIComponent(s.id)}`).catch(() => ({ articles: [] }));
        state.docsArticles = res.articles || [];
        renderView();
      },
    })),
  );
  container.appendChild(el("div", { class: "toolbar" }, secPills, searchIn));

  const listCard = el("div", { class: "card" }, listTitleEl, listBodyEl);

  const readerCard = el("div", { class: "card" });
  if (!state.docsActiveArticle && state.docsArticles.length) {
    openDocArticle(state.docsArticles[0].id);
    return;
  }
  if (state.docsActiveArticle) {
    const art = state.docsActiveArticle;
    const headings = String(art.body || "").split("\n").filter((l) => l.startsWith("## ")).map((l) => l.slice(3).trim());
    readerCard.appendChild(el("div", { class: "card-header" },
      el("div", null,
        el("h2", { style: "margin:0;font-size:20px", text: art.title }),
        el("div", { class: "card-sub", text: art.description || "" }),
      ),
      el("div", { class: "page-actions" },
        art.updated ? el("span", { class: "pill pill-info", text: `Updated ${art.updated}` }) : null,
        el("button", { class: "btn btn-sm", type: "button", text: "Copy Markdown", onclick: () => copyText(`# ${art.title}\n\n${art.body || ""}`, "Article Markdown") }),
      ),
    ));
    if (headings.length > 1) {
      readerCard.appendChild(el("div", { class: "filter-pills", style: "margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--border)" },
        el("span", { class: "card-sub", style: "margin-right:4px;align-self:center", text: "On this page:" }),
        ...headings.map((h) => el("button", {
          class: "filter-pill",
          type: "button",
          text: h,
          onclick: () => {
            const slug = "doc-h-" + docHeadingSlug(h);
            const node = document.getElementById(slug);
            if (node && typeof node.scrollIntoView === "function") node.scrollIntoView({ behavior: "smooth", block: "start" });
          },
        })),
      ));
    }
    readerCard.appendChild(renderSafeMarkdown(art.body, art.section || ""));
  } else {
    readerCard.appendChild(el("div", { class: "empty-state", text: "Select an article from the left to read." }));
  }

  container.appendChild(el("div", { class: "docs-layout" }, listCard, readerCard));
}

async function renderAppsMarketplace(container) {
  container.appendChild(pageHeader(t("navApps"), t("appsDesc"), "resources", []));

  // Extensible SwirlCatalogPackage Registry & Project Installs (Cozystack cozypkg parity)
  const pkgSlot = el("div", { class: "card", style: "margin-bottom:14px" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Extensible Service Packages (SwirlCatalogPackage)" }),
      cellPill("Digest-Pinned · SPDX Validated", "ok"),
    ),
  );
  const pkgBody = el("div", { class: "card-sub", text: "Loading catalog packages & project releases…" });
  pkgSlot.appendChild(pkgBody);
  container.appendChild(pkgSlot);
  async function loadCatalogPackages() {
    try {
      const [pkgsRes, instRes] = await Promise.all([
        apiGet("/catalog/packages").catch(() => ({ items: [] })),
        apiGet(`${scopeBase()}/packages`).catch(() => ({ items: [] })),
      ]);
      const pkgs = pkgsRes.items || [];
      const installs = instRes.items || [];
      pkgBody.textContent = "";
      pkgBody.appendChild(el("div", { class: "page-actions", style: "margin-bottom:10px" },
        el("span", { class: "pill pill-info", text: `${pkgs.length} Registered Package(s)` }),
        el("span", { class: "pill pill-ok", text: `${installs.length} Installed in ${state.org}/${state.project}` }),
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "+ Register Package",
          onclick: () => {
            const slugIn = el("input", { type: "text", placeholder: "qdrant-vector" });
            const nameIn = el("input", { type: "text", placeholder: "Qdrant Vector Engine" });
            const verIn = el("input", { type: "text", value: "1.13.0" });
            const srcIn = el("input", { type: "text", placeholder: "oci://ghcr.io/qdrant/charts/qdrant" });
            const imgIn = el("input", { type: "text", placeholder: "docker.io/qdrant/qdrant:v1.13@sha256:<64-hex>" });
            const licIn = el("input", { type: "text", value: "Apache-2.0" });
            const pErr = el("div");
            openModal("Register SwirlCatalogPackage", el("div", null,
              pErr,
              el("div", { class: "form-row" },
                el("div", { class: "field" }, el("label", { text: "Slug" }), slugIn),
                el("div", { class: "field" }, el("label", { text: "Display Name" }), nameIn),
              ),
              el("div", { class: "form-row" },
                el("div", { class: "field" }, el("label", { text: "Version" }), verIn),
                el("div", { class: "field" }, el("label", { text: "SPDX Licence" }), licIn),
              ),
              el("div", { class: "field" }, el("label", { text: "Helm/OCI Source Reference" }), srcIn),
              el("div", { class: "field" }, el("label", { text: "Digest-Pinned Container Image (@sha256:...)" }), imgIn),
            ), [
              el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
              el("button", {
                class: "btn btn-primary",
                type: "button",
                text: "Register",
                onclick: async () => {
                  pErr.textContent = "";
                  try {
                    await apiRequest("POST", "/catalog/packages", {
                      slug: slugIn.value.trim(),
                      displayName: nameIn.value.trim(),
                      version: verIn.value.trim(),
                      spdxLicence: licIn.value.trim(),
                      sourceType: "helm",
                      sourceRef: srcIn.value.trim(),
                      images: [imgIn.value.trim()],
                    });
                    closeModal();
                    toast(`Registered package ${slugIn.value.trim()}`, "ok");
                    await loadCatalogPackages();
                  } catch (err) { pErr.appendChild(renderActionableError(err)); }
                },
              }),
            ]);
          },
        }),
      ));
      if (pkgs.length) {
        pkgBody.appendChild(buildTable(["Package", "SPDX", "Version / Image", "Action"], pkgs.map((p) => [
          cellMono(p.slug, true),
          cellPill(p.spdx_licence || p.spdxLicence || "OSI", "ok"),
          el("span", { class: "mono", style: "font-size:11.5px", text: `${p.version || ""} · ${String((p.images && p.images[0]) || p.image || "").split("@")[0]}` }),
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Install",
            onclick: async () => {
              try {
                await apiRequest("POST", `${scopeBase()}/packages`, { slug: p.slug });
                toast(`Installed ${p.slug} into ${state.org}/${state.project}`, "ok");
                await loadCatalogPackages();
              } catch (err) { toast(String(err.message || err), "err"); }
            },
          }),
        ])));
      }
      if (installs.length) {
        pkgBody.appendChild(el("div", { style: "margin-top:10px" },
          buildTable(["Release", "Package", "Status", "Action"], installs.map((ins) => [
            cellMono(ins.release_name, true),
            cellMono(ins.package_slug || ins.slug || ""),
            statusPill(ins.status || "installed"),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Uninstall",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `${scopeBase()}/packages/${encodeURIComponent(ins.release_name)}`);
                  toast(`Uninstalled ${ins.release_name}`, "ok");
                  await loadCatalogPackages();
                } catch (err) { toast(String(err.message || err), "err"); }
              },
            }),
          ])),
        ));
      }
    } catch (_e) {
      pkgBody.textContent = "Catalog package API unavailable.";
    }
  }
  loadCatalogPackages();
  container.appendChild(el("div", { class: "card" },
    el("div", { class: "card-header" },
      el("h3", { class: "card-title", text: "Import Existing App (Docker Compose / Heroku Procfile / app.json -> swirl-app.yaml)" }),
      cellPill("Auto-Maps Add-Ons & Vault Secrets"),
    ),
    (() => {
      const wrap = el("div");
      const fmtSel = el("select", null,
        el("option", { value: "compose", text: "docker-compose.yml" }),
        el("option", { value: "procfile", text: "Heroku / Scalingo Procfile" }),
        el("option", { value: "app-json", text: "Heroku app.json" }),
      );
      const nameIn = el("input", { type: "text", value: "migrated-shop" });
      const srcIn = el("textarea", { rows: "5" });
      srcIn.value = "services:\n  web:\n    image: node:24\n    ports: ['3000:3000']\n    environment:\n      - DATABASE_URL=postgres://...\n      - STRIPE_API_KEY=...\n  db:\n    image: postgres:17\n  cache:\n    image: valkey/valkey:8\n";
      const out = el("div");
      wrap.appendChild(el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Source Format" }), fmtSel),
        el("div", { class: "field" }, el("label", { text: "Target App Name" }), nameIn),
      ));
      wrap.appendChild(el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Paste Source Manifest" }), srcIn));
      wrap.appendChild(el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Convert to swirl-app.yaml & Vault Secret Checklist",
        onclick: async () => {
          out.textContent = "";
          try {
            const r = await apiRequest("POST", "/apps/import", { format: fmtSel.value, name: nameIn.value.trim(), content: srcIn.value });
            out.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "page-actions", style: "margin-bottom:8px" },
                el("span", { class: "pill pill-ok", text: `Add-ons: ${(r.mapped_addons || []).join(", ") || "none"}` }),
                el("span", { class: "pill pill-warn", text: `Vault secrets: ${(r.vault_secret_keys || []).join(", ") || "none"}` }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy swirl-app.yaml", onclick: () => copyText(r.swirl_app_yaml, "swirl-app.yaml") }),
              ),
              el("pre", { class: "code-box", text: r.swirl_app_yaml }),
            ));
            toast("Converted manifest to swirl-app.yaml", "ok");
          } catch (e) { out.appendChild(renderActionableError(e)); }
        },
      }));
      wrap.appendChild(out);
      return wrap;
    })(),
  ));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [rtData, addonData, mktData, modData, modLive, depData, prvData] = await Promise.all([
      apiGet("/catalog/runtimes"),
      apiGet("/catalog/addons"),
      apiGet("/catalog/marketplace-apps").catch(() => ({ apps: [] })),
      apiGet("/catalog/modules").catch(() => ({ modules: [], summary: {} })),
      (state.me && state.me.live_k8s) ? apiGet("/v1/live/catalog/status").catch(() => ({ statuses: {} })) : Promise.resolve({ statuses: {} }),
      apiGet(`${scopeBase()}/deployments`).catch(() => ({ items: [] })),
      apiGet(`${scopeBase()}/previews`).catch(() => ({ items: [] })),
    ]);
    slot.textContent = "";
    const runtimes = rtData.runtimes || {};
    const rtKeys = Object.keys(runtimes);

    // Part 1: One-click <30-line swirl-app.yaml Contract Studio
    const appNameIn = el("input", { type: "text", value: "orders-api", placeholder: "my-service" });
    const repoIn = el("input", { type: "text", value: "https://gitlab.example.com/team/orders-api.git" });
    const rtSel = el("select", null, ...rtKeys.map((k) => el("option", { value: k, text: `${k} (${runtimes[k].buildpack || "buildpack"})` })));
    const verSel = el("select");
    const portIn = el("input", { type: "number", value: "8080" });
    const healthIn = el("input", { type: "text", value: "/healthz" });
    const addonChecks = {};
    ["postgres", "valkey", "s3", "keycloak-sso"].forEach((a) => {
      addonChecks[a] = el("input", { type: "checkbox", checked: a === "postgres" || a === "keycloak-sso" });
    });

    function syncRuntimeVersions() {
      const rt = runtimes[rtSel.value] || {};
      verSel.textContent = "";
      Object.entries(rt.versions || {}).forEach(([v, meta]) => {
        const opt = el("option", { value: v, text: `${v} (EOL ${meta.eolDate || "n/a"})` });
        if (v === String(rt.defaultVersion)) opt.selected = true;
        verSel.appendChild(opt);
      });
      if (rt.defaultPort) portIn.value = String(rt.defaultPort);
      if (rt.defaultHealthPath) healthIn.value = String(rt.defaultHealthPath);
    }
    rtSel.addEventListener("change", syncRuntimeVersions);
    syncRuntimeVersions();

    const previewSlot = el("div");
    const studioCard = el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "One-Click Application Contract Builder (swirl-app.yaml)" }),
          el("div", { class: "card-sub", text: "Zero-Dockerfile PaaS: pick one of the 9 supported runtimes with live EOL checks and generate your declarative contract + CI include." }),
        ),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Application Slug" }), appNameIn),
        el("div", { class: "field" }, el("label", { text: "Git Repository URL" }), repoIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Runtime" }), rtSel),
        el("div", { class: "field" }, el("label", { text: "Version (EOL checked)" }), verSel),
        el("div", { class: "field" }, el("label", { text: "HTTP Port" }), portIn),
        el("div", { class: "field" }, el("label", { text: "Health Path" }), healthIn),
      ),
      el("div", { class: "check-row", style: "margin-bottom:12px" },
        el("span", { style: "font-size:12px;font-weight:600;color:var(--text-soft)", text: "Attach Add-Ons:" }),
        ...Object.entries(addonChecks).map(([k, cb]) => el("label", { style: "display:inline-flex;align-items:center;gap:5px;font-size:13px;cursor:pointer" }, cb, k)),
      ),
      el("div", { class: "page-actions" },
        el("button", {
          class: "btn btn-primary",
          type: "button",
          text: "Generate swirl-app.yaml & CI Include",
          onclick: async () => {
            previewSlot.textContent = "";
            try {
              const selectedAddons = Object.entries(addonChecks).filter(([, cb]) => cb.checked).map(([k]) => k);
              const res = await apiRequest("POST", "/apps/preview-contract", {
                name: appNameIn.value.trim(),
                repository: repoIn.value.trim(),
                runtime: rtSel.value,
                version: verSel.value,
                port: Number(portIn.value),
                health_path: healthIn.value.trim(),
                addons: selectedAddons,
              });
              previewSlot.appendChild(el("div", { class: `callout ${res.eol_status === "eol" ? "err" : "ok"}`, style: "margin-top:12px" },
                el("div", { class: "callout-title", text: res.eol_status === "eol" ? `EOL Runtime Blocked (${res.runtime}:${res.version} expired ${res.eol_date})` : `Supported Runtime (${res.runtime}:${res.version} — EOL ${res.eol_date || "rolling"})` }),
              ));
              if (state.me && state.me.live_gitlab) {
                const glProjSel = el("select", { style: "max-width:300px" }, el("option", { value: "", text: "Loading GitLab projects…" }));
                apiGet("/v1/live/gitlab/projects").then((gp) => {
                  glProjSel.textContent = "";
                  (gp.projects || []).forEach((p) => glProjSel.appendChild(el("option", { value: String(p.id), text: p.pathWithNamespace })));
                }).catch(() => {});
                previewSlot.appendChild(el("div", { class: "toolbar", style: "margin:10px 0;padding:10px;border:1px solid var(--border);border-radius:10px" },
                  el("div", null, el("strong", { text: "Live GitLab Onboarding MR" }), el("div", { class: "card-sub", text: "Creates a console/onboard-* branch and opens a real Merge Request with swirl-app.yaml & .gitlab-ci.yml." })),
                  el("div", { class: "check-row" },
                    glProjSel,
                    el("button", {
                      class: "btn btn-sm btn-primary",
                      type: "button",
                      text: "Open GitLab MR",
                      onclick: async () => {
                        try {
                          const mr = await apiRequest("POST", "/v1/live/gitlab/onboard-mr", {
                            project: glProjSel.value,
                            app_name: appNameIn.value.trim(),
                            swirl_app_yaml: res.swirl_app_yaml,
                            gitlab_ci_yaml: res.gitlab_ci_yaml,
                          });
                          toast(`Opened GitLab MR !${mr.iid} (${mr.sourceBranch})`, "ok");
                          openModal(`GitLab Onboarding MR !${mr.iid} Opened`, el("div", null,
                            el("div", { class: "callout ok", text: `Branch ${mr.sourceBranch} committed (${mr.commitSha}) -> targeting ${mr.targetBranch}.` }),
                            el("pre", { class: "code-box", text: mr.webUrl }),
                          ), [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy MR URL", onclick: () => copyText(mr.webUrl, "MR URL") }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }),
                  ),
                ));
              }
              previewSlot.appendChild(el("div", { class: "grid-2" },
                el("div", null,
                  el("div", { class: "code-header" }, el("strong", { text: "swirl-app.yaml" }), el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(res.swirl_app_yaml) })),
                  el("pre", { class: "code-box", text: res.swirl_app_yaml }),
                ),
                el("div", null,
                  el("div", { class: "code-header" }, el("strong", { text: ".gitlab-ci.yml" }), el("button", { class: "btn btn-sm", type: "button", text: t("copy"), onclick: () => copyText(res.gitlab_ci_yaml) })),
                  el("pre", { class: "code-box", text: res.gitlab_ci_yaml }),
                ),
              ));
            } catch (e) { previewSlot.appendChild(renderActionableError(e)); }
          },
        }),
      ),
      previewSlot,
    );
    slot.appendChild(studioCard);

    // Part 2: 1-Click Sovereign Application & Module Marketplace
    const mktApps = mktData.apps || [];
    const mktSearchIn = el("input", { type: "search", placeholder: "Filter marketplace apps (Grist, Nextcloud, Odoo, n8n, Vaultwarden...)", style: "max-width:340px" });
    const mktGridSlot = el("div");
    function paintMarketplaceGrid() {
      mktGridSlot.textContent = "";
      const q = mktSearchIn.value.trim().toLowerCase();
      const visible = mktApps.filter((a) => !q || `${a.name} ${a.category} ${a.licence} ${a.desc}`.toLowerCase().includes(q));
      mktGridSlot.appendChild(el("div", { class: "grid-3" }, visible.map((a) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: a.name }),
            cellPill(a.licence, "ok"),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:6px" },
            cellPill(a.category),
            el("span", { class: "pill pill-muted", text: `${a.memoryMiB} MiB RAM` }),
            cellPill(a.sso, "ok"),
          ),
          el("div", { class: "choice-desc", text: a.desc }),
          el("div", { class: "choice-desc", style: "margin-top:4px", text: `Add-ons: ${(a.addons || []).join(", ")} · Backup: ${a.backup}` }),
          el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            style: "margin-top:10px",
            text: `1-Click Signed Install Plan`,
            onclick: async () => {
              try {
                const plan = await apiRequest("POST", `${scopeBase()}/marketplace/install-plan`, {
                  app_id: a.id,
                  release_name: `${a.id}-${state.project}`.slice(0, 48),
                });
                openModal(`Signed Marketplace Install — ${a.name}`, el("div", null,
                  el("div", { class: "page-actions", style: "margin-bottom:10px" },
                    el("span", { class: "pill pill-ok", text: `Namespace: ${plan.namespace}` }),
                    el("span", { class: "pill pill-info", text: `${plan.resources.length} PSS-restricted resources` }),
                  ),
                  el("div", { class: "callout info", style: "margin-bottom:10px" },
                    el("div", { class: "callout-title", text: "Snapshot-First Upgrade & Clean Removal Guarantee" }),
                    el("div", { text: `${plan.upgrade_policy} ${plan.uninstall_policy}` }),
                  ),
                  renderCodeBox(plan.yaml, "yaml"),
                ), [
                  el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Install YAML", onclick: () => copyText(plan.yaml, `${a.name} install YAML`) }),
                  el("button", { class: "btn btn-sm", type: "button", text: "Download YAML", onclick: () => downloadFile(`${plan.release_name}-install.yaml`, plan.yaml, "text/yaml") }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        )
      )));
    }
    mktSearchIn.addEventListener("input", paintMarketplaceGrid);
    paintMarketplaceGrid();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `One-Click Sovereign Application & Module Marketplace (${mktApps.length})` }),
          el("div", { class: "card-sub", text: "Digest-pinned PSS-restricted apps with automatic Keycloak SSO ExternalSecret, managed DB/S3 claims, and snapshot-first upgrades." }),
        ),
        mktSearchIn,
      ),
      mktGridSlot,
    ));

    // Part 2b: Unified Platform Capability Catalog (All Opt-In Helm Modules + Dependency & Safe-Uninstall Planner)
    const platMods = modData.modules || [];
    const modCategories = Array.from(new Set(platMods.map((m) => m.category))).sort();
    const modCatSel = el("select", { style: "max-width:170px" },
      el("option", { value: "", text: `All Categories (${platMods.length})` }),
      ...modCategories.map((c) => el("option", { value: c, text: c })),
    );
    const modSearchIn = el("input", { type: "search", placeholder: "Filter modules, SPDX, toggle…", style: "max-width:240px" });
    const modGridSlot = el("div");
    function paintPlatformModules() {
      modGridSlot.textContent = "";
      const cat = modCatSel.value;
      const q = modSearchIn.value.trim().toLowerCase();
      const filtered = platMods.filter((m) =>
        (!cat || m.category === cat) &&
        (!q || `${m.slug} ${m.name} ${m.category} ${m.spdxLicence} ${m.valuesToggle || ""}`.toLowerCase().includes(q)),
      );
      if (!filtered.length) {
        modGridSlot.appendChild(el("div", { class: "card-sub", text: "No platform modules match your filter." }));
        return;
      }
      modGridSlot.appendChild(el("div", { class: "grid-3" }, filtered.map((m) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: m.name }),
            cellPill(m.spdxLicence || "OSS"),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:6px" },
            (() => {
              const st = (modLive && modLive.statuses && modLive.statuses[m.slug]) || null;
              if (st && st.installed) {
                return el("span", { class: `pill ${st.healthy ? "pill-ok" : "pill-warn"}`, text: st.healthy ? "LIVE ON CLUSTER" : "DEPLOYED (DEGRADED)" });
              }
              return el("span", { class: `pill ${m.valuesToggle ? "pill-info" : "pill-muted"}`, text: m.valuesToggle ? "Opt-In Helm" : "Core" });
            })(),
            el("span", { class: "pill pill-muted", text: `${m.category} · ns:${m.namespace}` }),
          ),
          el("div", { class: "choice-desc", text: `Sizing: ${m.minRamMib} MiB RAM · ${m.minCpuMillicores}m CPU · ${m.storageGib} GiB` }),
          el("div", { class: "choice-desc", style: "margin-top:3px", text: `Deps: ${(m.dependencies || []).join(", ") || "none"} · Toggle: ${m.valuesToggle || "built-in"}` }),
          el("div", { class: "page-actions", style: "margin-top:10px" },
            el("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Plan Install",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/catalog/modules/plan-install", {
                    module: m.slug,
                    installed: ["postgresql"],
                    available_ram_mib: 8192,
                  });
                  const p = res.plan;
                  const modalBtns = [
                    el("button", { class: "btn btn-sm", type: "button", text: "Copy Helm Command", onclick: () => copyText(p.helmCommand, `${m.slug} Helm command`) }),
                  ];
                  if (state.me && state.me.live_gitlab && m.valuesToggle) {
                    modalBtns.push(el("button", {
                      class: "btn btn-sm btn-primary",
                      type: "button",
                      text: "Open Live GitOps MR",
                      onclick: async () => {
                        try {
                          const mr = await apiRequest("POST", "/v1/live/gitlab/module-mr", {
                            module: m.slug,
                            values_toggle: m.valuesToggle,
                            enabled: true,
                          });
                          closeModal();
                          toast(`Opened GitLab MR !${mr.iid} to enable ${m.slug}`, "ok");
                          openModal(`GitOps MR !${mr.iid} — Enable ${m.name}`, el("div", null,
                            el("div", { class: "callout ok", text: `Updated k8s/values.yaml on branch ${mr.sourceBranch} (${mr.commitSha}). Merge to reconcile via Argo CD.` }),
                            el("pre", { class: "code-box", text: mr.webUrl }),
                          ), [
                            el("button", { class: "btn btn-sm", type: "button", text: "Copy MR URL", onclick: () => copyText(mr.webUrl, "GitOps MR URL") }),
                            el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                          ]);
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }));
                  }
                  modalBtns.push(el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }));
                  openModal(`Platform Module Install Plan — ${m.name}`, el("div", null,
                    el("div", { class: "page-actions", style: "margin-bottom:10px" },
                      el("span", { class: "pill pill-ok", text: `Order: ${(p.installOrder || []).join(" → ") || "already installed"}` }),
                      el("span", { class: "pill pill-info", text: `+${p.addedResources.ramMib} MiB RAM · +${p.addedResources.cpuMillicores}m CPU · +${p.addedResources.storageGib} GiB` }),
                    ),
                    renderCodeBox(p.helmCommand || "# Core module already enabled", "bash"),
                  ), modalBtns);
                } catch (e) { toast(e.message, "err"); }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Plan Uninstall",
              onclick: () => {
                const retSel = el("select", null,
                  el("option", { value: "snapshot-then-purge", text: "snapshot-then-purge (Recommended)" }),
                  el("option", { value: "retain-pvc", text: "retain-pvc (Keep data volumes)" }),
                  el("option", { value: "purge-immediately", text: "purge-immediately (Type slug to confirm)" }),
                );
                const confIn = el("input", { type: "text", placeholder: `Confirm ${m.slug} for purge-immediately` });
                const outSlot = el("div", { style: "margin-top:10px" });
                openModal(`Safe Module Uninstall — ${m.name}`, el("div", null,
                  el("div", { class: "field" }, el("label", { text: "Data Retention Policy" }), retSel),
                  el("div", { class: "field" }, el("label", { text: "Confirmation Slug (purge-immediately only)" }), confIn),
                  outSlot,
                ), [
                  el("button", {
                    class: "btn btn-danger btn-sm",
                    type: "button",
                    text: "Validate Uninstall Plan",
                    onclick: async () => {
                      outSlot.textContent = "";
                      try {
                        const r = await apiRequest("POST", "/catalog/modules/plan-uninstall", {
                          module: m.slug,
                          installed: [m.slug],
                          data_retention: retSel.value,
                          confirm_slug: confIn.value.trim(),
                        });
                        outSlot.appendChild(renderCodeBox(JSON.stringify(r.plan, null, 2), "json"));
                      } catch (e) { outSlot.appendChild(renderActionableError(e)); }
                    },
                  }),
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
              },
            }),
          ),
        )
      )));
    }
    modCatSel.addEventListener("change", paintPlatformModules);
    modSearchIn.addEventListener("input", paintPlatformModules);
    paintPlatformModules();
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Platform Capability Catalog (${platMods.length} Sovereign Modules)` }),
          el("div", { class: "card-sub", text: `Every opt-in Helm template verified for PSS restricted, NetworkPolicy, digest pinning, and SPDX licence compliance (${(modData.summary && modData.summary.optInModules) || 0} opt-in Helm modules).` }),
        ),
        el("div", { class: "page-actions" }, modCatSel, modSearchIn),
      ),
      modGridSlot,
    ));

    // Part 3: Sovereign Add-On Marketplace
    const addons = addonData.addons || [];
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: `Sovereign Add-On Marketplace (${addons.length})` }),
          el("div", { class: "card-sub", text: "Every add-on declares its SPDX licence, Vault secret path, backup/PITR strategy, and Data Act exit format." }),
        ),
      ),
      el("div", { class: "grid-3" }, addons.map((a) =>
        el("div", { class: "card", style: "margin-bottom:0;background:var(--bg)" },
          el("div", { class: "card-header", style: "margin-bottom:6px" },
            el("strong", { text: a.displayName || a.name }),
            cellPill(a.licence || "OSS"),
          ),
          el("div", { class: "page-actions", style: "margin-bottom:8px" },
            statusPill(a.status || "active"),
            el("span", { class: `pill ${a.hostedMultiTenant ? "pill-ok" : "pill-muted"}`, text: a.hostedMultiTenant ? "Multi-Tenant Ready" : "Single-Company Only" }),
          ),
          el("div", { class: "choice-desc", text: `Backup: ${(a.backupRestore && a.backupRestore.method) || "managed"}` }),
          el("div", { class: "choice-desc", style: "margin-top:4px", text: `Exit: ${(a.exitExport && a.exitExport.method) || "standard"}` }),
          a.catalogCategory ? el("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            style: "margin-top:10px",
            text: `Provision ${a.name} in ${state.project}`,
            onclick: () => openCreateView(a.catalogCategory),
          }) : null,
        )
      )),
    ));

    // Part 4: Live Deployment Timeline, Rollback, Restart/Sleep & Sync-Wave DAG
    const depAppIn = el("input", { type: "text", value: "orders-api", placeholder: "app-name" });
    const depEnvSel = el("select", null, el("option", { value: "dev", text: "dev" }), el("option", { value: "staging", text: "staging" }), el("option", { value: "prod", text: "prod" }));
    const depShaIn = el("input", { type: "text", value: "a91f4c2", placeholder: "git SHA" });
    const depTblSlot = el("div");
    const depErr = el("div");
    function paintDeployments(rows) {
      depTblSlot.textContent = "";
      if (!rows.length) {
        depTblSlot.appendChild(el("div", { class: "card-sub", text: "No signed deployment revisions recorded in this project yet." }));
        return;
      }
      depTblSlot.appendChild(buildTable(["App / Env", "Rev", "Git SHA", "Trivy", "Argo CD", "State", "Actions"], rows.map((d) => [
        el("span", { class: "mono", text: `${d.app_name} (${d.env})` }),
        `#${d.revision}`,
        cellMono(d.git_sha),
        statusPill(d.trivy_status),
        statusPill(d.argocd_sync),
        statusPill(d.state),
        el("div", { class: "page-actions" },
          el("button", { class: "btn btn-sm", type: "button", text: "Rollback", onclick: async () => {
            try { await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/rollback`, {}); toast(`Rolled back ${d.app_name} to rev #${d.revision}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }),
          el("button", { class: "btn btn-sm", type: "button", text: "Restart", onclick: async () => {
            try { await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/action`, { action: "restart" }); toast(`Restarted ${d.app_name}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }),
          d.env !== "prod" ? el("button", { class: "btn btn-sm", type: "button", text: d.state === "sleeping" ? "Wake" : "Sleep", onclick: async () => {
            try { const act = d.state === "sleeping" ? "wake" : "sleep"; await apiRequest("POST", `${scopeBase()}/deployments/${encodeURIComponent(d.id)}/action`, { action: act }); toast(`${act}: ${d.app_name}`, "ok"); const r = await apiGet(`${scopeBase()}/deployments`); paintDeployments(r.items || []); } catch (e) { toast(e.message, "err"); }
          } }) : null,
        ),
      ])));
    }
    paintDeployments(depData.items || []);
    const waveOut = el("div");
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("div", null,
          el("h3", { class: "card-title", text: "Deployment Timeline, 1-Click Rollback & Argo CD Sync-Wave DAG" }),
          el("div", { class: "card-sub", text: "Record digest-pinned Trivy-verified releases, roll back any signed revision in 1 click, sleep non-prod apps, or validate multi-service start/stop waves." }),
        ),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Plan Staged Sync-Wave DAG",
          onclick: async () => {
            waveOut.textContent = "";
            try {
              const w = await apiRequest("POST", `${scopeBase()}/deployments/plan-waves`, {
                services: [
                  { name: "postgres", stage: "data" },
                  { name: "db-migrate", stage: "jobs", depends_on: ["postgres"] },
                  { name: "orders-api", stage: "backends", depends_on: ["db-migrate"] },
                  { name: "web-ui", stage: "frontends", depends_on: ["orders-api"] },
                ],
              });
              waveOut.appendChild(renderCodeBox(JSON.stringify(w.plan, null, 2), "json"));
            } catch (e) { waveOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
      depErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App" }), depAppIn),
        el("div", { class: "field" }, el("label", { text: "Environment" }), depEnvSel),
        el("div", { class: "field" }, el("label", { text: "Git SHA" }), depShaIn),
        el("div", { class: "field", style: "justify-content:flex-end" }, el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Record Signed Release",
          onclick: async () => {
            depErr.textContent = "";
            try {
              await apiRequest("POST", `${scopeBase()}/deployments`, { app_name: depAppIn.value.trim(), env: depEnvSel.value, git_sha: depShaIn.value.trim() });
              toast("Signed deployment revision recorded", "ok");
              const r = await apiGet(`${scopeBase()}/deployments`);
              paintDeployments(r.items || []);
            } catch (e) { depErr.appendChild(renderActionableError(e)); }
          },
        })),
      ),
      depTblSlot,
      waveOut,
    ));

    // Part 5: Ephemeral MR Previews with Expiry Countdowns
    const prvAppIn = el("input", { type: "text", value: "web-ui" });
    const prvMrIn = el("input", { type: "number", value: "42", min: "1" });
    const prvBrIn = el("input", { type: "text", value: "feat/checkout-v2" });
    const prvTtlIn = el("input", { type: "number", value: "48", min: "1", max: "168" });
    const prvTblSlot = el("div");
    function paintPreviews(rows) {
      prvTblSlot.textContent = "";
      if (!rows.length) {
        prvTblSlot.appendChild(el("div", { class: "card-sub", text: "No active ephemeral MR previews." }));
        return;
      }
      prvTblSlot.appendChild(buildTable(["MR", "App / Branch", "Preview URL (Staff OIDC)", "Expires", "Action"], rows.map((p) => [
        el("span", { class: "pill pill-info", text: `!${p.mr_number}` }),
        `${p.app_name} · ${p.branch}`,
        cellMono(p.preview_url),
        formatDate(p.expires_at),
        el("button", { class: "btn btn-sm btn-danger", type: "button", text: "Destroy", onclick: async () => {
          try { await apiRequest("DELETE", `${scopeBase()}/previews/${encodeURIComponent(p.id)}`); toast(`Destroyed MR !${p.mr_number} preview`, "warn"); const r = await apiGet(`${scopeBase()}/previews`); paintPreviews(r.items || []); } catch (e) { toast(e.message, "err"); }
        } }),
      ])));
    }
    paintPreviews(prvData.items || []);
    slot.appendChild(el("div", { class: "card" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Ephemeral MR Previews (Auto-Expiring)" }),
        cellPill("Max 168h TTL · Auto-Cleanup", "ok"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "App" }), prvAppIn),
        el("div", { class: "field" }, el("label", { text: "MR #" }), prvMrIn),
        el("div", { class: "field" }, el("label", { text: "Branch" }), prvBrIn),
        el("div", { class: "field" }, el("label", { text: "TTL (hours)" }), prvTtlIn),
        el("div", { class: "field", style: "justify-content:flex-end" }, el("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "+ Launch MR Preview",
          onclick: async () => {
            try {
              await apiRequest("POST", `${scopeBase()}/previews`, { app_name: prvAppIn.value.trim(), mr_number: Number(prvMrIn.value), branch: prvBrIn.value.trim(), ttl_hours: Number(prvTtlIn.value) || 48 });
              toast(`Launched MR !${prvMrIn.value} preview`, "ok");
              const r = await apiGet(`${scopeBase()}/previews`);
              paintPreviews(r.items || []);
            } catch (e) { toast(e.message, "err"); }
          },
        })),
      ),
      prvTblSlot,
    ));

    if (state.me && state.me.live_k8s) {
      const livePrvSlot = el("div", { class: "card-sub", text: t("loading") });
      const loadLivePreviews = async () => {
        try {
          const lr = await apiGet("/v1/live/previews");
          const rows = lr.previews || [];
          livePrvSlot.textContent = "";
          livePrvSlot.appendChild(rows.length ? buildTable(["Namespace", "App", "MR", "Phase", "Expires", "Action"], rows.map((p) => [
            cellMono(p.namespace),
            p.app || "—",
            p.mrNumber ? `!${p.mrNumber}` : "—",
            el("span", { class: `pill ${p.phase === "Active" ? "pill-ok" : "pill-warn"}`, text: p.phase || "Active" }),
            formatDate(p.expiresAt),
            el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Delete Live Namespace",
              onclick: async () => {
                try {
                  await apiRequest("DELETE", `/v1/live/previews/${encodeURIComponent(p.namespace)}`);
                  toast(`Deleted live preview namespace ${p.namespace}`, "warn");
                  loadLivePreviews();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ])) : el("div", { class: "card-sub", text: "No live K3s preview-* namespaces active." }));
        } catch (e) { livePrvSlot.textContent = ""; livePrvSlot.appendChild(renderActionableError(e)); }
      };
      slot.appendChild(el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: "Live K3s Ephemeral MR Preview Namespaces" }),
            el("div", { class: "card-sub", text: "Creates a real preview-<app>-mr-<num> namespace enforcing PSS restricted, hard ResourceQuota (2 CPU / 2Gi / 10 pods), and default-deny-ingress." }),
          ),
          el("div", { class: "page-actions" },
            cellPill("LIVE K3s", "ok"),
            el("button", {
              class: "btn btn-sm btn-primary",
              type: "button",
              text: "+ Create Live Preview Namespace",
              onclick: async () => {
                try {
                  const res = await apiRequest("POST", "/v1/live/previews", {
                    app_name: prvAppIn.value.trim(),
                    mr_number: Number(prvMrIn.value) || 1,
                    ttl_hours: Number(prvTtlIn.value) || 48,
                  });
                  toast(`${res.action} live preview namespace ${res.namespace} (PSS restricted)`, "ok");
                  loadLivePreviews();
                } catch (e) { toast(e.message, "err"); }
              },
            }),
          ),
        ),
        livePrvSlot,
      ));
      loadLivePreviews();
    }
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function renderAiHub(container) {
  container.appendChild(pageHeader(t("navAiHub"), t("aiHubDesc"), "overview", []));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const data = await apiGet("/catalog/ai-models");
    const models = data.models || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "grid-2" }, models.map((m) => {
      const quants = Object.entries(m.quantizations || {});
      return el("div", { class: "card" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: m.displayName || m.id }),
            el("div", { class: "card-sub", text: `${m.publisher} · ${m.jurisdiction} · ${m.parametersBillions}B params` }),
          ),
          cellPill(m.licence || "Open-Weight", "ok"),
        ),
        el("p", { style: "margin:0 0 10px;color:var(--text-soft)", text: m.intendedUse || "" }),
        el("div", { class: "page-actions", style: "margin-bottom:10px" },
          el("span", { class: "pill pill-info", text: `EU AI Act: ${(m.aiAct && m.aiAct.riskTier) || "gpai"}` }),
          (m.aiAct && m.aiAct.gpaiTransparencyReady) ? cellPill("GPAI Transparency Ready", "ok") : null,
          m.commercialUseAllowed ? cellPill("Commercial OK", "ok") : null,
        ),
        buildTable(["Quantization", "VRAM Required", "Mirror SHA-256"],
          quants.map(([q, qm]) => [
            cellMono(q),
            `${qm.vramGiB} GiB VRAM`,
            cellMono(String(qm.sha256 || "").slice(0, 16) + "..."),
          ])),
        quants.length ? el("button", {
          class: "btn btn-sm btn-primary",
          style: "margin-top:10px",
          type: "button",
          text: `Render Air-Gapped vLLM YAML (${quants[0][0]})`,
          onclick: async () => {
            try {
              const r = await apiRequest("POST", `${scopeBase()}/ai/deploy-model`, {
                model_id: m.id, quantization: quants[0][0], air_gapped: true, commercial_project: true,
              });
              openModal(`Air-Gapped vLLM Manifests — ${m.displayName || m.id}`, el("pre", { class: "code-box", text: r.yaml }), [
                el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Deploy Live (kubectl)", onclick: async () => {
                  try {
                    const liveRes = await apiRequest("POST", `${scopeBase()}/ai/deploy-model`, {
                      model_id: m.id, quantization: quants[0][0], air_gapped: true, commercial_project: true, apply: true,
                    });
                    toast(`vLLM serving applied live (${liveRes.applied_count} objects)`, "ok");
                  } catch (err) { toast(String(err.message || err), "err"); }
                } }),
                el("button", { class: "btn btn-sm", type: "button", text: "Copy YAML", onclick: () => copyText(r.yaml, "vLLM YAML") }),
                el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
              ]);
            } catch (e) { toast(e.message, "err"); }
          },
        }) : null,
      );
    })));

    // Live Sovereign AI Inference Playground (OpenAI-compatible /v1/ai/openai/*)
    const pgModelSel = el("select", null,
      ...models.filter((m) => m.commercialUseAllowed !== false).map((m) => el("option", { value: m.id, text: `${m.displayName || m.id}` })),
    );
    const pgTempIn = el("input", { type: "number", value: "0.2", min: "0", max: "2", step: "0.1" });
    const pgMaxTokIn = el("input", { type: "number", value: "256", min: "16", max: "4096" });
    const pgPromptIn = el("textarea", { rows: "3", placeholder: "Ask the sovereign EU model anything (zero external egress, metered in EUR)..." });
    const pgReplyBox = el("div", { style: "margin-top:10px" });
    const pgMetaPill = cellPill("OpenAI-compatible · Zero Egress");
    apiGet("/ai/openai/models").then((liveResp) => {
      const liveItems = (liveResp && liveResp.data) || [];
      if (liveItems.length) {
        pgModelSel.textContent = "";
        liveItems.forEach((m) => {
          const suffix = m.loaded_live ? " (LIVE)" : " (catalogue)";
          pgModelSel.appendChild(el("option", { value: m.id, text: `${m.id}${suffix}` }));
        });
        pgMetaPill.textContent = `${liveResp.live_count || 0} live runtime model(s) · ${liveResp.backend || "ollama"}`;
      }
    }).catch(() => {});
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign AI Inference Playground" }),
        pgMetaPill,
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Model" }), pgModelSel),
        el("div", { class: "field" }, el("label", { text: "Temperature" }), pgTempIn),
        el("div", { class: "field" }, el("label", { text: "Max Tokens" }), pgMaxTokIn),
      ),
      el("div", { class: "field" }, el("label", { text: "Prompt" }), pgPromptIn),
      el("div", { class: "btn-row" },
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Run Sovereign Completion",
          onclick: async () => {
            const promptText = pgPromptIn.value.trim();
            if (!promptText) { toast("Enter a prompt first", "warn"); return; }
            pgReplyBox.textContent = "Running sovereign inference...";
            try {
              const r = await apiRequest("POST", "/ai/openai/chat/completions", {
                model: pgModelSel.value,
                temperature: Number(pgTempIn.value) || 0.2,
                max_tokens: Number(pgMaxTokIn.value) || 256,
                messages: [{ role: "user", content: promptText }],
              });
              const txt = ((r.choices && r.choices[0] && r.choices[0].message && r.choices[0].message.content) || "(empty response)");
              const u = r.usage || {};
              const m = r.swirl_metering || {};
              pgReplyBox.textContent = "";
              pgReplyBox.appendChild(el("div", { class: "callout ok", text: `Tokens: ${u.prompt_tokens || 0} in / ${u.completion_tokens || 0} out · Latency: ${m.latency_ms || 0} ms · Cost: ${m.cost_eur || 0} EUR` }));
              pgReplyBox.appendChild(el("pre", { class: "code-box", style: "margin-top:6px;white-space:pre-wrap", text: txt }));
            } catch (err) {
              pgReplyBox.textContent = "";
              pgReplyBox.appendChild(renderActionableError(err));
            }
          },
        }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Copy OpenAI cURL",
          onclick: () => copyText(
            `curl -sS "$SWIRL_API/ai/openai/chat/completions" -H "Authorization: Bearer $SWIRL_TOKEN" -H "Content-Type: application/json" -d '{"model":"${pgModelSel.value}","messages":[{"role":"user","content":"Hello from EU"}]}'`,
            "OpenAI cURL",
          ),
        }),
      ),
      pgReplyBox,
    ));

    // Live AI Inference Usage & EUR Token Metering (/v1/ai/usage)
    const aiUsageSlot = el("div", { class: "card-sub", text: "Loading metered AI inference usage…" });
    async function loadAiUsage() {
      try {
        const u = await apiGet(`/ai/usage?org_id=${encodeURIComponent(state.org)}`);
        aiUsageSlot.textContent = "";
        aiUsageSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:10px" },
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Requests" }), el("div", { class: "kpi-value", text: String(u.total_requests || 0) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Total Tokens" }), el("div", { class: "kpi-value", text: String(u.total_tokens || 0) })),
          el("div", { class: "kpi-card" }, el("div", { class: "kpi-label", text: "Metered Spend" }), el("div", { class: "kpi-value", text: `${Number(u.total_cost_eur || 0).toFixed(6)} EUR` })),
        ));
        if ((u.by_model || []).length) {
          aiUsageSlot.appendChild(buildTable(["Model", "Requests", "Prompt Tokens", "Completion Tokens", "Cost (EUR)"],
            u.by_model.map((m) => [cellMono(m.model), String(m.requests), String(m.prompt_tokens), String(m.completion_tokens), Number(m.cost_eur || 0).toFixed(6)])));
        }
      } catch (_e) {
        aiUsageSlot.textContent = "No AI inference usage metered yet for this organization.";
      }
    }
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign AI Usage & EUR Cost Metering" }),
        el("button", { class: "btn btn-sm", type: "button", text: "Refresh", onclick: () => loadAiUsage() }),
      ),
      aiUsageSlot,
    ));
    loadAiUsage();

    // Sovereign pgvector RAG Workbench (zero external egress)
    const ragWbTitleIn = el("input", { type: "text", placeholder: "Document title (e.g. Sovereign Runbook)" });
    const ragWbContentIn = el("textarea", { rows: "2", placeholder: "Paste confidential EU document text to chunk & embed locally..." });
    const ragWbQueryIn = el("input", { type: "text", placeholder: "Ask a question grounded in this project's indexed documents..." });
    const ragWbOut = el("div", { style: "margin-top:8px" });
    const ragWbDocsSlot = el("div", { style: "margin-top:10px" });
    async function loadRagDocs() {
      try {
        const dr = await apiGet(`${scopeBase()}/rag/documents`);
        const docs = dr.items || [];
        ragWbDocsSlot.textContent = "";
        if (!docs.length) {
          ragWbDocsSlot.appendChild(el("div", { class: "card-sub", text: "No documents indexed in this project yet." }));
          return;
        }
        ragWbDocsSlot.appendChild(buildTable(["Document", "Chunks", "Embedding", "Action"], docs.map((d) => [
          el("strong", { text: d.title }),
          String(d.chunk_count || 0),
          cellMono(d.embedding_model || "local-trigram-v1"),
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Delete",
            onclick: async () => {
              try {
                await apiRequest("DELETE", `${scopeBase()}/rag/documents/${encodeURIComponent(d.id)}`);
                toast(`Deleted RAG document "${d.title}"`, "ok");
                await loadRagDocs();
              } catch (err) { toast(err.message, "err"); }
            },
          }),
        ])));
      } catch (_e) { ragWbDocsSlot.textContent = ""; }
    }
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign RAG Workbench (Zero-Egress Vector Retrieval)" }),
        cellPill("Project-Scoped · Auditable", "ok"),
      ),
      el("div", { class: "field" }, el("label", { text: "Document Title" }), ragWbTitleIn),
      el("div", { class: "field" }, el("label", { text: "Document Content" }), ragWbContentIn),
      el("div", { class: "btn-row" },
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Index Document",
          onclick: async () => {
            if (!ragWbTitleIn.value.trim() || !ragWbContentIn.value.trim()) { toast("Title and content required", "warn"); return; }
            try {
              const r = await apiRequest("POST", `${scopeBase()}/rag/ingest`, { title: ragWbTitleIn.value.trim(), content: ragWbContentIn.value.trim() });
              toast(`Indexed "${r.document.title}" (${r.document.chunk_count} chunk(s))`, "ok");
              ragWbTitleIn.value = "";
              ragWbContentIn.value = "";
              await loadRagDocs();
            } catch (err) { toast(err.message, "err"); }
          },
        }),
      ),
      ragWbDocsSlot,
      el("div", { class: "field", style: "margin-top:10px" }, el("label", { text: "RAG Question" }), ragWbQueryIn),
      el("div", { class: "btn-row" },
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Query & Synthesize",
          onclick: async () => {
            if (!ragWbQueryIn.value.trim()) { toast("Enter a RAG question first", "warn"); return; }
            ragWbOut.textContent = "Retrieving chunks & synthesizing sovereign answer...";
            try {
              const r = await apiRequest("POST", `${scopeBase()}/rag/query`, { question: ragWbQueryIn.value.trim(), top_k: 3, model: pgModelSel.value });
              ragWbOut.textContent = "";
              if (r.answer) {
                ragWbOut.appendChild(el("div", { class: "callout ok", text: r.answer }));
              }
              const matches = r.matches || [];
              if (matches.length) {
                ragWbOut.appendChild(buildTable(["Document", "Score", "Excerpt"],
                  matches.map((m) => [m.title, String(m.score), m.content.slice(0, 140)])));
              } else {
                ragWbOut.appendChild(el("div", { class: "callout", text: "No documents indexed in this project yet." }));
              }
            } catch (err) {
              ragWbOut.textContent = "";
              ragWbOut.appendChild(renderActionableError(err));
            }
          },
        }),
      ),
      ragWbOut,
    ));
    loadRagDocs();

    // EU AI Act Art. 50 / Annex III Gateway Policy Simulator
    const gwModelSel = el("select", null,
      ...models.map((m) => el("option", { value: m.id, text: `${m.displayName || m.id} (local EU)` })),
      el("option", { value: "external-non-eu-llm", text: "external-non-eu-llm (non-EU external — blocked for confidential)" }),
    );
    const gwClassSel = el("select", null, ...["internal", "confidential", "restricted", "public"].map((c) => el("option", { value: c, text: c })));
    const gwUseIn = el("input", { type: "text", value: "code-assistant", placeholder: "e.g. code-assistant or recruitment (Annex III)" });
    const gwOwnerIn = el("input", { type: "text", placeholder: "Required for Annex III high-risk use cases" });
    const gwRefIn = el("input", { type: "text", placeholder: "Risk assessment ref (e.g. DPIA-2026-01)" });
    const gwErr = el("div");
    const gwOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Sovereign AI Gateway Policy & EU AI Act Art. 50 / Annex III Evaluator" }),
        cellPill("Zero Prompt Logging · Local-Only Confidential Routing", "ok"),
      ),
      gwErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Target Model" }), gwModelSel),
        el("div", { class: "field" }, el("label", { text: "Data Classification" }), gwClassSel),
        el("div", { class: "field" }, el("label", { text: "Declared Use Case" }), gwUseIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Human Oversight Owner (Annex III)" }), gwOwnerIn),
        el("div", { class: "field" }, el("label", { text: "Risk Assessment Reference" }), gwRefIn),
      ),
      el("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Evaluate AI Gateway Policy & Art. 50 Headers",
        onclick: async () => {
          gwErr.textContent = "";
          gwOut.textContent = "";
          try {
            const r = await apiRequest("POST", "/ai/gateway/simulate", {
              project: state.project,
              model_id: gwModelSel.value,
              data_class: gwClassSel.value,
              use_case: gwUseIn.value.trim(),
              oversight_owner: gwOwnerIn.value.trim() || null,
              risk_assessment_ref: gwRefIn.value.trim() || null,
            });
            gwOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "callout ok", text: `Allowed · Zero prompt content logged · Cost: ${r.cost_eur} EUR · EU AI Act Art. 50 headers attached` }),
              el("pre", { class: "code-box", text: JSON.stringify(r, null, 2) }),
            ));
            toast("AI Gateway policy passed with EU AI Act Art. 50 headers", "ok");
          } catch (e) { gwErr.appendChild(renderActionableError(e)); }
        },
      }),
      gwOut,
    ));

    // Kueue GPU Training Job Compiler + ACL-Enforced RAG Workbench
    const trNameIn = el("input", { type: "text", value: "domain-lora-v1" });
    const trModelSel = el("select", null, ...models.map((m) => el("option", { value: m.id, text: m.displayName || m.id })));
    const trDataIn = el("input", { type: "text", value: `s3://${state.org}-datasets/training-v1/` });
    const trGpuIn = el("input", { type: "number", value: "2", min: "1", max: "8" });
    const trOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "Kueue GPU Fair-Share Training & Fine-Tuning Compiler" }),
        cellPill("Preemptible · Checkpoint Resume · EU AI Act Lineage"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Job Name" }), trNameIn),
        el("div", { class: "field" }, el("label", { text: "Base Model" }), trModelSel),
        el("div", { class: "field" }, el("label", { text: "Tenant S3 Dataset URI" }), trDataIn),
        el("div", { class: "field" }, el("label", { text: "GPUs" }), trGpuIn),
      ),
      el("div", { class: "btn-row" },
        el("button", {
          class: "btn btn-sm btn-primary",
          type: "button",
          text: "Compile Kueue GPU Training Manifests",
          onclick: async () => {
            trOut.textContent = "";
            try {
              const r = await apiRequest("POST", `${scopeBase()}/ai/training/compile`, {
                name: trNameIn.value.trim(), base_model: trModelSel.value, dataset_uri: trDataIn.value.trim(), gpus: Number(trGpuIn.value) || 1,
              });
              trOut.appendChild(el("div", { style: "margin-top:10px" },
                el("button", { class: "btn btn-sm", type: "button", text: "Copy Kueue YAML", onclick: () => copyText(r.yaml, "Kueue training YAML") }),
                el("pre", { class: "code-box", style: "margin-top:6px", text: r.yaml }),
              ));
            } catch (e) { trOut.appendChild(renderActionableError(e)); }
          },
        }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Submit Live (kubectl)",
          onclick: async () => {
            trOut.textContent = "";
            try {
              const r = await apiRequest("POST", `${scopeBase()}/ai/training/compile`, {
                name: trNameIn.value.trim(), base_model: trModelSel.value, dataset_uri: trDataIn.value.trim(), gpus: Number(trGpuIn.value) || 1, apply: true,
              });
              toast(`Submitted ${r.applied_count} Kueue tenant manifest(s) live`, "ok");
              trOut.appendChild(el("div", { style: "margin-top:10px" },
                el("div", { class: "pill pill-ok", text: `Applied ${r.applied_count} tenant manifest(s) live${(r.skipped_cluster_scoped || []).length ? ` (platform-managed skipped: ${r.skipped_cluster_scoped.join(", ")})` : ""}` }),
                el("pre", { class: "code-box", style: "margin-top:6px", text: r.yaml }),
              ));
            } catch (e) { trOut.appendChild(renderActionableError(e)); }
          },
        }),
      ),
      trOut,
    ));

    const ragGrpIn = el("input", { type: "text", value: "engineering", placeholder: "Caller Keycloak groups (comma)" });
    const ragQIn = el("input", { type: "text", value: "PostgreSQL PITR and executive salary" });
    const ragOut = el("div");
    slot.appendChild(el("div", { class: "card", style: "margin-top:14px" },
      el("div", { class: "card-header" },
        el("h3", { class: "card-title", text: "ACL-Enforced RAG Workbench & pgvector HNSW Schema" }),
        cellPill("Source ACL Pre-Filtering · Zero Cross-Group Leaks", "ok"),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Caller Groups (try 'engineering' vs 'hr-admins')" }), ragGrpIn),
        el("div", { class: "field" }, el("label", { text: "Test Retrieval Query" }), ragQIn),
      ),
      el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Run ACL-Filtered RAG Query & View pgvector DDL",
        onclick: async () => {
          ragOut.textContent = "";
          try {
            const r = await apiRequest("POST", `${scopeBase()}/ai/rag/simulate`, {
              caller_groups: ragGrpIn.value.split(",").map((s) => s.trim()).filter(Boolean),
              query: ragQIn.value.trim(),
            });
            ragOut.appendChild(el("div", { style: "margin-top:10px" },
              el("div", { class: "card-sub", text: `Retrieved ${(r.hits || []).length} authorized chunk(s) for groups [${(r.caller_groups || []).join(", ")}]` }),
              el("pre", { class: "code-box", text: JSON.stringify(r.hits, null, 2) }),
              el("details", { style: "margin-top:8px" },
                el("summary", { style: "cursor:pointer;font-weight:600;color:var(--primary-ink)", text: "Inspect pgvector HNSW + GIN ACL Schema DDL" }),
                el("pre", { class: "code-box", style: "margin-top:6px", text: r.pgvector_ddl }),
              ),
            ));
          } catch (e) { ragOut.appendChild(renderActionableError(e)); }
        },
      }),
      ragOut,
    ));
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

async function openLiveAuditPackModal() {
  const holder = el("div", { class: "card-sub", text: "Assembling SHA-256 checksummed Live Compliance & Sovereignty Audit Evidence Package across 7 live runtime pillars…" });
  let cachedPack = null;
  openModal("Live Compliance & Sovereignty Audit Evidence Package (SHA-256)", holder, [
    el("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: "Download JSON Evidence",
      onclick: () => {
        if (!cachedPack) return;
        downloadFile("swirl-live-audit-evidence-pack.json", JSON.stringify(cachedPack, null, 2), "application/json");
        toast(`Downloaded audit pack (SHA-256 ${String(cachedPack.integritySha256 || "").slice(0, 12)}…)`, "ok");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Download Markdown Attestation",
      onclick: () => {
        if (!cachedPack) return;
        downloadFile("swirl-live-audit-attestation.md", cachedPack.markdown || "", "text/markdown");
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Copy SHA-256",
      onclick: () => { if (cachedPack && cachedPack.integritySha256) copyText(cachedPack.integritySha256); },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const pack = await apiGet("/v1/live/compliance/audit-pack");
    cachedPack = pack;
    const pl = (pack.evidence && pack.evidence.pillars) || {};
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:12px" },
      el("div", { style: "font-weight:700", text: `Tamper-Evident Runtime Proof Generated · ${formatDate(pack.evidence && pack.evidence.generatedAt)}` }),
      el("div", { class: "mono", style: "font-size:11px;word-break:break-all;margin-top:4px", text: `SHA-256: ${pack.integritySha256 || "—"}` }),
    ));
    holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Compliance Checks", `${(pl.complianceChecks || {}).passing || 0}/${(pl.complianceChecks || {}).total || 0}`, `${(pl.complianceChecks || {}).failing || 0} failing`),
      kpiCard("PSS Hardening", (pl.pssWorkloadHardening || {}).complianceScorePct != null ? `${pl.pssWorkloadHardening.complianceScorePct}%` : "—", `${(pl.pssWorkloadHardening || {}).fullyCompliant || 0}/${(pl.pssWorkloadHardening || {}).workloadsAudited || 0} workloads`),
      kpiCard("TLS 1.3 Coverage", `${(pl.encryptionAndTls || {}).tls13Endpoints || 0}/${(pl.encryptionAndTls || {}).httpsEndpointsTotal || 0}`, (pl.encryptionAndTls || {}).earliestCertDaysRemaining != null ? `Earliest cert: ${pl.encryptionAndTls.earliestCertDaysRemaining}d` : "—"),
      kpiCard("Privileged MFA", `${(pl.identityAndMfa || {}).privilegedAdminsWithMfa || 0}/${(pl.identityAndMfa || {}).privilegedAdmins || 0}`, `${(pl.identityAndMfa || {}).mfaEnrolledUsers || 0}/${(pl.identityAndMfa || {}).enabledUsers || 0} users`),
    ));
    holder.appendChild(buildTable(["Audit Pillar", "Live Runtime Evidence"], [
      ["1. Automated Compliance Checks", `${(pl.complianceChecks || {}).passing || 0}/${(pl.complianceChecks || {}).total || 0} passing (${(pl.complianceChecks || {}).noEvidence || 0} no-evidence, ${(pl.complianceChecks || {}).failing || 0} failing)`],
      ["2. PSS-Restricted Hardening", `${(pl.pssWorkloadHardening || {}).complianceScorePct ?? "—"}% compliance across ${(pl.pssWorkloadHardening || {}).workloadsAudited || 0} workloads`],
      ["3. Zero-Trust NetworkPolicies", `${(pl.zeroTrustNetwork || {}).networkPoliciesTotal || 0} policies · ${(pl.zeroTrustNetwork || {}).defaultDenyIngressNamespaces || 0}/${(pl.zeroTrustNetwork || {}).namespacesEvaluated || 0} namespaces default-deny ingress`],
      ["4. Encryption in Transit & PKI", `${(pl.encryptionAndTls || {}).tls13Endpoints || 0}/${(pl.encryptionAndTls || {}).httpsEndpointsTotal || 0} TLS 1.3 · earliest cert ${(pl.encryptionAndTls || {}).earliestCertDaysRemaining ?? "—"}d`],
      ["5. Identity & Privileged MFA", `${(pl.identityAndMfa || {}).mfaEnrolledUsers || 0}/${(pl.identityAndMfa || {}).enabledUsers || 0} enabled users (${(pl.identityAndMfa || {}).privilegedAdminsWithMfa || 0}/${(pl.identityAndMfa || {}).privilegedAdmins || 0} privileged admins)`],
      ["6. Off-Site Disaster Recovery", `${(pl.disasterRecovery || {}).offsiteBackupVolumes || 0} volumes backed up off-site (${(pl.disasterRecovery || {}).offsiteStoredMiB || 0} MiB)`],
      ["7. Supply-Chain Provenance", `${(pl.supplyChain || {}).digestPinned || 0}/${(pl.supplyChain || {}).uniqueImages || 0} digest-pinned (@sha256:) · ${(pl.supplyChain || {}).sovereignRegistry || 0} sovereign registry`],
    ]));
    if (pack.markdown) {
      holder.appendChild(el("details", { style: "margin-top:10px" },
        el("summary", { style: "cursor:pointer;font-size:13px;font-weight:600;color:var(--muted)", text: "Preview Auditor Markdown Attestation" }),
        el("div", { style: "margin-top:8px" }, renderSafeMarkdown(pack.markdown)),
      ));
    }
  } catch (e) {
    holder.textContent = "";
    holder.appendChild(el("div", { class: "callout err", text: e.message || "Failed to generate live audit pack" }));
  }
}

async function renderCompliance(container) {
  const exportConnector = async (tgt) => {
    try {
      const p = await apiGet(`/compliance/connector?target=${encodeURIComponent(tgt)}`);
      downloadFile(`swirl-cloud-${tgt}-evidence.json`, JSON.stringify(p, null, 2), "application/json");
      toast(`Exported ${tgt.toUpperCase()} evidence (${p.passing_controls}/${p.total_controls} passing, SHA-256 ${String(p.payloadSha256 || "").slice(0, 12)}...)`, "ok");
    } catch (e) { toast(e.message, "err"); }
  };
  container.appendChild(pageHeader(t("navCompliance"), t("complianceDesc"), "transparency", [
    el("button", {
      class: "btn btn-primary btn-sm",
      type: "button",
      text: "Live Audit Pack (SHA-256)",
      onclick: openLiveAuditPackModal,
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "OSCAL 1.2.3 (Catalog + SSP + Results)",
      onclick: async () => {
        try {
          const pack = await apiGet("/compliance/oscal");
          downloadFile("swirl-cloud-oscal-1.2.3.json", JSON.stringify(pack, null, 2), "application/json");
          toast(`Exported NIST OSCAL 1.2.3 Catalog + SSP + Results (SHA-256 ${String(pack.packSha256 || "").slice(0, 12)}...)`, "ok");
        } catch (e) { toast(e.message, "err"); }
      },
    }),
    el("button", { class: "btn btn-sm", type: "button", text: "Vanta JSON", onclick: () => exportConnector("vanta") }),
    el("button", { class: "btn btn-sm", type: "button", text: "Drata JSON", onclick: () => exportConnector("drata") }),
    el("button", { class: "btn btn-sm", type: "button", text: "Copla JSON", onclick: () => exportConnector("copla") }),
  ]));
  const slot = el("div", { text: t("loading") });
  container.appendChild(slot);
  try {
    const [data, live, posture] = await Promise.all([
      apiGet("/compliance/controls"),
      apiGet("/compliance/live").catch(() => ({ available: false, frameworks: {}, controls: {}, checks: {} })),
      apiGet("/v1/live/telemetry/posture").catch(() => ({ available: false, duties: [] })),
    ]);
    const frameworks = data.frameworks || {};
    const counts = data.framework_counts || {};
    const controls = data.controls || [];
    const liveOk = Boolean(live && live.available);
    const liveFw = (live && live.frameworks) || {};
    const liveCtrls = (live && live.controls) || {};
    const liveChks = (live && live.checks) || {};
    slot.textContent = "";

    const liveStatusPill = (val) => {
      if (val === 2) return cellPill("Passing", "ok");
      if (val === 1) return cellPill("No Evidence", "warn");
      if (val === 0) return cellPill("Failing", "err");
      return el("span", { class: "pill pill-muted", text: "Not Measured" });
    };

    slot.appendChild(el("div", { class: "card", style: "padding:12px 16px;margin-bottom:14px" },
      el("div", { class: "toolbar", style: "margin-bottom:0" },
        el("div", { class: "check-row" },
          el("span", { class: `pill ${liveOk ? "pill-ok" : "pill-muted"}`, text: liveOk ? "Live Cluster Proof Active (Prometheus)" : "Static Control Catalogue (Prometheus offline)" }),
          liveOk && live.checked_at ? el("span", { class: "mono", style: "color:var(--muted)", text: `Measured: ${formatDate(live.checked_at)}` }) : null,
        ),
        el("div", { class: "page-actions" },
          el("span", { class: "card-sub", text: `${controls.length} controls across ${Object.keys(frameworks).length} regulatory frameworks` }),
          el("button", { class: "btn btn-sm", type: "button", text: "Refresh Live Scores", onclick: () => renderView() }),
        ),
      ),
    ));

    const fwKeys = Object.keys(frameworks);
    slot.appendChild(el("div", { class: "kpi-grid" }, fwKeys.map((fk) => {
      const m = liveFw[fk] || {};
      const passPct = m.passing_ratio !== undefined ? Math.round(m.passing_ratio * 100) : null;
      const proofPct = m.proof_ratio !== undefined ? Math.round(m.proof_ratio * 100) : null;
      return el("button", {
        class: `choice-card${state.complianceFw === fk ? " selected" : ""}`,
        type: "button",
        onclick: () => { state.complianceFw = state.complianceFw === fk ? "all" : fk; renderView(); },
      },
        el("div", { class: "choice-title" }, el("span", { text: frameworks[fk] }), cellPill(fk.toUpperCase())),
        el("div", { class: "kpi-value", style: "font-size:20px;margin:2px 0", text: passPct !== null ? `${passPct}% passing` : `${counts[fk] || 0} controls` }),
        passPct !== null ? meter(passPct, 100) : null,
        el("div", { class: "choice-desc", text: proofPct !== null ? `${counts[fk] || 0} controls · ${proofPct}% control-proved` : `${counts[fk] || 0} mapped controls` }),
      );
    })));

    if (liveOk && Object.keys(liveChks).length) {
      const chkEntries = Object.entries(liveChks).sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
      const failChks = chkEntries.filter(([, v]) => v === 0);
      const passChks = chkEntries.filter(([, v]) => v === 2);
      slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px", open: failChks.length > 0 ? "open" : null },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Automated Compliance Checks (${passChks.length}/${chkEntries.length} PASS · ${failChks.length} FAIL)` }),
            el("div", { class: "card-sub", text: failChks.length ? `Failing right now: ${failChks.map(([k]) => k).join(", ")}` : "All automated Prometheus compliance checks are passing." }),
          ),
          el("div", { class: "page-actions" },
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export Checks CSV",
              onclick: (ev) => {
                ev.preventDefault();
                downloadCsv("swirl-compliance-checks.csv", ["CheckId", "Code", "Status"], chkEntries.map(([k, v]) => [k, v, v === 2 ? "PASS" : (v === 0 ? "FAIL" : "WARN/NA")]));
              },
            }),
            el("span", { class: `pill ${failChks.length ? "pill-err" : "pill-ok"}`, text: failChks.length ? `${failChks.length} Failing` : "All Passing" }),
          ),
        ),
        buildTable(["Compliance Check ID", "Live Status"], chkEntries.map(([k, v]) => [
          cellMono(k, true),
          el("span", { class: `pill ${v === 2 ? "pill-ok" : (v === 0 ? "pill-err" : "pill-warn")}`, text: v === 2 ? "PASS (2)" : (v === 0 ? "FAIL (0)" : `OTHER (${v})`) }),
        ])),
      ));
    }

    if (posture && posture.available && (posture.duties || []).length) {
      const ds = posture.duties;
      const okCnt = ds.filter((d) => d.status === "ok").length;
      const dutyBadge = (st) => {
        if (st === "ok") return cellPill("On Track", "ok");
        if (st === "overdue") return cellPill("Overdue", "err");
        return cellPill("Awaiting First Record", "warn");
      };
      slot.appendChild(el("details", { class: "card", style: "margin-bottom:14px" },
        el("summary", { class: "card-header", style: "cursor:pointer;list-style:none" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Periodic Governance Duties (${okCnt}/${ds.length} recorded on track · Prometheus)` }),
            el("div", { class: "card-sub", text: "Recurring NIS2 / ISO 27001 / DORA operational duties tracked via swirl_cloud_duty_* metrics." }),
          ),
          cellPill("Expand 14 Duties"),
        ),
        buildTable(["Duty", "Cadence", "Last Completed", "Status"], ds.map((d) => [
          cellMono(d.duty, true),
          d.periodDays ? `Every ${d.periodDays}d` : "—",
          d.lastDoneIso ? formatDate(d.lastDoneIso) : "Not recorded yet",
          dutyBadge(d.status),
        ])),
      ));
    }

    const searchIn = el("input", { class: "search-input", type: "text", value: state.complianceSearch, placeholder: "Search controls, articles, checks..." });
    searchIn.addEventListener("input", () => { state.complianceSearch = searchIn.value; renderView(); });

    const stFilter = state.complianceStatus || "all";
    const term = state.complianceSearch.trim().toLowerCase();
    const filtered = controls.filter((c) => {
      if (state.complianceFw !== "all" && !(state.complianceFw in (c.frameworks || {}))) return false;
      const isManual = (c.checks || []).length === 0;
      const cv = liveCtrls[c.id];
      if (stFilter === "failing" && cv !== 0) return false;
      if (stFilter === "passing" && cv !== 2) return false;
      if (stFilter === "manual" && !isManual) return false;
      if (term && !`${c.id} ${c.title} ${c.objective} ${JSON.stringify(c.frameworks)}`.toLowerCase().includes(term)) return false;
      return true;
    });

    const tblCard = el("div", { class: "card" },
      el("div", { class: "toolbar" },
        el("div", { class: "filter-pills" },
          el("button", { class: `filter-pill${state.complianceFw === "all" && stFilter === "all" ? " active" : ""}`, type: "button", text: `All (${controls.length})`, onclick: () => { state.complianceFw = "all"; state.complianceStatus = "all"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "failing" ? " active" : ""}`, type: "button", text: "Failing Only", onclick: () => { state.complianceStatus = stFilter === "failing" ? "all" : "failing"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "passing" ? " active" : ""}`, type: "button", text: "Passing Only", onclick: () => { state.complianceStatus = stFilter === "passing" ? "all" : "passing"; renderView(); } }),
          el("button", { class: `filter-pill${stFilter === "manual" ? " active" : ""}`, type: "button", text: "Manual / Duty", onclick: () => { state.complianceStatus = stFilter === "manual" ? "all" : "manual"; renderView(); } }),
          state.complianceFw !== "all" ? el("span", { class: "pill pill-warn", text: `Framework: ${frameworks[state.complianceFw]}` }) : null,
        ),
        searchIn,
      ),
      buildTable(["Control", "Live Status", "Automated Checks", "Proof Depth", "Frameworks"],
        filtered.map((c) => {
          const toolOnly = (c.checks || []).length > 0 && (c.checks || []).every((k) => k.proves === "tool");
          const noChecks = (c.checks || []).length === 0;
          const proofBadge = noChecks
            ? el("span", { class: "pill pill-muted", text: "Manual / Duty" })
            : toolOnly
              ? cellPill("Tool Proof Only", "warn")
              : cellPill("Control Verified", "ok");
          return {
            raw: c,
            cells: [
              el("div", null, el("strong", { text: c.title }), el("div", { class: "mono", style: "color:var(--muted)", text: c.id })),
              liveOk ? liveStatusPill(liveCtrls[c.id]) : el("span", { class: "pill pill-muted", text: "Static" }),
              String((c.checks || []).length),
              proofBadge,
              Object.keys(c.frameworks || {}).map((f) => f.toUpperCase()).join(", "),
            ],
          };
        }),
        {
          onRowClick: (c) => {
            openModal(`${c.title} (${c.id})`, el("div", null,
              el("p", { style: "margin-top:0;color:var(--text-soft)", text: c.objective }),
              el("strong", { text: "Regulatory Framework Mappings" }),
              el("pre", { class: "code-box", text: JSON.stringify(c.frameworks, null, 2) }),
              el("strong", { style: "display:block;margin-top:12px", text: `Automated Checks (${(c.checks || []).length})` }),
              (c.checks || []).length ? buildTable(["Check ID", "Live", "Proves", "Description"],
                c.checks.map((chk) => [
                  cellMono(chk.id),
                  liveOk ? liveStatusPill(liveChks[`${c.id}:${chk.id}`]) : el("span", { class: "pill pill-muted", text: "—" }),
                  el("span", { class: `pill ${chk.proves === "tool" ? "pill-warn" : "pill-ok"}`, text: chk.proves }),
                  chk.description,
                ]))
                : el("div", { class: "card-sub", text: "Manual attestation / control-calendar duty." }),
            ), [el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal })]);
          },
        },
      ),
    );
    slot.appendChild(tblCard);
  } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
}

