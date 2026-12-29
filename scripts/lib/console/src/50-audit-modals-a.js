function cellMono(text, strong = false) {
  return el(strong ? "strong" : "span", { class: "mono", text: String(text ?? "—") });
}

function cellPill(text, tone = "info") {
  return el("span", { class: `pill pill-${tone}`, text: String(text ?? "") });
}

function renderAuditKpiTable(slot, kpis, headers, rows, mapRow, emptyText, emptyTone = "info") {
  slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" }, ...kpis));
  slot.appendChild(rows.length
    ? buildTable(headers, rows.map(mapRow))
    : el("div", { class: `callout ${emptyTone}`, text: emptyText }));
}

function openMetricTableAuditModal(title, desc, path, slug, headers, emptyText, kpiFn) {
  openLiveAuditModal(title, desc, path, slug, (slot, res) => {
    const sm = res.summary || {};
    renderAuditKpiTable(slot, kpiFn(sm, res), headers, res.metrics || [],
      (m) => [cellMono(m.metric, true), cellPill(m.value)], emptyText);
  });
}

function openLiveAuditModal(title, loadingText, apiPath, exportSlug, renderBody) {
  let latestPayload = null;
  let prevSummary = null;
  const metaBar = el("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;font-size:11px;color:var(--muted)" },
    el("span", { class: "mono", text: `GET ${apiPath}` }),
    cellMono("fetching…"),
  );
  const deltaBar = el("div", { class: "mono", style: "display:none;font-size:11px;margin-bottom:8px;padding:4px 8px;border-radius:6px;background:rgba(106,51,166,0.12);color:var(--text)" });
  const bodySlot = el("div", { class: "card-sub", text: loadingText });
  const rawPre = el("pre", { class: "mono", style: "display:none;max-height:55vh;overflow:auto;font-size:11px;padding:10px;border-radius:8px;background:rgba(0,0,0,0.28);white-space:pre-wrap;word-break:break-word" });
  let showRaw = false;
  const wrap = el("div", {}, metaBar, deltaBar, bodySlot, rawPre);
  const load = async () => {
    const t0 = Date.now();
    bodySlot.textContent = loadingText;
    if (metaBar.lastChild) metaBar.lastChild.textContent = "fetching…";
    try {
      const res = await apiGet(apiPath);
      const rttMs = Date.now() - t0;
      const nextSummary = (res && typeof res.summary === "object" && res.summary) ? res.summary : null;
      if (prevSummary && nextSummary) {
        const diffs = [];
        Object.keys(nextSummary).forEach((k) => {
          if (typeof nextSummary[k] === "object") return;
          if (prevSummary[k] !== nextSummary[k]) diffs.push(`${k}: ${prevSummary[k]} → ${nextSummary[k]}`);
        });
        deltaBar.style.display = "block";
        deltaBar.textContent = diffs.length ? `Δ Since last refresh (${diffs.length}): ${diffs.slice(0, 4).join(" · ")}` : "Δ Since last refresh: zero summary changes";
      }
      if (nextSummary) prevSummary = Object.assign({}, nextSummary);
      latestPayload = res;
      rawPre.textContent = JSON.stringify(res, null, 2);
      if (metaBar.lastChild) metaBar.lastChild.textContent = `live · ${rttMs}ms`;
      bodySlot.textContent = "";
      renderBody(bodySlot, res);
      const tbl = bodySlot.querySelector && bodySlot.querySelector("table");
      if (tbl && tbl.tBodies && tbl.tBodies[0] && tbl.tBodies[0].rows) {
        const tbody = tbl.tBodies[0];
        if (tbl.tHead && tbl.tHead.rows && tbl.tHead.rows[0] && tbody.rows.length >= 2) {
          const ths = Array.from(tbl.tHead.rows[0].cells);
          let sortCol = -1;
          let sortAsc = true;
          ths.forEach((th, idx) => {
            const baseLabel = th.textContent || "";
            th.style.cursor = "pointer";
            th.title = "Click to sort column";
            th.addEventListener("click", () => {
              sortAsc = sortCol === idx ? !sortAsc : true;
              sortCol = idx;
              const rowsNow = Array.from(tbody.rows);
              rowsNow.sort((a, b) => {
                const ta = ((a.cells[idx] && a.cells[idx].textContent) || "").trim();
                const tb = ((b.cells[idx] && b.cells[idx].textContent) || "").trim();
                const na = parseFloat(ta.replace(/[^0-9.\-]/g, ""));
                const nb = parseFloat(tb.replace(/[^0-9.\-]/g, ""));
                const cmp = (!Number.isNaN(na) && !Number.isNaN(nb) && /^[0-9.\-\s%]+/.test(ta) && /^[0-9.\-\s%]+/.test(tb))
                  ? (na - nb)
                  : ta.localeCompare(tb, undefined, { numeric: true, sensitivity: "base" });
                return sortAsc ? cmp : -cmp;
              });
              rowsNow.forEach((r) => tbody.appendChild(r));
              ths.forEach((h, i) => {
                const orig = h.dataset ? (h.dataset.sortLabel || h.textContent || "") : "";
                if (h.dataset && !h.dataset.sortLabel) h.dataset.sortLabel = orig;
                h.textContent = i === idx ? `${h.dataset.sortLabel} ${sortAsc ? "▲" : "▼"}` : h.dataset.sortLabel;
              });
            });
            if (th.dataset) th.dataset.sortLabel = baseLabel;
          });
        }
        if (tbody.rows.length >= 6) {
          const allRows = Array.from(tbody.rows);
          const fCount = el("span", { class: "mono", style: "font-size:11px;color:var(--muted)", text: `${allRows.length}/${allRows.length} rows` });
          const fInp = el("input", { class: "input", type: "search", style: "flex:1;max-width:340px;padding:4px 8px;font-size:12px", placeholder: `Filter ${allRows.length} rows (click headers to sort)…` });
          fInp.addEventListener("input", () => {
            const fq = fInp.value.trim().toLowerCase();
            let shown = 0;
            allRows.forEach((tr) => {
              const match = !fq || (tr.textContent || "").toLowerCase().includes(fq);
              tr.style.display = match ? "" : "none";
              if (match) shown += 1;
            });
            fCount.textContent = `${shown}/${allRows.length} rows`;
          });
          const fCsvBtn = el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "CSV Visible",
            title: "Export currently filtered and sorted rows to CSV",
            onclick: () => {
              const hdrs = (tbl.tHead && tbl.tHead.rows && tbl.tHead.rows[0])
                ? Array.from(tbl.tHead.rows[0].cells).map((h) => (h.dataset && h.dataset.sortLabel) || (h.textContent || "").trim())
                : [];
              const visRows = Array.from(tbody.rows)
                .filter((tr) => tr.style.display !== "none")
                .map((tr) => Array.from(tr.cells).map((td) => (td.textContent || "").trim()));
              downloadCsv(`${exportSlug}-filtered.csv`, hdrs, visRows);
              toast(`Exported ${visRows.length} visible row(s) to CSV`, "ok");
            },
          });
          const fBar = el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px" }, fInp, fCount, fCsvBtn);
          if (tbl.parentNode) tbl.parentNode.insertBefore(fBar, tbl);
        }
      }
    } catch (e) {
      if (metaBar.lastChild) metaBar.lastChild.textContent = "error";
      bodySlot.textContent = "";
      bodySlot.appendChild(renderActionableError(e));
    }
  };
  let autoTimer = null;
  const stopAuto = () => {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
    }
  };
  const autoBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Auto: Off",
    onclick: () => {
      if (autoTimer) {
        stopAuto();
        autoBtn.textContent = "Auto: Off";
        autoBtn.className = "btn btn-sm";
      } else {
        autoBtn.textContent = "Auto: 15s";
        autoBtn.className = "btn btn-sm btn-primary";
        autoTimer = setInterval(() => {
          if (!wrap.isConnected) {
            stopAuto();
            return;
          }
          load();
        }, 15000);
      }
    },
  });
  const rawBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Raw JSON (J)",
    title: "Toggle Raw JSON / Formatted view (keyboard shortcut: J)",
    onclick: () => {
      showRaw = !showRaw;
      bodySlot.style.display = showRaw ? "none" : "";
      rawPre.style.display = showRaw ? "block" : "none";
      rawBtn.textContent = showRaw ? "Formatted (J)" : "Raw JSON (J)";
      rawBtn.className = showRaw ? "btn btn-sm btn-primary" : "btn btn-sm";
    },
  });
  const copyMdBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Copy MD (C)",
    title: "Copy Markdown summary to clipboard (keyboard shortcut: C)",
    onclick: async () => {
      if (!latestPayload) return;
      const sm = latestPayload.summary || {};
      const lines = [
        `### ${title}`,
        `- **Endpoint:** \`GET ${apiPath}\``,
        `- **Checked At:** ${latestPayload.checkedAt || new Date().toISOString()}`,
      ];
      Object.entries(sm).forEach(([k, v]) => {
        lines.push(`- **${k}:** ${typeof v === "object" ? JSON.stringify(v) : v}`);
      });
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(lines.join("\n"));
          toast("Markdown summary copied to clipboard", "ok");
        }
      } catch (_err) {
        toast("Clipboard unavailable in this browser context", "warn");
      }
    },
  });
  const exportCsvBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Export CSV (V)",
    title: "Download live audit CSV table (keyboard shortcut: V)",
    onclick: () => {
      if (!latestPayload || typeof latestPayload !== "object") return;
      const arrEntry = Object.entries(latestPayload).find(([, v]) => Array.isArray(v) && v.length > 0 && v[0] && typeof v[0] === "object");
      if (!arrEntry) {
        toast("No tabular rows in this audit — use Export JSON", "info");
        return;
      }
      const rowsArr = arrEntry[1];
      const cols = Array.from(new Set(rowsArr.flatMap((r) => Object.keys(r || {}))));
      const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      downloadCsv(`swirl-${exportSlug}-${ts}.csv`, cols, rowsArr.map((r) => cols.map((c) => {
        const val = r[c];
        return typeof val === "object" && val !== null ? JSON.stringify(val) : (val == null ? "" : String(val));
      })));
      toast(`Exported swirl-${exportSlug}.csv (${rowsArr.length} rows)`, "ok");
    },
  });
  const exportJsonBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Export JSON (E)",
    title: "Download live audit JSON (keyboard shortcut: E)",
    onclick: () => {
      if (!latestPayload) return;
      const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      downloadFile(`swirl-${exportSlug}-${ts}.json`, JSON.stringify(latestPayload, null, 2), "application/json");
      toast(`Exported swirl-${exportSlug}.json`, "ok");
    },
  });
  if (typeof window !== "undefined") {
    window._swirlActiveAuditReload = () => {
      if (!wrap.isConnected) return false;
      load();
      return true;
    };
    window._swirlActiveAuditToggleRaw = () => {
      if (!wrap.isConnected) return false;
      rawBtn.click();
      return true;
    };
    window._swirlActiveAuditCopyMd = () => {
      if (!wrap.isConnected) return false;
      copyMdBtn.click();
      return true;
    };
    window._swirlActiveAuditExportJson = () => {
      if (!wrap.isConnected) return false;
      exportJsonBtn.click();
      return true;
    };
    window._swirlActiveAuditExportCsv = () => {
      if (!wrap.isConnected) return false;
      exportCsvBtn.click();
      return true;
    };
    window._swirlActiveAuditFocusFilter = () => {
      if (!wrap.isConnected) return false;
      const inp = slot.querySelector('input[type="search"]');
      if (!inp) return false;
      inp.focus();
      inp.select();
      return true;
    };
    window._swirlActiveAuditBackHub = () => {
      if (!wrap.isConnected) return false;
      stopAuto();
      closeModal();
      openDiagnosticsHubModal();
      return true;
    };
    window._swirlActiveAuditToggleAuto = () => {
      if (!wrap.isConnected) return false;
      autoBtn.click();
      return true;
    };
    window._swirlActiveAuditCopyCurl = () => {
      if (!wrap.isConnected) return false;
      copyCurlBtn.click();
      return true;
    };
    window._swirlActiveAuditCopyJson = () => {
      if (!wrap.isConnected) return false;
      copyJsonBtn.click();
      return true;
    };
  }
  const copyJsonBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Copy JSON (O)",
    title: "Copy full live audit JSON to clipboard (keyboard shortcut: O)",
    onclick: async () => {
      if (!latestPayload) return;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(JSON.stringify(latestPayload, null, 2));
          toast("Live audit JSON copied to clipboard", "ok");
        }
      } catch (_err) {
        toast("Clipboard unavailable in this browser context", "warn");
      }
    },
  });
  const copyCurlBtn = el("button", {
    class: "btn btn-sm",
    type: "button",
    text: "Copy cURL (U)",
    title: "Copy API cURL command to clipboard (keyboard shortcut: U)",
    onclick: async () => {
      const origin = (typeof window !== "undefined" && window.location && window.location.origin) ? window.location.origin : "";
      const normPath = (API_BASE && apiPath.startsWith(API_BASE + "/")) ? apiPath.slice(API_BASE.length) : apiPath;
      const cmd = `curl -sS -H "Authorization: Bearer $SWIRL_CLOUD_API_KEY" "${origin}${API_BASE}${normPath}"`;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(cmd);
          toast("API cURL command copied to clipboard", "ok");
        }
      } catch (_err) {
        toast("Clipboard unavailable in this browser context", "warn");
      }
    },
  });
  openModal(title, wrap, [
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "← Hub (H)",
      title: "Return to Diagnostics Hub (keyboard shortcut: H)",
      onclick: () => { stopAuto(); closeModal(); openDiagnosticsHubModal(); },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Refresh (R)",
      title: "Refresh live audit data (keyboard shortcut: R)",
      onclick: () => load(),
    }),
    autoBtn,
    rawBtn,
    copyCurlBtn,
    copyMdBtn,
    copyJsonBtn,
    exportCsvBtn,
    exportJsonBtn,
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: t("close"), onclick: () => { stopAuto(); closeModal(); } }),
  ]);
  load();
}

function openPriorityAuditModal() {
  openLiveAuditModal("Pod PriorityClasses & Preemption Protection", "Auditing PriorityClasses and running Pod priority protection…", "/v1/live/workloads/priority-audit", "priority-audit", (slot, res) => {
    const sm = res.summary || {};
    const byNs = res.byNamespace || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("PriorityClasses", String(sm.priorityClassesCount || 0), `${sm.runningPodsScanned || 0} running pods scanned`),
      kpiCard("Prioritized Pods", `${sm.prioritizedPct ?? 0}%`, `${sm.prioritizedPodsCount || 0} pods protected`),
    ));
    slot.appendChild(byNs.length ? buildTable(["Namespace", "Pods", "Prioritized", "Max Priority"], byNs.map((n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      `${n.prioritizedPods}/${n.pods}`,
      cellMono(String(n.maxPriority)),
    ])) : el("div", { class: "callout info", text: "No running pods scanned." }));
  });
}

function openLimitRangesAuditModal() {
  openLiveAuditModal("Namespace LimitRange Default Guardrails", "Auditing LimitRange default CPU/RAM guardrails across namespaces…", "/v1/live/cluster/limitranges-audit", "limitranges-audit", (slot, res) => {
    const sm = res.summary || {};
    const lrs = res.limitRanges || [];
    const uncov = res.uncoveredNamespaces || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("LimitRanges / Covered NS", `${sm.limitRangesTotal || 0} / ${sm.coveredNamespacesCount || 0}`, "Namespaces with default limits"),
      kpiCard("Uncovered Workload NS", String(sm.uncoveredWorkloadNamespacesCount || 0), uncov.slice(0, 4).join(", ") || "All covered"),
    ));
    slot.appendChild(lrs.length ? buildTable(["Namespace / LimitRange", "Types", "Default Limits", "Default Requests"], lrs.map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.name}` }),
      (r.types || []).join(", "),
      r.hasDefaultLimits ? "Yes" : "No",
      r.hasDefaultRequests ? "Yes" : "No",
    ])) : el("div", { class: "callout info", text: "No LimitRanges configured." }));
  });
}

function openEsFreshnessModal() {
  openLiveAuditModal("ExternalSecret Sync Freshness & RefreshInterval", "Inspecting ExternalSecret sync freshness and SecretSynced conditions…", "/v1/live/vault/es-freshness", "es-freshness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.externalSecrets || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Synced / Total", `${sm.syncedCount || 0} / ${sm.externalSecretsTotal || 0}`, `${sm.syncHealthPct ?? 100}% healthy`),
      kpiCard("Failed / Never Refreshed", `${sm.failedCount || 0} / ${sm.neverRefreshedCount || 0}`, "Vault -> K8s sync status"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / ExternalSecret", "RefreshInterval", "Last Refresh", "Status"], rows.slice(0, 50).map((e) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${e.namespace}/${e.name}` }),
      cellMono(e.refreshInterval),
      el("span", { class: "mono", style: "font-size:11px", text: e.refreshTime || "never" }),
      el("span", { class: `pill ${e.synced ? "pill-ok" : "pill-err"}`, text: e.synced ? "Synced" : (e.reason || "Failed") }),
    ])) : el("div", { class: "callout info", text: "No ExternalSecrets found." }));
  });
}

function openOomRadarModal() {
  openLiveAuditModal("Container OOMKill & Memory Limit Headroom Radar", "Querying top 20 containers closest to memory limits and recent OOMKills…", "/v1/live/workloads/oom-radar", "oom-radar", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Working-Set %", `${sm.peakMemLimitPct ?? 0}%`, `${sm.over85PctCount || 0} containers >=85% limit`), kpiCard("Recent OOMKills", String(sm.recentOomKilledCount || 0), `${sm.containersSampled || 0} containers profiled`)], ["Namespace / Pod / Container", "Working-Set / Limit %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      el("span", { class: `pill ${c.memLimitPct >= 85 ? "pill-err" : c.memLimitPct >= 70 ? "pill-warn" : "pill-ok"} mono`, text: `${c.memLimitPct}%` }),
    ], "No containers approaching memory limits.", "ok");
  });
}

function openHostKernelActivityModal() {
  openLiveAuditModal("Bare-Metal Kernel Entropy, Context Switches & Forks", "Querying Linux entropy pool, context switches/s, fork rate, interrupts, and runnable/blocked procs…", "/v1/live/host/kernel-activity", "kernel-activity", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Entropy / Procs", `${sm.entropyBits ?? 0} bits`, `Running: ${sm.procsRunning ?? 0} · Blocked: ${sm.procsBlocked ?? 0}`),
      kpiCard("CtxSwitch / Forks / Intr", `${sm.contextSwitchesPerSec ?? 0}/s`, `Forks: ${sm.forksPerSec ?? 0}/s · Intr: ${sm.interruptsPerSec ?? 0}/s`),
    ));
    slot.appendChild(el("div", { class: `callout ${sm.healthy ? "ok" : "warn"}`, text: sm.healthy ? "Bare-metal kernel scheduler, entropy pool, and I/O queue look healthy." : "Investigate elevated blocked processes or low entropy bits." }));
  });
}

function openImageSkewModal() {
  openLiveAuditModal("Workload Image Version Skew Detector", "Checking running Pods for mixed container image versions within the same workload…", "/v1/live/workloads/image-skew", "image-skew", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.skewed || [];
    renderAuditKpiTable(slot, [kpiCard("Pods / Containers Tracked", `${sm.runningPodsScanned || 0} / ${sm.workloadContainersTracked || 0}`, sm.consistent ? "100% version-consistent" : "Mixed versions detected"), kpiCard("Skewed Workloads", String(sm.skewedContainersCount || 0), "Stuck rollouts or skew")], ["Namespace / Workload", "Container", "Distinct Images"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.workload}` }),
      cellMono(r.container),
      el("span", { class: "mono", style: "font-size:11px", text: (r.images || []).join(" | ") }),
    ], `Zero container image version skew across all ${sm.runningPodsScanned || 0} running pods.`, "ok");
  });
}

function openPvcHealthModal() {
  openLiveAuditModal("PersistentVolumeClaim Health & Claimed Capacity", "Auditing Bound/Pending/Lost PVCs and claimed GiB across namespaces…", "/v1/live/storage/pvc-health", "pvc-health", (slot, res) => {
    const sm = res.summary || {};
    const byNs = res.byNamespace || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Bound / Pending / Lost", `${sm.boundCount || 0} / ${sm.pendingCount || 0} / ${sm.lostCount || 0}`, `${sm.pvcsTotal || 0} PVCs · ${sm.rwxCount || 0} RWX`),
      kpiCard("Total Claimed Capacity", `${sm.totalClaimedGiB ?? 0} GiB`, sm.allBound ? "100% PVCs Bound" : "Investigate Pending/Lost PVCs"),
    ));
    slot.appendChild(byNs.length ? buildTable(["Namespace", "PVCs", "Bound", "Claimed GiB"], byNs.map((n) => [
      cellMono(n.namespace, true),
      String(n.pvcs),
      `${n.bound}/${n.pvcs}`,
      `${n.claimedGiB} GiB`,
    ])) : el("div", { class: "callout info", text: "No PVCs found." }));
  });
}

function openEdgeLatencyModal() {
  openLiveAuditModal("Traefik Edge P50/P95/P99 Latency SLA", "Querying Traefik 5m latency percentiles and slowest backend services…", "/v1/live/routing/edge-latency", "edge-latency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    renderAuditKpiTable(slot, [kpiCard("Edge P50 / P95", `${sm.p50Ms ?? "—"} / ${sm.p95Ms ?? "—"} ms`, "5m rolling histogram"), kpiCard("Edge P99", sm.p99Ms != null ? `${sm.p99Ms} ms` : "—", `${sm.servicesProfiled || 0} active backends`)], ["Traefik Backend Service", "P95 Latency"], rows, (s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: s.service }),
      el("span", { class: `pill ${s.p95Ms >= 1000 ? "pill-warn" : "pill-ok"} mono`, text: `${s.p95Ms} ms` }),
    ], "No Traefik backend latency buckets recorded in the last 5m.");
  });
}

function openPromRulesHealthModal() {
  openLiveAuditModal("Prometheus Alerting & Recording Rules Health", "Inspecting every loaded Prometheus rule group for evaluation errors and states…", "/v1/live/prometheus/rules-health", "prom-rules-health", (slot, res) => {
    const sm = res.summary || {};
    const bad = res.unhealthyRules || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Rules Loaded", String(sm.rulesTotal || 0), `${sm.alertingRules || 0} alerting · ${sm.recordingRules || 0} recording (${sm.groupsCount || 0} groups)`),
      kpiCard("Unhealthy / Firing / Pending", `${sm.unhealthyRulesCount || 0} / ${sm.firingRules || 0} / ${sm.pendingRules || 0}`, sm.allHealthy ? "100% rules evaluating cleanly" : "Fix rule PromQL errors"),
    ));
    slot.appendChild(bad.length ? buildTable(["Group / Rule", "Health", "Last Error"], bad.map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.group} / ${r.name}` }),
      cellPill(r.health, "err"),
      el("span", { class: "mono", style: "font-size:11px", text: r.lastError }),
    ])) : el("div", { class: "callout ok", text: `All ${sm.rulesTotal || 0} Prometheus alerting & recording rules evaluated with health=ok.` }));
  });
}

function openHostThermalsFdsModal() {
  openLiveAuditModal("Bare-Metal Thermal Sensors & FD Headroom", "Querying hardware temperature sensors (C) and kernel file-descriptor headroom…", "/v1/live/host/thermals-fds", "thermals-fds", (slot, res) => {
    const sm = res.summary || {};
    const sensors = res.sensors || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Peak Temp / Sensors", sm.peakTempCelsius != null ? `${sm.peakTempCelsius} °C` : "—", `${sm.sensorsCount || 0} hwmon sensors`),
      kpiCard("Kernel FD Used", `${sm.fdUsedPct ?? 0}%`, `${sm.fdAllocated || 0} / ${sm.fdMaximum || 0} FDs`),
    ));
    slot.appendChild(sensors.length ? buildTable(["Chip", "Sensor", "Temperature"], sensors.map((s) => [
      cellMono(s.chip, true),
      cellMono(s.sensor),
      el("span", { class: `pill ${s.tempCelsius >= 80 ? "pill-err" : s.tempCelsius >= 65 ? "pill-warn" : "pill-ok"} mono`, text: `${s.tempCelsius} °C` }),
    ])) : el("div", { class: "callout info", text: "No hwmon thermal sensors exposed on this host; FD metrics healthy." }));
  });
}

function openNodeShareModal() {
  openLiveAuditModal("Top 20 Pods by Cluster Allocatable Share", "Computing top 20 pods consuming the largest share of cluster CPU & RAM requests…", "/v1/live/workloads/node-share", "node-share", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.topPods || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster Allocatable", `${sm.allocatableCpuCores ?? 0} cores`, `${sm.allocatableMemGiB ?? 0} GiB RAM`), kpiCard("Peak Single-Pod Share", `${sm.topPodMaxSharePct ?? 0}%`, `${sm.runningPodsScanned || 0} running pods scanned`)], ["Namespace / Pod", "CPU Req (%)", "RAM Req (%)"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      `${p.cpuReqCores}c (${p.cpuSharePct}%)`,
      `${p.memReqGiB} GiB (${p.memSharePct}%)`,
    ], "No running pods scanned.");
  });
}

function openSchedulingPinsModal() {
  openLiveAuditModal("Pod Hostname Pins & NodeSelector Audit", "Scanning running Pods for hostname pins, nodeSelectors, and custom tolerations…", "/v1/live/workloads/scheduling-pins", "scheduling-pins", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pinnedPods || [];
    renderAuditKpiTable(slot, [kpiCard("Hostname Pinned Pods", String(sm.hostnamePinnedCount || 0), sm.portable ? "Multi-node portable" : "Hard hostname pins found"), kpiCard("NodeSelectors / Tolerations", `${sm.withNodeSelectorCount || 0} / ${sm.withCustomTolerationsCount || 0}`, `of ${sm.runningPodsScanned || 0} running pods`)], ["Namespace / Pod", "Hostname Pin", "NodeSelector"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      el("span", { class: `pill ${r.hostnamePinned ? "pill-warn" : "pill-info"}`, text: r.hostnamePinned ? "Pinned" : "Selector" }),
      el("span", { class: "mono", style: "font-size:11px", text: JSON.stringify(r.nodeSelector || {}) }),
    ], "Zero hard-pinned pods; workloads are portable across nodes.", "ok");
  });
}

function openPromWalHealthModal() {
  openLiveAuditModal("Prometheus TSDB WAL & Compaction Health", "Checking Prometheus WAL corruptions, compaction failures, and storage blocks…", "/v1/live/prometheus/wal-health", "prom-wal-health", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("WAL Corruptions / Failures", `${sm.walCorruptions || 0} / ${sm.compactionsFailed || 0}`, `Head trunc fails: ${sm.headTruncationsFailed || 0}`),
      kpiCard("TSDB Blocks / 24h Compactions", `${sm.storageBlocksGiB ?? 0} GiB`, `${sm.compactions24h || 0} compactions (24h)`),
    ));
    slot.appendChild(el("div", { class: `callout ${sm.healthy ? "ok" : "err"}`, text: sm.healthy ? "Prometheus TSDB WAL and compaction pipeline are 100% healthy." : "Investigate TSDB WAL corruption or compaction failures immediately." }));
  });
}

function openNetpolMatrixModal() {
  openLiveAuditModal("Zero-Trust NetworkPolicy Namespace Matrix", "Building per-namespace NetworkPolicy Ingress & Egress enforcement matrix…", "/v1/live/network/netpol-matrix", "netpol-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Policies", String(sm.policiesTotal || 0), `${sm.coveredNamespacesCount || 0}/${sm.namespacesTotal || 0} namespaces covered`), kpiCard("Egress-Controlled NS", String(sm.egressControlledNamespacesCount || 0), "Zero-trust egress enforcement")], ["Namespace", "Policies", "Ingress", "Egress"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.policiesCount),
      String(n.ingressPolicies),
      String(n.egressPolicies),
    ], "No namespaces found.");
  });
}

function openGitLabCiQueueModal() {
  openLiveAuditModal("GitLab CI Concurrency & Queue Telemetry", "Querying active GitLab CI pipelines, queued pending jobs, and recent pass rate…", "/v1/live/gitlab/ci-queue", "gitlab-ci-queue", (slot, res) => {
    const sm = res.summary || {};
    const act = res.active || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Running / Queued", `${sm.runningCount || 0} / ${sm.queuedPendingCount || 0}`, `${sm.pipelinesSampled || 0} recent pipelines sampled`),
      kpiCard("Recent CI Pass Rate", `${sm.recentSuccessRatePct ?? 100}%`, "Across visible projects"),
    ));
    slot.appendChild(act.length ? buildTable(["Project", "Pipeline", "Ref", "Status"], act.map((p) => [
      cellMono(p.projectPath || p.projectName || "-", true),
      el("span", { class: "mono", text: `#${p.pipelineId}` }),
      cellMono(p.ref || "-"),
      cellPill(p.status || "-"),
    ])) : el("div", { class: "callout ok", text: "Zero pipelines currently queued or running; runners are idle and ready." }));
  });
}

function openHostNamespacesModal() {
  openLiveAuditModal("CIS 5.2 HostNamespace Sharing & Privileged Audit", "Auditing running Pods for hostNetwork, hostPID, hostIPC, and privileged containers…", "/v1/live/security/host-namespaces", "host-namespaces", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.findings || [];
    renderAuditKpiTable(slot, [kpiCard("Fully Isolated Pods", `${sm.fullyIsolatedPct ?? 100}%`, `of ${sm.runningPodsScanned || 0} running pods`), kpiCard("HostNet / HostPID / Priv", `${sm.hostNetworkCount || 0} / ${sm.hostPidCount || 0} / ${sm.privilegedPodsCount || 0}`, `hostIPC: ${sm.hostIpcCount || 0}`)], ["Namespace / Pod", "Elevated Flags"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      el("span", { class: "pill pill-warn mono", text: (r.flags || []).join(", ") }),
    ], "100% of running pods are isolated from host namespaces and non-privileged.", "ok");
  });
}

function openEvictionsModal() {
  openLiveAuditModal("Pod Evictions, Failed Pods & QoS Breakdown", "Checking Evicted/Failed pods and QoS class distribution across the cluster…", "/v1/live/workloads/evictions", "evictions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.evictedPods || [];
    renderAuditKpiTable(slot, [kpiCard("Evicted / Failed Pods", `${sm.evictedPodsCount || 0} / ${sm.failedPodsCount || 0}`, sm.zeroEvictions ? "Zero pressure evictions" : "Check eviction reasons"), kpiCard("QoS (Guar / Burst / Best)", `${sm.runningGuaranteedCount || 0} / ${sm.runningBurstableCount || 0} / ${sm.runningBestEffortCount || 0}`, "Running pod eviction priority")], ["Namespace / Pod", "Phase / Reason", "Message"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      cellPill(p.reason, "err"),
      el("span", { style: "font-size:11px", text: p.message || "—" }),
    ], "Zero evicted or failed pods in the cluster.", "ok");
  });
}

function openTraefikEntrypointsModal() {
  openLiveAuditModal("Traefik Entrypoint Throughput & Open Connections", "Querying 5m Traefik entrypoint RPS and active open connections…", "/v1/live/routing/entrypoints", "traefik-entrypoints", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.entrypoints || [];
    renderAuditKpiTable(slot, [kpiCard("Edge Throughput (5m)", `${sm.totalRps5m ?? 0} req/s`, `${sm.entrypointsCount || 0} active entrypoints`), kpiCard("Open Edge Connections", String(sm.totalOpenConnections || 0), "Live Traefik sockets")], ["Entrypoint", "Protocol", "5m RPS", "Open Conns"], rows, (e) => [
      cellMono(e.entrypoint, true),
      e.protocol,
      `${e.rps5m}/s`,
      String(e.openConnections),
    ], "No Traefik entrypoint traffic metrics available.");
  });
}

function openPromJobsUpModal() {
  openLiveAuditModal("Prometheus Exporter Availability Matrix by Job", "Computing up vs down scrape target counts across every Prometheus job…", "/v1/live/prometheus/jobs-up", "prom-jobs-up", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Targets Up / Down", `${sm.targetsUpTotal || 0} / ${sm.targetsDownTotal || 0}`, `Across ${sm.jobsTotal || 0} scrape jobs`), kpiCard("Degraded Jobs", String(sm.degradedJobsCount || 0), sm.allUp ? "100% exporters up" : "Investigate down exporters")], ["Scrape Job", "Up", "Down", "Availability"], rows, (j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: j.job }),
      String(j.up),
      String(j.down),
      el("span", { class: `pill ${j.down > 0 ? "pill-err" : "pill-ok"} mono`, text: `${j.upPct}%` }),
    ], "No Prometheus scrape job targets reported.");
  });
}

function openHostNetStackModal() {
  openLiveAuditModal("Bare-Metal Softnet, ARP Cache & Socket Stack", "Querying Linux softnet drop/squeeze rates, ARP cache size, and allocated sockets…", "/v1/live/host/net-stack", "host-net-stack", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Softnet Drops / Squeezed", `${sm.softnetDroppedPerSec ?? 0}/s`, `Squeezed: ${sm.softnetSqueezedPerSec ?? 0}/s`),
      kpiCard("Sockets Used / ARP Entries", `${sm.socketsUsed || 0}`, `ARP cache: ${sm.arpEntries || 0} entries`),
    ));
    slot.appendChild(el("div", { class: `callout ${sm.healthy ? "ok" : "warn"}`, text: sm.healthy ? "Zero softnet packet drops on the bare-metal Linux network stack." : "Investigate non-zero softnet packet drops (tune net.core.netdev_budget)." }));
  });
}

function openPullSecretsModal() {
  openLiveAuditModal("Zero-Secret ImagePullSecrets Inventory", "Scanning running Pods for imagePullSecrets names (Secret data never read)…", "/v1/live/security/pull-secrets", "pull-secrets", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pullSecrets || [];
    renderAuditKpiTable(slot, [kpiCard("Pods With PullSecrets", `${sm.podsWithPullSecrets || 0} / ${sm.runningPodsScanned || 0}`, "Running pods scanned"), kpiCard("Distinct PullSecrets", String(sm.distinctPullSecrets || 0), "Names only — zero Secret reads")], ["Namespace", "PullSecret Name", "Pods Referencing"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(r.secretName),
      String(r.podCount),
    ], "No explicit imagePullSecrets declared on running Pods.");
  });
}

function openDaemonSetsAuditModal() {
  openLiveAuditModal("DaemonSet Node Coverage & Readiness Audit", "Auditing cluster DaemonSets for 100% node scheduling and readiness…", "/v1/live/workloads/daemonsets-audit", "daemonsets-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.daemonSets || [];
    renderAuditKpiTable(slot, [kpiCard("DaemonSets / Degraded", `${sm.daemonSetsTotal || 0} / ${sm.degradedCount || 0}`, sm.allHealthy ? "100% node agents ready" : "Degraded DaemonSets detected"), kpiCard("Misscheduled Pods", String(sm.misscheduledTotal || 0), "Node affinity / taint checks")], ["Namespace / DaemonSet", "Ready / Desired", "Strategy", "Status"], rows, (d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.name}` }),
      `${d.ready} / ${d.desired}`,
      d.strategy,
      el("span", { class: `pill ${d.healthy ? "pill-ok" : "pill-err"}`, text: d.healthy ? "Healthy" : "Degraded" }),
    ], "No DaemonSets found.");
  });
}

function openStatefulSetsAuditModal() {
  openLiveAuditModal("StatefulSet PVC Retention & Readiness Audit", "Auditing StatefulSets for PVC retention policies (Retain vs Delete) and readiness…", "/v1/live/workloads/statefulsets-audit", "statefulsets-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.statefulSets || [];
    renderAuditKpiTable(slot, [kpiCard("StatefulSets / Unready", `${sm.statefulSetsTotal || 0} / ${sm.unreadyCount || 0}`, sm.allReady ? "All StatefulSets ready" : "Unready StatefulSets"), kpiCard("Auto-Delete PVC Policies", String(sm.autoDeletePvcPolicyCount || 0), "Retain recommended for datastores")], ["Namespace / StatefulSet", "Replicas", "WhenDeleted / Scaled", "VCTs"], rows, (s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.name}` }),
      el("span", { class: `pill ${s.ready ? "pill-ok" : "pill-err"} mono`, text: s.replicas }),
      `${s.whenDeleted} / ${s.whenScaled}`,
      String(s.volumeClaimTemplates),
    ], "No StatefulSets found.");
  });
}

function openPromRuntimeModal() {
  openLiveAuditModal("Prometheus Server Go Runtime & RSS Health", "Querying Prometheus goroutines, RSS MiB, GC pause rate, and active queries…", "/v1/live/prometheus/runtime-health", "prom-runtime", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("RSS Memory / Goroutines", `${sm.rssMiB ?? 0} MiB`, `${sm.goroutines || 0} goroutines`),
      kpiCard("GC Pause / Active Queries", `${sm.gcPauseMsPerSec ?? 0} ms/s`, `${sm.activeQueries || 0} / ${sm.maxConcurrentQueries || 20} concurrent`),
    ));
    slot.appendChild(el("div", { class: `callout ${sm.healthy ? "ok" : "warn"}`, text: sm.healthy ? "Prometheus Go runtime, GC pause rate, and query concurrency are healthy." : "Elevated Prometheus GC pressure detected." }));
  });
}

function openHostRoMountsModal() {
  openLiveAuditModal("Bare-Metal Read-Only Remount & Disk Error Guard", "Checking persistent ext4/xfs bare-metal mounts for read-only remounts or device errors…", "/v1/live/host/ro-mounts", "host-ro-mounts", (slot, res) => {
    const sm = res.summary || {};
    const bad = res.readonlyMounts || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Read-Only Remounts", String(sm.readonlyRemountsCount || 0), `${sm.filesystemsMonitored || 0} persistent mounts checked`),
      kpiCard("Filesystem Device Errors", String(sm.deviceErrorsTotal || 0), sm.healthy ? "Zero disk mount errors" : "URGENT: Check dmesg / NVMe!"),
    ));
    slot.appendChild(bad.length ? buildTable(["Mountpoint", "FSType", "Device"], bad.map((m) => [
      cellMono(m.mountpoint, true),
      m.fstype,
      el("span", { class: "pill pill-err mono", text: m.device }),
    ])) : el("div", { class: "callout ok", text: `All ${sm.filesystemsMonitored || 0} persistent bare-metal filesystems are mounted read-write with zero device errors.` }));
  });
}

function openTerminatingPodsModal() {
  openLiveAuditModal("Stuck Terminating & Pending Pods Detector", "Scanning cluster Pods for deletionTimestamp finalizer hangs and Pending scheduling blocks…", "/v1/live/workloads/terminating-pods", "terminating-pods", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.stuckPods || [];
    renderAuditKpiTable(slot, [kpiCard("Terminating / Pending", `${sm.terminatingCount || 0} / ${sm.pendingCount || 0}`, sm.clean ? "Zero stuck pods" : "Action needed"), kpiCard("Total Cluster Pods", String(sm.podsTotal || 0), "Live pod lifecycle audit")], ["Namespace / Pod", "Issue", "Detail"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      cellPill(p.issue, "err"),
      el("span", { style: "font-size:11px", text: p.detail }),
    ], `Zero stuck Terminating or Pending pods across all ${sm.podsTotal || 0} cluster pods.`, "ok");
  });
}

function openIngressPortsModal() {
  openLiveAuditModal("Ingress PathType & Port Hygiene Audit", "Auditing Ingress pathTypes and named vs numeric service port backends…", "/v1/live/routing/ingress-ports", "ingress-ports", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byPathType || [];
    renderAuditKpiTable(slot, [kpiCard("Ingresses / Path Rules", `${sm.ingressesScanned || 0} / ${sm.pathRulesTotal || 0}`, `ImplSpecific: ${sm.implementationSpecificCount || 0}`), kpiCard("Named / Numeric Ports", `${sm.namedPortBackends || 0} / ${sm.numericPortBackends || 0}`, "Backend port bindings")], ["PathType", "Rules Count"], rows, (r) => [
      cellMono(r.pathType, true),
      String(r.count),
    ], "No Ingress path rules found.");
  });
}

function openBackupRpoModal() {
  openLiveAuditModal("Longhorn 26-Hour Off-Site Backup RPO Watchdog", "Checking Longhorn BackupVolume lastBackupAt freshness against 26h RPO target…", "/v1/live/storage/backup-rpo", "backup-rpo", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.backupVolumes || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("26h RPO Compliance", `${sm.rpoCompliancePct ?? 100}%`, `${sm.within26hRpoCount || 0} fresh / ${sm.breaching26hRpoCount || 0} breaching`),
      kpiCard("Oldest Backup Age", `${sm.maxBackupAgeHours ?? 0} h`, `${sm.backupVolumesTotal || 0} backup volumes`),
    ));
    slot.appendChild(rows.length ? buildTable(["Volume", "Age (h)", "Stored GiB", "RPO Status"], rows.slice(0, 40).map((b) => [
      el("strong", { class: "mono", style: "font-size:11px", text: b.volume }),
      b.ageHours != null ? `${b.ageHours}h` : "never",
      `${b.dataStoredGiB} GiB`,
      el("span", { class: `pill ${b.rpoBreach26h ? "pill-warn" : "pill-ok"}`, text: b.rpoBreach26h ? "Stale (>26h)" : "Fresh" }),
    ])) : el("div", { class: "callout info", text: "No Longhorn BackupVolumes found." }));
  });
}

function openPromRuleGroupsModal() {
  openLiveAuditModal("Prometheus Rule Group Interval Budget Profiler", "Profiling rule group evaluationTime vs interval budget %…", "/v1/live/prometheus/rule-groups", "prom-rule-groups", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.groups || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Interval Budget", `${sm.maxBudgetPct ?? 0}%`, `${sm.groupsTotal || 0} groups loaded`), kpiCard("Groups >= 50% Budget", String(sm.over50PctBudgetCount || 0), "Headroom before missed evals")], ["Rule Group", "Rules", "Eval / Interval", "Budget %"], rows, (g) => [
      el("strong", { class: "mono", style: "font-size:11px", text: g.name }),
      String(g.rulesCount),
      `${g.evalMs}ms / ${g.intervalSeconds}s`,
      el("span", { class: `pill ${g.intervalBudgetPct >= 50 ? "pill-warn" : "pill-ok"} mono`, text: `${g.intervalBudgetPct}%` }),
    ], "No Prometheus rule groups reported.");
  });
}

function openHostOomWatchdogModal() {
  openLiveAuditModal("Bare-Metal 7-Day Kernel OOM & Slab Watchdog", "Querying 7-day Linux kernel OOM kills, slab/reclaimable GiB, kernel stack & page tables…", "/v1/live/host/oom-watchdog", "host-oom-watchdog", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Kernel OOM Kills (7d)", String(sm.kernelOomKills7d || 0), sm.healthy ? "Zero bare-metal OOM kills" : "Investigate host memory pressure!"),
      kpiCard("Slab / Reclaimable", `${sm.slabGiB ?? 0} / ${sm.slabReclaimableGiB ?? 0} GiB`, `KStack: ${sm.kernelStackMiB ?? 0} MiB · PageTbl: ${sm.pageTablesMiB ?? 0} MiB`),
    ));
  });
}

function openContainerStatesModal() {
  openLiveAuditModal("Live ContainerStatuses Triage", "Inspecting live containerStatuses across all non-completed Pods…", "/v1/live/workloads/container-states", "container-states", (slot, res) => {
    const sm = res.summary || {};
    const bad = res.nonRunning || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Running / Unready", `${sm.runningContainers || 0} / ${sm.runningNotReadyCount || 0}`, sm.allHealthy ? "100% containers healthy" : "Triage non-running containers"),
      kpiCard("Waiting / Terminated", `${sm.waitingContainers || 0} / ${sm.terminatedContainers || 0}`, "CrashLoop / ImagePull / Exit"),
    ));
    slot.appendChild(bad.length ? buildTable(["Namespace / Pod / Container", "State", "Reason", "Restarts"], bad.map((c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      cellPill(c.state, "err"),
      el("span", { class: "mono", style: "font-size:11px", text: c.reason }),
      String(c.restarts),
    ])) : el("div", { class: "callout ok", text: `All ${sm.runningContainers || 0} live containers are Running and Ready.` }));
  });
}

function openArgoSyncPoliciesModal() {
  openLiveAuditModal("Argo CD Application Sync Policies & Drift", "Auditing Argo CD Applications for Synced/Healthy status and auto-sync policies…", "/v1/live/argocd/sync-policies", "argocd-sync-policies", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.applications || [];
    renderAuditKpiTable(slot, [kpiCard("Synced / Healthy", `${sm.syncedCount || 0} / ${sm.healthyCount || 0}`, `of ${sm.applicationsTotal || 0} Argo CD apps`), kpiCard("Auto-Sync Enabled", String(sm.autoSyncCount || 0), sm.allSyncedAndHealthy ? "100% GitOps converged" : "Drift or degraded app detected")], ["Application", "Namespace", "Sync", "Health", "Rev"], rows, (a) => [
      cellMono(a.name, true),
      cellMono(a.namespace),
      el("span", { class: `pill ${a.syncStatus === "Synced" ? "pill-ok" : "pill-warn"}`, text: a.syncStatus }),
      el("span", { class: `pill ${a.healthStatus === "Healthy" ? "pill-ok" : "pill-err"}`, text: a.healthStatus }),
      el("span", { class: "mono", style: "font-size:11px", text: a.revision || "—" }),
    ], "No Argo CD applications returned.");
  });
}

function openServiceAffinityModal() {
  openLiveAuditModal("Service SessionAffinity & Dual-Stack Audit", "Scanning cluster Services for sessionAffinity, internalTrafficPolicy, and ipFamilies…", "/v1/live/routing/service-affinity", "service-affinity", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Services / ClientIP Affinity", `${sm.servicesTotal || 0} / ${sm.clientIpAffinityCount || 0}`, `Local traffic policy: ${sm.localTrafficPolicyCount || 0}`),
      kpiCard("Dual-Stack Services", String(sm.dualStackCount || 0), "IPv4/IPv6 ipFamilies"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Service", "Type", "Affinity", "TrafficPolicy", "IP"], rows.slice(0, 50).map((s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.service}` }),
      s.type,
      s.sessionAffinity,
      s.internalTrafficPolicy,
      cellMono(s.ipFamilies),
    ])) : el("div", { class: "callout info", text: "No Services found." }));
  });
}

function openAmResourcesModal() {
  openLiveAuditModal("Alertmanager Server Resources & Cluster", "Querying Alertmanager RSS memory, Go goroutines, cluster members, and HTTP RPS…", "/v1/live/alerts/am-resources", "am-resources", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("RSS Memory / Goroutines", `${sm.rssMiB ?? 0} MiB`, `${sm.goroutines || 0} goroutines`),
      kpiCard("Cluster Members / RPS", `${sm.clusterMembers || 1} member(s)`, `${sm.httpRps5m ?? 0} req/s (5m)`),
    ));
  });
}

function openHostCpuFreqModal() {
  openLiveAuditModal("Bare-Metal CPU Frequency & Thermal Throttle Watchdog", "Querying live CPU scaling frequency MHz vs turbo max and 24h hardware throttle counts…", "/v1/live/host/cpu-freq", "host-cpu-freq", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg Clock / Turbo Max", `${sm.avgFreqMHz ?? 0} MHz`, sm.maxTurboMHz ? `Max turbo: ${sm.maxTurboMHz} MHz` : "Scaling freq"),
      kpiCard("24h Core / Pkg Throttles", `${sm.coreThrottles24h || 0} / ${sm.packageThrottles24h || 0}`, sm.thermalThrottleFree ? "Zero hardware thermal throttling" : "Inspect chassis cooling!"),
    ));
  });
}

function openPullErrorsModal() {
  openLiveAuditModal("Warning Event Forensics (Pull/Mount/Scheduling)", "Scanning Kubernetes Warning events for ImagePull, Scheduling, Mount & Probe failures…", "/v1/live/workloads/pull-errors", "pull-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.events || [];
    renderAuditKpiTable(slot, [kpiCard("Failure Warning Events", String(sm.failureEventsCount || 0), sm.clean ? "Zero active failure warnings" : `${sm.totalOccurrences || 0} total occurrences`), kpiCard("Distinct Reasons", String(Object.keys(sm.byReason || {}).length), "ErrImagePull / FailedMount / BackOff")], ["Namespace / Object", "Reason", "Count", "Message"], rows, (e) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${e.namespace}/${e.object}` }),
      el("span", { class: "pill pill-err mono", text: e.reason }),
      String(e.count),
      el("span", { style: "font-size:11px", text: e.message }),
    ], "Zero ImagePull, FailedScheduling, FailedMount, or CrashBackOff warning events.", "ok");
  });
}

function openDeploymentsHealthModal() {
  openLiveAuditModal("Cluster Deployments Rollout & Availability Health", "Auditing all cluster Deployments for unavailable replicas and paused rollouts…", "/v1/live/workloads/deployments-health", "deployments-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Deployments / Degraded", `${sm.deploymentsTotal || 0} / ${sm.degradedCount || 0}`, sm.allHealthy ? "100% Deployments available" : "Inspect degraded Deployments"),
      kpiCard("Paused / Outdated", `${sm.pausedCount || 0} / ${sm.outdatedRolloutsCount || 0}`, "Rollout convergence"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Deployment", "Ready", "Unavailable", "Status"], rows.slice(0, 60).map((d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.name}` }),
      cellMono(d.ready),
      String(d.unavailable),
      el("span", { class: `pill ${d.healthy ? "pill-ok" : "pill-err"}`, text: d.paused ? "Paused" : (d.healthy ? "Healthy" : "Degraded") }),
    ])) : el("div", { class: "callout info", text: "No Deployments found." }));
  });
}

function openBackupsInventoryModal() {
  openLiveAuditModal("Longhorn Off-Site Backup Objects Inventory", "Aggregating Completed vs Failed Longhorn Backup objects across volumes…", "/v1/live/storage/backups-inventory", "backups-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byVolume || [];
    renderAuditKpiTable(slot, [kpiCard("Completed / Failed Backups", `${sm.completedCount || 0} / ${sm.failedCount || 0}`, `${sm.backupsTotal || 0} total (${sm.inProgressCount || 0} running)`), kpiCard("Volumes / Stored Size", `${sm.volumesBackedUp || 0} vols`, `${sm.totalBackupGiB ?? 0} GiB total backups`)], ["Volume", "Backups", "Completed", "Latest Backup"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      String(v.backupsCount),
      String(v.completedCount),
      el("span", { class: "mono", style: "font-size:11px", text: v.latestAt || "—" }),
    ], "No Longhorn Backup objects found.");
  });
}

function openPromQueryErrorsModal() {
  openLiveAuditModal("Prometheus Query Volume, 5xx & TSDB Retention", "Querying 24h PromQL query count, HTTP 5xx errors, and TSDB retention span…", "/v1/live/prometheus/query-errors", "prom-query-errors", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("24h Queries / 5xx Errors", `${sm.queries24h || 0} / ${sm.http5xx24h || 0}`, sm.healthy ? "Zero Prometheus 5xx errors" : "Investigate 5xx errors"),
      kpiCard("On-Disk TSDB Span", `${sm.tsdbRetentionSpanDays ?? 0} days`, "Oldest retained TSDB block"),
    ));
  });
}

function openHostClocksourceModal() {
  openLiveAuditModal("Bare-Metal Clocksource, Kernel & OS Identity", "Checking active Linux kernel clocksource (TSC vs HPET), kernel release, and OS…", "/v1/live/host/clocksource", "host-clocksource", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Clocksource", sm.clocksource || "unknown", sm.optimalTsc ? "Optimal low-latency clocksource" : "Check clocksource fallback"),
      kpiCard("Kernel / Arch", sm.kernelRelease || "—", `${sm.machineArch || ""} · ${sm.osPrettyName || ""}`),
    ));
  });
}

function openCpuUtilizationModal() {
  openLiveAuditModal("FinOps Top 20 CPU Utilization vs Requests", "Profiling top 20 CPU-consuming containers against CPU requests…", "/v1/live/finops/cpu-utilization", "cpu-utilization", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Top-20 CPU Total", `${sm.top20TotalCores ?? 0} cores`, `${sm.containersSampled || 0} containers sampled`), kpiCard("Peak Single Container", `${sm.peakContainerCores ?? 0} cores`, "5m rolling rate")], ["Namespace / Pod / Container", "5m Cores", "Req Cores", "Req Util %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      String(c.cpuCores5m),
      String(c.cpuRequestCores),
      el("span", { class: `pill ${c.reqUtilPct != null && c.reqUtilPct >= 150 ? "pill-warn" : "pill-ok"} mono`, text: c.reqUtilPct != null ? `${c.reqUtilPct}%` : "unset" }),
    ], "No container CPU usage metrics reported.");
  });
}

function openPodNetErrorsModal() {
  openLiveAuditModal("Per-Pod 24h Network Errors & Packet Drops", "Scanning 24h container veth receive/transmit errors and drops…", "/v1/live/network/pod-errors", "pod-net-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Affected Pods (24h)", String(sm.affectedPodsCount || 0), sm.clean ? "Zero pod network drops/errors" : "Investigate veth drops"), kpiCard("Total Errors & Drops", String(sm.totalErrors24h || 0), "RX + TX combined")], ["Namespace / Pod", "Errors + Drops (24h)"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      el("span", { class: "pill pill-warn mono", text: String(p.errorsAndDrops24h) }),
    ], "Zero container network errors or packet drops across all pods in the last 24h.", "ok");
  });
}

function openK3sOverheadModal() {
  openLiveAuditModal("K3s API Server Control-Plane Overhead", "Querying K3s API server RPS, controller workqueues, and memory footprint…", "/v1/live/cluster/k3s-overhead", "k3s-overhead", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("API 5m RPS / Workqueue Depth", `${sm.apiRps5m ?? 0} req/s`, `Queue depth: ${sm.workqueueDepth || 0} · Adds: ${sm.workqueueAddsPerSec ?? 0}/s`),
      kpiCard("Retries / RSS", `${sm.workqueueRetriesPerSec ?? 0}/s`, sm.apiserverRssMiB ? `RSS: ${sm.apiserverRssMiB} MiB` : (sm.healthy ? "Control-plane healthy" : "Inspect queue depth")),
    ));
  });
}

function openNsTopologyModal() {
  openLiveAuditModal("Per-Namespace Network Topology Density", "Aggregating Running Pods, Services, Ingresses, and NetworkPolicies per namespace…", "/v1/live/network/ns-topology", "ns-topology", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Pods / Services", `${sm.runningPodsTotal || 0} / ${sm.servicesTotal || 0}`, `Across ${sm.namespacesTotal || 0} namespaces`), kpiCard("Ingresses / NetPols", `${sm.ingressesTotal || 0} / ${sm.networkPoliciesTotal || 0}`, "Edge & zero-trust posture")], ["Namespace", "Pods", "Services", "Ingresses", "NetPols"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.runningPods),
      String(n.services),
      String(n.ingresses),
      String(n.networkPolicies),
    ], "No namespace topology data.");
  });
}

function openHostDiskHeadroomModal() {
  openLiveAuditModal("Bare-Metal Physical Disk Headroom & 30d Forecast", "Calculating physical mountpoint free GiB, used %, and 30-day exhaustion risk…", "/v1/live/host/disk-headroom", "disk-headroom", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Physical Disk Used", `${sm.peakUsedPct ?? 0}%`, `${sm.mountsTotal || 0} physical mounts`), kpiCard("30d Exhaustion Risks", String(sm.exhaustRisk30dCount || 0), "6h linear projection")], ["Mountpoint", "Avail / Size", "Used %", "30d Risk"], rows, (m) => [
      cellMono(m.mountpoint, true),
      `${m.availGiB} / ${m.sizeGiB} GiB`,
      el("span", { class: `pill ${m.usedPct >= 85 ? "pill-err" : m.usedPct >= 70 ? "pill-warn" : "pill-ok"} mono`, text: `${m.usedPct}%` }),
      el("span", { class: `pill ${m.exhaustRisk30d ? "pill-err" : "pill-ok"}`, text: m.exhaustRisk30d ? "Fill Risk" : "Safe" }),
    ], "No physical mounts reported.");
  });
}

function openMemUtilizationModal() {
  openLiveAuditModal("FinOps Top 20 Memory Working-Set vs Requests", "Profiling top 20 memory-consuming containers against memory requests…", "/v1/live/finops/mem-utilization", "mem-utilization", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Top-20 Working-Set", `${sm.top20TotalGiB ?? 0} GiB`, `${sm.containersSampled || 0} containers sampled`), kpiCard("Peak Single Container", `${sm.peakContainerMiB ?? 0} MiB`, "Live working set")], ["Namespace / Pod / Container", "Working-Set", "Request", "Req Util %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      `${c.workingSetMiB} MiB`,
      `${c.requestMiB} MiB`,
      el("span", { class: `pill ${c.reqUtilPct != null && c.reqUtilPct >= 150 ? "pill-warn" : "pill-ok"} mono`, text: c.reqUtilPct != null ? `${c.reqUtilPct}%` : "unset" }),
    ], "No container memory usage metrics reported.");
  });
}

function openVolumeSnapshotsModal() {
  openLiveAuditModal("CSI VolumeSnapshot Restore-Point Inventory", "Listing CSI VolumeSnapshot objects and readyToUse status across namespaces…", "/v1/live/storage/volume-snapshots", "volume-snapshots", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.snapshots || [];
    renderAuditKpiTable(slot, [kpiCard("VolumeSnapshots / Ready", `${sm.snapshotsTotal || 0} / ${sm.readyCount || 0}`, `NotReady: ${sm.notReadyCount || 0}`), kpiCard("CSI Snapshot API", "v1", "Kubernetes native restore points")], ["Namespace / Snapshot", "Source PVC", "Restore Size", "Ready"], rows, (s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.name}` }),
      el("span", { class: "mono", style: "font-size:11px", text: s.sourcePvc || "—" }),
      s.restoreSize || "—",
      el("span", { class: `pill ${s.readyToUse ? "pill-ok" : "pill-warn"}`, text: s.readyToUse ? "Ready" : "Pending" }),
    ], "No CSI VolumeSnapshot objects currently present.");
  });
}

function openQuotasSaturationModal() {
  openLiveAuditModal("ResourceQuota Used/Hard Saturation Watchdog", "Computing used/hard % across all Kubernetes ResourceQuota dimensions…", "/v1/live/quotas/saturation", "quotas-saturation", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.dimensions || [];
    renderAuditKpiTable(slot, [kpiCard("Quotas / Dimensions", `${sm.quotasCount || 0} / ${sm.dimensionsTracked || 0}`, `Peak used: ${sm.peakUsedPct ?? 0}%`), kpiCard("Hot Dimensions (>=80%)", String(sm.over80PctCount || 0), "Namespace quota saturation")], ["Namespace / Resource", "Used / Hard", "Used %"], rows, (d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace} · ${d.resource}` }),
      el("span", { class: "mono", text: `${d.used} / ${d.hard}` }),
      el("span", { class: `pill ${d.usedPct >= 80 ? "pill-err" : d.usedPct >= 60 ? "pill-warn" : "pill-ok"} mono`, text: `${d.usedPct}%` }),
    ], "No ResourceQuotas configured.");
  });
}

function openAlertNotifyLatencyModal() {
  openLiveAuditModal("Alertmanager 24h Notification Delivery Latency", "Querying Alertmanager 24h P95 notification latency, sent count, and failures…", "/v1/live/alerts/notify-latency", "alert-notify-latency", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Delivery P95 Latency", sm.p95LatencyMs != null ? `${sm.p95LatencyMs} ms` : "—", "24h notification histogram"),
      kpiCard("Sent / Failed (24h)", `${sm.sent24h || 0} / ${sm.failed24h || 0}`, sm.healthy ? "Zero notification failures" : "Inspect Alertmanager receivers"),
    ));
  });
}

function openPlatformManifestModal() {
  openLiveAuditModal("Swirl Cloud Enterprise Platform Manifest (SHA-256)", "Generating live SHA-256 signed Swirl Cloud Enterprise Platform Manifest…", "/v1/live/platform/manifest", "platform-manifest", (slot, res) => {
    const sf = res.surface || {};
    const inv = res.inventory || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("API & MCP Surface", `${sf.openapiPaths || 490} OpenAPI`, `${sf.liveMcpTools || 300} live MCP tools · ${sf.diagnosticsHubAudits || 143} Hub audits`),
      kpiCard("Live Cluster Inventory", `${inv.runningPods || 0} pods · ${inv.services || 0} svcs`, `${inv.ingresses || 0} ing · ${inv.pvcs || 0} PVCs · ${inv.externalSecrets || 0} ES · SHA ${String(res.sha256 || "").slice(0, 12)}`),
    ));
    slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:12px;background:var(--bg-elev);border-radius:8px;overflow:auto;max-height:260px", text: JSON.stringify({ sha256: res.sha256, generatedAt: res.generatedAt, surface: sf, inventory: inv, backends: res.backends }, null, 2) }));
  });
}

function openUidAuditModal() {
  openLiveAuditModal("Container Root UID=0 Security Audit", "Scanning running containers for explicit runAsUser=0 root execution…", "/v1/live/security/uid-audit", "uid-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.rootContainers || [];
    renderAuditKpiTable(slot, [kpiCard("Explicit Root (UID 0)", String(sm.explicitRootUid0Count || 0), sm.zeroExplicitRoot ? "Zero explicit UID=0 containers" : "Review root containers"), kpiCard("Non-Root / Unspecified", `${sm.explicitNonRootUidCount || 0} / ${sm.unspecifiedUidCount || 0}`, `of ${sm.containersScanned || 0} containers`)], ["Namespace / Pod", "Container", "UID"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      cellMono(r.container),
      el("span", { class: "pill pill-warn mono", text: String(r.runAsUser) }),
    ], `Zero containers explicitly configured with runAsUser=0 across ${sm.containersScanned || 0} containers.`, "ok");
  });
}

function openProbeTimeoutsModal() {
  openLiveAuditModal("Workload Probe Timeout (<=1s) Flap-Risk Audit", "Checking Deployments & StatefulSets for fragile 1-second probe timeouts…", "/v1/live/workloads/probe-timeouts", "probe-timeouts", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.tightProbes || [];
    renderAuditKpiTable(slot, [kpiCard("Resilient Probe Timeouts", `${sm.resilientTimeoutPct ?? 100}%`, `${sm.probesAudited || 0} probes audited`), kpiCard("Tight (<=1s) Timeouts", String(sm.tight1sTimeoutCount || 0), "Recommended >= 3s under load")], ["Namespace / Workload", "Container", "Probe", "Timeout"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.workload}` }),
      cellMono(r.container),
      r.probe,
      el("span", { class: "pill pill-warn mono", text: `${r.timeoutSeconds}s` }),
    ], "All workload health probes use resilient (>1s) timeoutSeconds.", "ok");
  });
}

function openStorageEnginesModal() {
  openLiveAuditModal("Longhorn Volume Engine Image Consistency", "Checking all Longhorn volumes for engine image version consistency…", "/v1/live/storage/engine-versions", "storage-engines", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.engines || [];
    renderAuditKpiTable(slot, [kpiCard("Distinct Engine Images", String(sm.distinctEngineImages || 0), sm.consistentEngineVersion ? "100% consistent engine version" : "Engine upgrade skew detected"), kpiCard("Volumes Audited", String(sm.volumesTotal || 0), JSON.stringify(sm.frontends || {}))], ["Longhorn Engine Image", "Volumes"], rows, (e) => [
      el("strong", { class: "mono", style: "font-size:11px", text: e.engineImage }),
      String(e.volumesCount),
    ], "No Longhorn volumes reported.");
  });
}

function openPromMetricFamiliesModal() {
  openLiveAuditModal("Prometheus Top 15 Metric Families by Cardinality", "Finding top 15 highest-cardinality metric families in TSDB…", "/v1/live/prometheus/metric-families", "prom-metric-families", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.families || [];
    renderAuditKpiTable(slot, [kpiCard("Top-15 Series Total", String(sm.top15SeriesTotal || 0), `${sm.topFamiliesCount || 0} families profiled`), kpiCard("Largest Family", sm.topMetricName || "—", `${sm.topMetricSeries || 0} active series`)], ["Metric Family (__name__)", "Active Series"], rows, (f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: f.metricName }),
      cellMono(String(f.seriesCount)),
    ], "No metric family cardinality data.");
  });
}

function openHostEphemeralPortsModal() {
  openLiveAuditModal("Bare-Metal Conntrack, IPv4 PPS & UDP Sockets", "Querying conntrack table headroom, IPv4 packet rates, and UDP sockets…", "/v1/live/host/ephemeral-ports", "host-ephemeral-ports", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Conntrack Usage", `${sm.conntrackUsedPct ?? 0}%`, `${sm.conntrackEntries || 0} / ${sm.conntrackLimit || 0}`),
      kpiCard("IPv4 In/Out PPS & UDP", `${sm.ipInPps5m ?? 0} / ${sm.ipOutPps5m ?? 0} pps`, `UDP sockets: ${sm.udpSocketsInUse || 0}`),
    ));
  });
}

function openPullPolicySummaryModal() {
  openLiveAuditModal("Container ImagePullPolicy Matrix", "Classifying running containers by IfNotPresent / Always / Never per namespace…", "/v1/live/workloads/pull-policy-summary", "pull-policy-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Cache-Friendly %", `${sm.cacheFriendlyPct ?? 100}%`, `${sm.ifNotPresentCount || 0} IfNotPresent · ${sm.neverCount || 0} Never`), kpiCard("Always-Pull Containers", String(sm.alwaysCount || 0), `of ${sm.containersScanned || 0} containers`)], ["Namespace", "IfNotPresent", "Always", "Never"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.ifNotPresent),
      String(n.always),
      String(n.never),
    ], "No running containers scanned.");
  });
}

function openWildcardHostsModal() {
  openLiveAuditModal("Ingress Wildcard & Catch-All Host Audit", "Auditing Ingress host rules for wildcard domains and empty catch-all entries…", "/v1/live/routing/wildcard-hosts", "wildcard-hosts", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.wildcards || [];
    renderAuditKpiTable(slot, [kpiCard("Host Rules Audited", String(sm.hostRulesTotal || 0), `Across ${sm.ingressesScanned || 0} Ingresses`), kpiCard("Wildcard / Catch-All", `${sm.wildcardHostsCount || 0} / ${sm.emptyCatchAllCount || 0}`, sm.explicitHostsOnly ? "100% explicit hostnames" : "Review wildcard routes")], ["Namespace / Ingress", "Host Pattern"], rows, (w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.ingress}` }),
      el("span", { class: "pill pill-warn mono", text: w.host }),
    ], `All ${sm.hostRulesTotal || 0} Ingress rules bind explicit hostnames with zero wildcards.`, "ok");
  });
}

function openPromScrapePoolsModal() {
  openLiveAuditModal("Prometheus Scrape Pool Target Matrix", "Listing active Prometheus scrape pools and discovered target counts…", "/v1/live/prometheus/scrape-pools", "prom-scrape-pools", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pools || [];
    renderAuditKpiTable(slot, [kpiCard("Scrape Pools / Targets", `${sm.poolsTotal || 0} / ${sm.targetsTotal || 0}`, "Active service discovery"), kpiCard("Largest Pool", sm.largestPool || "—", "By discovered targets")], ["Scrape Job Pool", "Targets"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: p.scrapeJob }),
      String(p.targets),
    ], "No scrape pool target metrics reported.");
  });
}

function openHostCommitRatioModal() {
  openLiveAuditModal("Bare-Metal Memory Commit Ratio & Overcommit", "Querying Linux Committed_AS vs CommitLimit and MemAvailable GiB…", "/v1/live/host/commit-ratio", "host-commit-ratio", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Commit Ratio", `${sm.commitRatioPct ?? 0}%`, `${sm.committedAsGiB ?? 0} / ${sm.commitLimitGiB ?? 0} GiB`),
      kpiCard("Available / Total RAM", `${sm.memAvailableGiB ?? 0} / ${sm.memTotalGiB ?? 0} GiB`, sm.healthy ? "Healthy kernel commit headroom" : "High memory overcommit!"),
    ));
  });
}

function openPlatformSeal500Modal() {
  openLiveAuditModal("Swirl Cloud 500-OpenAPI / 310-MCP Readiness Seal", "Generating SHA-256 Swirl Cloud 500-OpenAPI / 310-MCP Enterprise Readiness Seal…", "/v1/live/platform/seal-500", "platform-seal-500", (slot, res) => {
    const b = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Surface", `${res.openapiPaths || 500} OpenAPI`, `${res.liveMcpTools || 310} live MCP tools · ${res.diagnosticsHubAudits || 153} Hub audits`),
      kpiCard("SHA-256 Seal", String(res.sha256 || "").slice(0, 14) + "…", Object.entries(b).filter(([, v]) => v).map(([k]) => k).join(", ")),
    ));
  });
}

function openWorkqueuesModal() {
  openLiveAuditModal("Kubernetes Controller Workqueues & Retry Profiler", "Profiling Kubernetes/Argo CD/Longhorn/ESO controller workqueue depth and retries…", "/v1/live/cluster/workqueues", "workqueues", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.queues || [];
    renderAuditKpiTable(slot, [kpiCard("Total Queue Depth", String(sm.totalDepth || 0), `${sm.queuesTracked || 0} controller queues tracked`), kpiCard("Adds / Retries (5m)", `${sm.totalAddsPerSec ?? 0}/s`, `Retries: ${sm.totalRetriesPerSec ?? 0}/s`)], ["Controller Queue", "Depth", "Adds/s", "Retries/s"], rows, (q) => [
      el("strong", { class: "mono", style: "font-size:11px", text: q.queue }),
      el("span", { class: `pill ${q.depth >= 10 ? "pill-warn" : "pill-ok"} mono`, text: String(q.depth) }),
      String(q.addsPerSec),
      String(q.retriesPerSec),
    ], "No controller workqueue metrics reported.");
  });
}

function openSeccompAuditModal() {
  openLiveAuditModal("Container Seccomp Profile Compliance Matrix", "Auditing running containers for RuntimeDefault / Localhost seccomp profiles…", "/v1/live/security/seccomp-audit", "seccomp-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Seccomp Enforced", `${sm.enforcedPct ?? 100}%`, `${sm.runtimeDefaultCount || 0} RuntimeDefault · ${sm.localhostCount || 0} Localhost`), kpiCard("Unset / Unconfined", `${sm.unsetCount || 0} / ${sm.unconfinedCount || 0}`, `of ${sm.containersScanned || 0} containers`)], ["Namespace", "Containers", "Enforced", "Unset", "Unconfined"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.runtimeDefault),
      String(n.unset),
      String(n.unconfined),
    ], "No running containers scanned.");
  });
}

function openCronJobFreshnessModal() {
  openLiveAuditModal("CronJob Last-Success Freshness Watchdog", "Checking active CronJob lastSuccessfulTime age and never-succeeded jobs…", "/v1/live/cronjobs/freshness", "cronjob-freshness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cronJobs || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Total CronJobs", `${sm.activeCronJobs || 0} / ${sm.cronJobsTotal || 0}`, `Running now: ${sm.currentlyRunningJobs || 0}`), kpiCard("Never-Succeeded Active", String(sm.neverSucceededActiveCount || 0), "Verify schedule & job logs")], ["Namespace / CronJob", "Schedule", "Hours Since OK", "State"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.name}` }),
      el("span", { class: "mono", style: "font-size:11px", text: c.schedule }),
      c.hoursSinceSuccess != null ? `${c.hoursSinceSuccess}h` : "never",
      el("span", { class: `pill ${c.suspended ? "pill-muted" : (c.lastSuccessfulTime ? "pill-ok" : "pill-warn")}`, text: c.suspended ? "Suspended" : (c.lastSuccessfulTime ? "Active OK" : "No Success") }),
    ], "No CronJobs found.");
  });
}

function openRoutingStatusMixModal() {
  openLiveAuditModal("Traefik 24h HTTP Status Mix & Availability", "Computing 24-hour 2xx/3xx/4xx/5xx edge request distribution…", "/v1/live/routing/status-mix", "routing-status-mix", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("24h Non-5xx Availability", `${sm.non5xxAvailabilityPct ?? 100}%`, `${sm.totalRequests24h || 0} total edge requests`),
      kpiCard("2xx / 3xx / 4xx / 5xx", `${sm.status2xx || 0} / ${sm.status3xx || 0}`, `4xx: ${sm.status4xx || 0} · 5xx: ${sm.status5xx || 0}`),
    ));
  });
}

function openHostSwapActivityModal() {
  openLiveAuditModal("Bare-Metal Swap & Page-Fault Watchdog", "Querying Linux swap usage, 5m page-in/page-out rate, and page faults/s…", "/v1/live/host/swap-activity", "host-swap-activity", (slot, res) => {
    const sm = res.summary || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Swap Used", `${sm.swapUsedPct ?? 0}%`, `${sm.swapUsedMiB ?? 0} / ${sm.swapTotalMiB ?? 0} MiB`),
      kpiCard("Swap In / Out (5m)", `${sm.pagesInPerSec ?? 0} / ${sm.pagesOutPerSec ?? 0} pg/s`, sm.thrashFree ? `Thrash-free · Faults: ${sm.pageFaultsPerSec ?? 0}/s` : "Swap thrashing detected!"),
    ));
  });
}

function openEphemeralLimitsModal() {
  openLiveAuditModal("Container Ephemeral Storage Limits Audit", "Auditing running containers for explicit ephemeral-storage requests and limits…", "/v1/live/storage/ephemeral-limits", "ephemeral-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Ephemeral Limit Coverage", `${sm.ephemeralLimitPct ?? 0}%`, `${sm.withEphemeralLimitCount || 0} / ${sm.containersScanned || 0} containers`), kpiCard("With Ephemeral Request", String(sm.withEphemeralRequestCount || 0), "Node rootfs disk protection")], ["Namespace", "Containers", "With Limit", "With Request"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.withLimit),
      String(n.withRequest),
    ], "No running containers scanned.");
  });
}

function openAutomountSaModal() {
  openLiveAuditModal("Pod ServiceAccount Token AutoMount Audit", "Auditing running Pods for automountServiceAccountToken=false hardening…", "/v1/live/security/automount-sa", "automount-sa", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("AutoMount Disabled", `${sm.disabledPct ?? 0}%`, `${sm.automountDisabledCount || 0} / ${sm.runningPodsScanned || 0} running pods`), kpiCard("AutoMount Enabled", String(sm.automountEnabledCount || 0), "Zero-trust API token minimization")], ["Namespace", "Pods", "Disabled", "Mounted"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.disabled),
      String(n.mounted),
    ], "No running pods scanned.");
  });
}

function openRolloutParamsModal() {
  openLiveAuditModal("Deployment MaxSurge & MaxUnavailable Safety Audit", "Inspecting RollingUpdate maxUnavailable and maxSurge settings across Deployments…", "/v1/live/workloads/rollout-params", "rollout-params", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("RollingUpdate / Recreate", `${sm.rollingUpdateCount || 0} / ${sm.recreateCount || 0}`, `${sm.deploymentsTotal || 0} Deployments`),
      kpiCard("Zero MaxUnavailable", String(sm.zeroMaxUnavailableCount || 0), "Zero-downtime rolling guards"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Deployment", "Replicas", "Strategy", "MaxUnavail / Surge"], rows.slice(0, 60).map((d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.deployment}` }),
      String(d.replicas),
      el("span", { class: `pill ${d.strategy === "Recreate" ? "pill-warn" : "pill-ok"}`, text: d.strategy }),
      `${d.maxUnavailable} / ${d.maxSurge}`,
    ])) : el("div", { class: "callout info", text: "No Deployments found." }));
  });
}

function openSilencesForecastModal() {
  openLiveAuditModal("Alertmanager Silences & 24h Un-Mute Forecast", "Checking active, pending, and expiring Alertmanager silences…", "/v1/live/alerts/silences-forecast", "silences-forecast", (slot, res) => {
    const sm = res.summary || {};
    const soon = res.expiringSoon || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Active / Pending / Expired", `${sm.activeCount || 0} / ${sm.pendingCount || 0} / ${sm.expiredCount || 0}`, "Alertmanager silences"),
      kpiCard("Expiring Within 24h", String(sm.expiringWithin24hCount || 0), "Upcoming alert un-mutes"),
    ));
    slot.appendChild(soon.length ? buildTable(["Silence ID", "Author", "Hours Left", "Comment"], soon.map((s) => [
      cellMono(s.id, true),
      s.createdBy,
      `${s.hoursRemaining}h`,
      s.comment,
    ])) : el("div", { class: "callout ok", text: "No active silences expiring within the next 24 hours." }));
  });
}

function openHostInterruptsModal() {
  openLiveAuditModal("Bare-Metal Linux IRQ & SoftIRQ Profiler", "Querying hardware IRQ/SoftIRQ CPU % and top kernel SoftIRQ vectors…", "/v1/live/host/interrupts", "host-interrupts", (slot, res) => {
    const sm = res.summary || {};
    const vecs = res.vectors || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("IRQ / SoftIRQ CPU %", `${sm.irqCpuPct ?? 0}% / ${sm.softirqCpuPct ?? 0}%`, sm.healthy ? "Interrupt overhead low" : "Elevated IRQ load"),
      kpiCard("Hardware IRQs/s", `${sm.hardwareIntrPerSec ?? 0}/s`, `SoftIRQ vectors: ${sm.totalSoftirqsPerSec ?? 0}/s`),
    ));
    slot.appendChild(vecs.length ? buildTable(["SoftIRQ Vector", "Rate (/s)"], vecs.map((v) => [
      cellMono(v.vector, true),
      el("span", { class: "mono", text: `${v.ratePerSec}/s` }),
    ])) : el("div", { class: "callout ok", text: `Live hardware interrupt rate: ${sm.hardwareIntrPerSec ?? 0}/s (per-vector SoftIRQ collector disabled in node_exporter).` }));
  });
}

function openLifecycleHooksModal() {
  openLiveAuditModal("Workload Lifecycle Hooks (preStop/postStart)", "Scanning Deployments & StatefulSets for preStop/postStart hooks and grace periods…", "/v1/live/workloads/lifecycle-hooks", "lifecycle-hooks", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hookedWorkloads || [];
    renderAuditKpiTable(slot, [kpiCard("PreStop / PostStart", `${sm.withPreStopCount || 0} / ${sm.withPostStartCount || 0}`, `of ${sm.containersScanned || 0} containers`), kpiCard("Custom Grace Workloads", String(sm.customGraceWorkloads || 0), "Non-default terminationGracePeriodSeconds")], ["Namespace / Workload", "Container", "Hooks", "Grace (s)"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.workload}` }),
      cellMono(r.container),
      [r.preStop ? "preStop" : null, r.postStart ? "postStart" : null].filter(Boolean).join(", "),
      `${r.graceSeconds}s`,
    ], "No lifecycle hooks declared.");
  });
}

function openHostAliasesModal() {
  openLiveAuditModal("Pod HostAliases & DNSPolicy Overrides Audit", "Scanning running Pods for /etc/hosts hostAliases and custom dnsConfig…", "/v1/live/network/host-aliases", "host-aliases", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.customPods || [];
    renderAuditKpiTable(slot, [kpiCard("HostAliases / Custom DNS", `${sm.withHostAliasesCount || 0} / ${sm.withCustomDnsConfigCount || 0}`, `of ${sm.runningPodsScanned || 0} running pods`), kpiCard("DNS Policies", JSON.stringify(sm.byDnsPolicy || {}), "Cluster-wide pod dnsPolicy")], ["Namespace / Pod", "DNSPolicy", "HostAliases", "Custom DNS"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      r.dnsPolicy,
      String(r.hostAliasesCount),
      r.hasCustomDnsConfig ? "Yes" : "No",
    ], "Zero custom /etc/hosts hostAliases or DNS overrides across running pods.", "ok");
  });
}

function openStorageSecurityModal() {
  openLiveAuditModal("Longhorn Volume Encryption & DataLocality", "Auditing Longhorn volumes for encryption-at-rest, accessMode, and dataLocality…", "/v1/live/storage/volume-security", "storage-security", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Encrypted Volumes", `${sm.encryptedCount || 0} / ${sm.volumesTotal || 0}`, `${sm.encryptedPct ?? 0}% encrypted`),
      kpiCard("RWX / Locality Enabled", `${sm.rwxCount || 0} / ${sm.localityEnabledCount || 0}`, "Storage access & locality"),
    ));
    slot.appendChild(rows.length ? buildTable(["PVC", "Access", "Encrypted", "Locality"], rows.slice(0, 40).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc || v.name }),
      v.accessMode,
      el("span", { class: `pill ${v.encrypted ? "pill-ok" : "pill-info"}`, text: v.encrypted ? "Encrypted" : "Plain" }),
      v.dataLocality,
    ])) : el("div", { class: "callout info", text: "No Longhorn volumes reported." }));
  });
}

function openCpuThrottlingTopModal() {
  openLiveAuditModal("FinOps Top 20 CPU-Throttled Containers", "Profiling 5m CFS CPU throttled periods % across running containers…", "/v1/live/finops/cpu-throttling-top", "cpu-throttling-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Peak CFS Throttling", `${sm.peakThrottledPct ?? 0}%`, `${sm.containersSampled || 0} containers sampled`), kpiCard("Severe (>=25% Throttled)", String(sm.severeOver25PctCount || 0), "Consider raising CPU limits")], ["Namespace / Pod / Container", "5m Throttled %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      el("span", { class: `pill ${c.throttledPct >= 25 ? "pill-err" : c.throttledPct >= 10 ? "pill-warn" : "pill-ok"} mono`, text: `${c.throttledPct}%` }),
    ], "Zero significant container CPU throttling detected.", "ok");
  });
}

function openHostDiskLatencyModal() {
  openLiveAuditModal("Bare-Metal Physical Disk Await Latency (ms)", "Querying read/write await latency ms and IOPS per physical block device…", "/v1/live/host/disk-latency", "host-disk-latency", (slot, res) => {
    const sm = res.summary || {};
    const devs = res.devices || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Peak Await Latency", `${sm.peakAwaitMs ?? 0} ms`, sm.healthy ? "Fast storage I/O" : "Elevated disk latency!"),
      kpiCard("Total Physical IOPS", `${sm.totalIops ?? 0} IOPS`, `${sm.devicesCount || 0} block devices`),
    ));
    slot.appendChild(devs.length ? buildTable(["Device", "Read Await", "Write Await", "IOPS"], devs.map((d) => [
      cellMono(d.device, true),
      `${d.readAwaitMs} ms`,
      `${d.writeAwaitMs} ms`,
      String(d.iops),
    ])) : el("div", { class: "callout info", text: "No block device latency metrics reported." }));
  });
}

function openNodeAffinityModal() {
  openLiveAuditModal("Pod Affinity, Anti-Affinity & NodeAffinity Inspector", "Scanning running Pods for nodeAffinity, podAntiAffinity, runtimeClass & custom schedulers…", "/v1/live/workloads/node-affinity", "node-affinity", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("NodeAffinity / AntiAffinity", `${sm.withNodeAffinityCount || 0} / ${sm.withPodAntiAffinityCount || 0}`, `${sm.runningPodsScanned || 0} running pods scanned`),
      kpiCard("Hard Required Rules", String(sm.hardRequiredCount || 0), `${sm.customSchedulerCount || 0} custom schedulers`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "NodeAff", "AntiAff", "Hard Rule", "Scheduler"], rows.slice(0, 35).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      p.nodeAffinity ? "yes" : "—",
      p.podAntiAffinity ? "yes" : "—",
      el("span", { class: `pill ${p.hardRequired ? "pill-warn" : "pill-ok"}`, text: p.hardRequired ? "required" : "preferred" }),
      cellMono(p.scheduler),
    ])) : el("div", { class: "callout ok", text: "All running pods use default flexible scheduling without hard affinity constraints." }));
  });
}

function openIngressAnnotationsModal() {
  openLiveAuditModal("Ingress Traefik Middleware & Auth Annotations Audit", "Inspecting cluster Ingresses for Traefik middlewares, auth guards & cert-manager issuers…", "/v1/live/network/ingress-annotations", "ingress-annotations", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Middleware Coverage", `${sm.middlewareCoveragePct ?? 0}%`, `${sm.withMiddlewaresCount || 0}/${sm.ingressesTotal || 0} Ingresses`),
      kpiCard("Auth-Guarded / TLS", `${sm.withAuthMiddlewareCount || 0} / ${sm.tlsProtectedCount || 0}`, `${sm.withCertIssuerCount || 0} cert-manager issuer annotations`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Ingress", "Middlewares", "Auth", "Cert Issuer"], rows.slice(0, 35).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.name}` }),
      el("span", { class: "mono", style: "font-size:11px", text: r.middlewares }),
      el("span", { class: `pill ${r.hasAuthMiddleware ? "pill-ok" : "pill-info"}`, text: r.hasAuthMiddleware ? "auth" : "public" }),
      el("span", { class: "mono", style: "font-size:11px", text: r.certIssuer }),
    ])) : el("div", { class: "callout info", text: "No Ingresses found." }));
  });
}

function openPvcResizeReadinessModal() {
  openLiveAuditModal("PVC Online Volume-Expansion Readiness Audit", "Cross-joining PVCs with StorageClass.allowVolumeExpansion & resize conditions…", "/v1/live/storage/pvc-resize-readiness", "pvc-resize-readiness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Expandable PVCs", `${sm.expandablePct ?? 0}%`, `${sm.expandableCount || 0}/${sm.pvcsTotal || 0} allow online resize`),
      kpiCard("Active / Pending Resizes", String(sm.resizingOrPendingCount || 0), `${sm.nonExpandableCount || 0} non-expandable`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / PVC", "StorageClass", "Req / Cap", "Expandable", "Resize"], rows.slice(0, 35).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pvc}` }),
      cellMono(p.storageClass),
      `${p.requested} / ${p.capacity}`,
      el("span", { class: `pill ${p.allowExpansion ? "pill-ok" : "pill-warn"}`, text: p.allowExpansion ? "yes" : "no" }),
      el("span", { class: `pill ${p.resizePending ? "pill-warn" : "pill-ok"}`, text: p.resizePending ? "pending" : "steady" }),
    ])) : el("div", { class: "callout info", text: "No PersistentVolumeClaims found." }));
  });
}

function openMemSaturationTopModal() {
  openLiveAuditModal("FinOps Top 20 Memory Saturation & RSS/Cache Split", "Profiling container working-set, RSS heap, page cache & memory limit saturation %…", "/v1/live/finops/mem-saturation-top", "mem-saturation-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Limit Saturation", `${sm.peakLimitSaturationPct ?? 0}%`, `${sm.over80PctCount || 0} containers >=80%`), kpiCard("Total RSS / Page Cache", `${sm.totalRssGiB ?? 0} / ${sm.totalCacheGiB ?? 0} GiB`, `${sm.containersSampled || 0} containers sampled`)], ["Namespace / Pod / Container", "WS / RSS / Cache (MiB)", "Limit", "Sat %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      el("span", { class: "mono", style: "font-size:11px", text: `${c.workingSetMiB} / ${c.rssMiB} / ${c.cacheMiB}` }),
      c.limitMiB ? `${c.limitMiB} MiB` : "none",
      el("span", { class: `pill ${c.limitSaturationPct != null && c.limitSaturationPct >= 80 ? "pill-err" : c.limitSaturationPct != null && c.limitSaturationPct >= 65 ? "pill-warn" : "pill-ok"} mono`, text: c.limitSaturationPct != null ? `${c.limitSaturationPct}%` : "—" }),
    ], "No container memory telemetry reported.");
  });
}

function openHostTcpErrorsModal() {
  openLiveAuditModal("Bare-Metal Linux 1h TCP/IP Error & Reset Watchdog", "Querying 1h TCP retransmits, listen queue overflows/drops, timeouts & UDP errors…", "/v1/live/host/tcp-errors", "host-tcp-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.counters || [];
    renderAuditKpiTable(slot, [kpiCard("TCP Retransmit Ratio", `${sm.retransRatioPct ?? 0}%`, `${sm.retransSegs1h ?? 0} retrans segs/1h`), kpiCard("InErrs / ListenOverflows", `${sm.tcpInErrs1h ?? 0} / ${sm.listenOverflows1h ?? 0}`, sm.healthy ? "Clean kernel TCP/IP stack" : "Investigate TCP errors")], ["Kernel Netstat Counter (1h)", "Count", "Status"], rows, (r) => [
      el("strong", { text: r.metric }),
      cellMono(String(r.value)),
      el("span", { class: `pill ${r.status === "err" ? "pill-err" : r.status === "warn" ? "pill-warn" : "pill-ok"}`, text: r.status }),
    ], "No kernel TCP error counters available.");
  });
}

function openEnvSourcesModal() {
  openLiveAuditModal("Zero-Secret Container Env Source Provenance", "Classifying container env/envFrom sources (secretRef, configMapRef, fieldRef vs literals)…", "/v1/live/workloads/env-sources", "env-sources", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Secret / ConfigMap Refs", `${sm.secretRefsTotal || 0} / ${sm.configMapRefsTotal || 0}`, `${sm.containersScanned || 0} containers scanned (zero values read)`), kpiCard("Inline Literals / FieldRefs", `${sm.inlineLiteralsTotal || 0} / ${sm.fieldRefsTotal || 0}`, `envFrom: ${sm.envFromSecretRefCount || 0} Secret / ${sm.envFromConfigMapRefCount || 0} CM`)], ["Namespace", "Containers", "SecretRefs", "ConfigMapRefs", "Literals"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.secretRefs),
      String(n.configMapRefs),
      String(n.inlineLiterals),
    ], "No running containers scanned.");
  });
}

function openEndpointsHealthModal() {
  openLiveAuditModal("Kubernetes Endpoints Readiness & Fan-Out Matrix", "Scanning Endpoints objects for ready vs notReady IP addresses and SPOF services…", "/v1/live/network/endpoints-health", "endpoints-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.endpoints || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Ready / NotReady IPs", `${sm.readyAddressesTotal || 0} / ${sm.notReadyAddressesTotal || 0}`, `${sm.endpointsTotal || 0} Endpoints objects`),
      kpiCard("HA (>=2) / Single / Zero", `${sm.haMultiEndpointCount || 0} / ${sm.singleEndpointCount || 0} / ${sm.zeroReadyCount || 0}`, `${sm.withNotReadyCount || 0} with notReady endpoints`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Endpoints", "Ready IPs", "NotReady", "Tier"], rows.slice(0, 35).map((e) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${e.namespace}/${e.name}` }),
      String(e.readyAddresses),
      String(e.notReadyAddresses),
      el("span", { class: `pill ${e.tier === "degraded" ? "pill-warn" : e.tier === "ha" ? "pill-ok" : "pill-info"}`, text: e.tier }),
    ])) : el("div", { class: "callout info", text: "No Endpoints objects found." }));
  });
}

function openPvcUtilizationModal() {
  openLiveAuditModal("Live PVC Disk Usage % & Inode Saturation", "Querying kubelet_volume_stats disk and inode usage across mounted PVCs…", "/v1/live/storage/pvc-utilization", "pvc-utilization", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Peak PVC Usage", `${sm.peakUsedPct ?? 0}%`, `${sm.pvcsMonitored || 0} PVCs · ${sm.over75PctCount || 0} >=75%`),
      kpiCard("Total Used / Capacity", `${sm.totalUsedGiB ?? 0} / ${sm.totalCapacityGiB ?? 0} GiB`, `${sm.over85PctCount || 0} >=85% critical`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / PVC", "Used / Cap (GiB)", "Used %", "Inodes %"], rows.slice(0, 35).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pvc}` }),
      `${p.usedGiB} / ${p.capacityGiB}`,
      el("span", { class: `pill ${p.usedPct >= 85 ? "pill-err" : p.usedPct >= 75 ? "pill-warn" : "pill-ok"} mono`, text: `${p.usedPct}%` }),
      `${p.inodesUsedPct}%`,
    ])) : el("div", { class: "callout info", text: "No mounted PVC metrics reported." }));
  });
}

function openMetricsHealthModal() {
  openLiveAuditModal("Observability Stack Memory & Cardinality Budget", "Profiling Prometheus/Grafana/Alertmanager RAM footprint and active series per GiB…", "/v1/live/observability/metrics-health", "metrics-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.components || [];
    renderAuditKpiTable(slot, [kpiCard("Obs Stack RAM", `${sm.totalObsMemoryMiB ?? 0} MiB`, `${sm.obsPodsSampled || 0} pods · ${sm.targetsDown || 0} targets down`), kpiCard("Series / GiB RAM", `${sm.seriesPerGiB || 0}`, `${sm.promHeadSeries || 0} head series in ${sm.promRssGiB ?? 0} GiB RSS`)], ["Namespace / Observability Pod", "Working-Set RAM"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}` }),
      el("span", { class: "mono", text: `${c.memoryMiB} MiB` }),
    ], "No observability component metrics reported.");
  });
}

function openHostIoBandwidthModal() {
  openLiveAuditModal("Bare-Metal Physical Disk Read/Write Bandwidth (MiB/s)", "Querying 5m physical block device read/write MiB/s and merged I/O ops…", "/v1/live/host/io-bandwidth", "host-io-bandwidth", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Total Read / Write", `${sm.totalReadMiBps ?? 0} / ${sm.totalWriteMiBps ?? 0} MiB/s`, `${sm.devicesCount || 0} physical block devices`), kpiCard("Peak Device Throughput", `${sm.peakDeviceMiBps ?? 0} MiB/s`, "5m rolling average")], ["Device", "Read MiB/s", "Write MiB/s", "Total MiB/s", "Merged/s"], rows, (d) => [
      cellMono(d.device, true),
      String(d.readMiBps),
      String(d.writeMiBps),
      cellMono(String(d.totalMiBps)),
      String(d.mergedOpsPerSec),
    ], "No physical block device throughput metrics reported.");
  });
}

function openImagePullTimesModal() {
  openLiveAuditModal("Container Image Pull Event Latency & Cache-Hit Profiler", "Parsing Kubernetes Pulled events for image cache hits and slowest pull durations…", "/v1/live/workloads/image-pull-times", "image-pull-times", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pulls || [];
    renderAuditKpiTable(slot, [kpiCard("Image Cache-Hit Rate", `${sm.cacheHitPct ?? 100}%`, `${sm.cacheHitCount || 0} cached / ${sm.freshPullCount || 0} fresh pulls`), kpiCard("Slowest Recent Pull", `${sm.slowestPullSec ?? 0} s`, `${sm.pullEventsTotal || 0} Pulled events inspected`)], ["Namespace / Pod", "Image", "Duration"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: p.image }),
      el("span", { class: `pill ${p.durationSec >= 15 ? "pill-warn" : "pill-ok"} mono`, text: `${p.durationSec}s` }),
    ], "100% of recent container image pull events hit local node cache (zero fresh downloads).", "ok");
  });
}

function openPodCapabilitiesSummaryModal() {
  openLiveAuditModal("5-Point PSS-Restricted Hardening Matrix", "Scoring running containers across nonRoot, dropALL, noPrivEsc, roRootFS & seccomp…", "/v1/live/security/pod-capabilities-summary", "pod-capabilities-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Full 5-Point Hardened", `${sm.full5HardenedPct ?? 0}%`, `${sm.full5HardenedCount || 0}/${sm.containersScanned || 0} running containers`), kpiCard("Namespaces Audited", String(sm.namespacesAudited || 0), "nonRoot + dropALL + noPrivEsc + roRootFS + seccomp")], ["Namespace", "Full 5/5", "NonRoot", "DropALL", "RoRootFS", "Seccomp"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: `pill ${n.full5Pct >= 80 ? "pill-ok" : n.full5Pct >= 40 ? "pill-warn" : "pill-info"} mono`, text: `${n.full5Hardened}/${n.containers} (${n.full5Pct}%)` }),
      `${n.nonRoot}/${n.containers}`,
      `${n.dropAll}/${n.containers}`,
      `${n.roRootFs}/${n.containers}`,
      `${n.seccomp}/${n.containers}`,
    ], "No running containers scanned.");
  });
}

function openPvReclaimAuditModal() {
  openLiveAuditModal("Longhorn Replica Redundancy & Detached Orphan Audit", "Inspecting Longhorn volumes for replica count, robustness & detached orphan states…", "/v1/live/storage/pv-reclaim-audit", "pv-reclaim-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Volumes / Single-Replica", `${sm.volumesTotal || 0} / ${sm.singleReplicaCount || 0}`, `${sm.multiReplicaCount || 0} multi-replica volumes`),
      kpiCard("Degraded / Detached", `${sm.degradedOrFaultedCount || 0} / ${sm.detachedOrphanCount || 0}`, "Orphan & robustness watchdog"),
    ));
    slot.appendChild(rows.length ? buildTable(["PVC / Volume", "Replicas", "State", "Robustness", "Frontend"], rows.slice(0, 40).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc && v.pvc !== "/" ? v.pvc : v.name }),
      String(v.replicas),
      el("span", { class: `pill ${v.state === "attached" ? "pill-ok" : "pill-warn"}`, text: v.state }),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-warn"}`, text: v.robustness }),
      cellMono(v.frontend),
    ])) : el("div", { class: "callout info", text: "No Longhorn volumes found." }));
  });
}

function openScrapeCardinalityModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Cardinality & Ingestion Share", "Querying scrape_samples_scraped per job and % share of Prometheus ingestion budget…", "/v1/live/observability/scrape-cardinality", "scrape-cardinality", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Total Samples / Scrape", String(sm.totalSamplesScraped || 0), `${sm.jobsCount || 0} active scrape jobs`), kpiCard("Heaviest Job Share", `${sm.topJobSharePct ?? 0}%`, sm.topJob || "—")], ["Scrape Job", "Samples", "Targets", "Samples/Target", "Share %"], rows, (j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: j.job }),
      cellMono(String(j.samplesScraped)),
      String(j.targets),
      String(j.samplesPerTarget),
      el("span", { class: `pill ${j.sharePct >= 40 ? "pill-warn" : "pill-info"} mono`, text: `${j.sharePct}%` }),
    ], "No Prometheus scrape cardinality data reported.");
  });
}

function openHostTcpBuffersModal() {
  openLiveAuditModal("Bare-Metal Linux Socket Pool, Dirty Cache & Open FDs", "Querying kernel TCP/UDP socket counts, TIME_WAIT pool, dirty page cache & open FDs…", "/v1/live/host/tcp-buffers", "host-tcp-buffers", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Sockets / TIME_WAIT", `${sm.socketsUsed || 0} / ${sm.tcpTimeWait || 0}`, `TCP alloc: ${sm.tcpAlloc || 0} · Orphans: ${sm.tcpOrphan || 0}`), kpiCard("Dirty Cache / Open FDs", `${sm.dirtyMiB ?? 0} MiB / ${sm.fdsAllocated || 0}`, sm.healthy ? "Kernel buffers healthy" : "Inspect writeback/orphans")], ["Kernel Resource", "Current Value", "Unit"], rows, (m) => [
      el("strong", { text: m.resource }),
      cellMono(String(m.value)),
      m.unit,
    ], "No kernel socket/buffer metrics reported.");
  });
}

function openPodQosMatrixModal() {
  openLiveAuditModal("Per-Namespace Pod QoS Class Matrix", "Classifying running Pods into Guaranteed, Burstable & BestEffort OOM tiers…", "/v1/live/workloads/pod-qos-matrix", "pod-qos-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Eviction-Protected Pods", `${sm.protectedFromFirstEvictionPct ?? 0}%`, `${sm.guaranteedCount || 0} Guaranteed · ${sm.burstableCount || 0} Burstable`), kpiCard("BestEffort (First Evicted)", String(sm.bestEffortCount || 0), `${sm.runningPodsTotal || 0} running pods total`)], ["Namespace", "Pods", "Guaranteed", "Burstable", "BestEffort", "Protected %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.guaranteed),
      String(n.burstable),
      el("span", { class: `pill ${n.bestEffort > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.bestEffort) }),
      `${n.protectedPct}%`,
    ], "No running pods scanned.");
  });
}

function openProbeCoverageMatrixModal() {
  openLiveAuditModal("Per-Namespace Liveness, Readiness & Startup Probe Matrix", "Auditing container health probe coverage across running namespaces…", "/v1/live/workloads/probe-coverage-matrix", "probe-coverage-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Readiness / Liveness %", `${sm.readinessPct ?? 0}% / ${sm.livenessPct ?? 0}%`, `StartupProbe: ${sm.startupPct ?? 0}%`), kpiCard("Unguarded Containers", String(sm.unguardedContainers || 0), `${sm.containersScanned || 0} containers scanned`)], ["Namespace", "Containers", "Readiness", "Liveness", "Startup", "Unguarded"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      `${n.readiness}/${n.containers} (${n.readinessPct}%)`,
      `${n.liveness}/${n.containers}`,
      `${n.startup}/${n.containers}`,
      el("span", { class: `pill ${n.unguarded > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.unguarded) }),
    ], "No running containers scanned.");
  });
}

function openIngressTlsSecretsModal() {
  openLiveAuditModal("Zero-Secret Ingress TLS Secret Mapping Audit", "Mapping Ingress rules to tls[].secretName (names only, zero Secret data read)…", "/v1/live/network/ingress-tls-secrets", "ingress-tls-secrets", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mappings || [];
    renderAuditKpiTable(slot, [kpiCard("TLS Host Coverage", `${sm.tlsCoveredPct ?? 100}%`, `${sm.tlsCoveredCount || 0}/${sm.hostsTotal || 0} Ingress hosts`), kpiCard("Unique TLS Secrets", String(sm.uniqueTlsSecretsCount || 0), `${sm.missingTlsCount || 0} missing TLS`)], ["Namespace / Ingress", "Host", "TLS Secret Name", "Status"], rows, (m) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${m.namespace}/${m.ingress}` }),
      el("span", { class: "mono", style: "font-size:11px", text: m.host }),
      el("span", { class: "mono", style: "font-size:11px", text: m.tlsSecretName }),
      el("span", { class: `pill ${m.tlsCovered ? "pill-ok" : "pill-err"}`, text: m.tlsCovered ? "TLS" : "MISSING" }),
    ], "No Ingress hosts found.");
  });
}

function openCpuSaturationTopModal() {
  openLiveAuditModal("FinOps Top 20 CPU Limit Saturation %", "Profiling 5m container CPU usage vs limits and requests across running pods…", "/v1/live/finops/cpu-saturation-top", "cpu-saturation-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Peak CPU Limit Sat", `${sm.peakLimitSaturationPct ?? 0}%`, `${sm.over80PctCount || 0} containers >=80%`), kpiCard("Total Cluster Usage", `${sm.totalUsageCores ?? 0} cores`, `${sm.containersSampled || 0} containers sampled`)], ["Namespace / Pod / Container", "Usage / Req / Lim (m)", "Limit Sat %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      el("span", { class: "mono", style: "font-size:11px", text: `${c.usageMilli}m / ${c.requestMilli ?? "—"}m / ${c.limitMilli ?? "—"}m` }),
      el("span", { class: `pill ${c.limitSaturationPct != null && c.limitSaturationPct >= 80 ? "pill-err" : c.limitSaturationPct != null && c.limitSaturationPct >= 60 ? "pill-warn" : "pill-ok"} mono`, text: c.limitSaturationPct != null ? `${c.limitSaturationPct}%` : "—" }),
    ], "No container CPU usage metrics reported.");
  });
}

function openHostCpuLoadBalanceModal() {
  openLiveAuditModal("Bare-Metal Per-CPU-Core Balance & Skew Profiler", "Measuring 5m busy % across every physical/logical CPU thread on the host…", "/v1/live/host/cpu-load-balance", "host-cpu-load-balance", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cores || [];
    renderAuditKpiTable(slot, [kpiCard("Avg / Hottest Core", `${sm.avgBusyPct ?? 0}% / ${sm.maxCoreBusyPct ?? 0}%`, `Hottest: ${sm.hottestCore || "—"} (${sm.coresTotal || 0} threads)`), kpiCard("Max–Min Core Skew", `${sm.coreSkewPct ?? 0}%`, sm.healthy ? "Balanced multi-core scheduling" : "Hot core saturation detected")], ["CPU Thread", "5m Busy %", "Status"], rows, (c) => [
      cellMono(c.cpu, true),
      el("span", { class: "mono", text: `${c.busyPct}%` }),
      el("span", { class: `pill ${c.busyPct >= 85 ? "pill-err" : c.busyPct >= 65 ? "pill-warn" : "pill-ok"}`, text: c.busyPct >= 85 ? "hot" : c.busyPct >= 65 ? "busy" : "balanced" }),
    ], "No per-core CPU metrics reported.");
  });
}

function openPodAgesModal() {
  openLiveAuditModal("Running Pod Uptime Age & Stale-Patch Profiler", "Measuring running Pod uptime ages, fresh (<1h) churn & stale (>30d) pods…", "/v1/live/workloads/pod-ages", "pod-ages", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Oldest / Median Age", `${sm.oldestPodDays ?? 0}d / ${sm.medianAgeDays ?? 0}d`, `${sm.runningPodsTotal || 0} running pods`),
      kpiCard("Fresh (<1h) / Stale (>30d)", `${sm.freshUnder1hCount || 0} / ${sm.staleOver30dCount || 0}`, "Rollout & patch hygiene"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Age (Days)", "Age (Hours)"], rows.slice(0, 40).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      el("span", { class: `pill ${p.ageDays >= 30 ? "pill-warn" : "pill-ok"} mono`, text: `${p.ageDays}d` }),
      `${p.ageHours}h`,
    ])) : el("div", { class: "callout info", text: "No running pods found." }));
  });
}

function openContainerImagesInventoryModal() {
  openLiveAuditModal("Deduplicated Fleet Container Image SBOM", "Building deduplicated container image inventory, registries & digest pinning…", "/v1/live/workloads/container-images-inventory", "container-images-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.images || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Unique Images / Registries", `${sm.uniqueImagesTotal || 0} / ${sm.uniqueRegistriesCount || 0}`, `${sm.totalRunningInstances || 0} total container instances`),
      kpiCard("Digest-Pinned Images", String(sm.digestPinnedImages || 0), "Immutable @sha256 references"),
    ));
    slot.appendChild(rows.length ? buildTable(["Container Image", "Registry", "Pods", "Namespaces"], rows.slice(0, 50).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: r.image }),
      el("span", { class: "mono", style: "font-size:11px", text: r.registry }),
      String(r.instances),
      el("span", { class: "mono", style: "font-size:11px", text: r.namespaces }),
    ])) : el("div", { class: "callout info", text: "No running container images found." }));
  });
}

function openIngressBackendsAuditModal() {
  openLiveAuditModal("Ingress -> Service -> Endpoints Route Health", "Cross-joining Ingress rules with live Endpoints ready IP counts…", "/v1/live/network/ingress-backends-audit", "ingress-backends-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.routes || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Healthy Edge Routes", `${sm.routeHealthPct ?? 100}%`, `${sm.healthyRoutesCount || 0}/${sm.routesTotal || 0} backed by >=1 ready IP`),
      kpiCard("Broken / 0-Endpoint Routes", String(sm.brokenRoutesCount || 0), "Live Ingress-to-Endpoints check"),
    ));
    slot.appendChild(rows.length ? buildTable(["Host / Path", "Service", "Ready IPs", "Status"], rows.slice(0, 50).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.host}${r.path}` }),
      el("span", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.service}` }),
      String(r.readyEndpoints),
      el("span", { class: `pill ${r.healthy ? "pill-ok" : "pill-err"}`, text: r.healthy ? "ready" : "broken" }),
    ])) : el("div", { class: "callout info", text: "No Ingress routes found." }));
  });
}

function openNamespaceCostSplitModal() {
  openLiveAuditModal("FinOps Per-Namespace CPU + RAM Utilization Split", "Computing live 5m per-namespace CPU cores, memory GiB & blended chargeback %…", "/v1/live/finops/namespace-cost-split", "namespace-cost-split", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Total Live Usage", `${sm.totalCpuCores ?? 0} cores / ${sm.totalMemGiB ?? 0} GiB`, `${sm.namespacesCount || 0} active namespaces`), kpiCard("Top Consumer Share", `${sm.topNamespaceSharePct ?? 0}%`, sm.topNamespace || "—")], ["Namespace", "CPU Cores", "Mem GiB", "CPU %", "Mem %", "Blended %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.cpuCores),
      String(n.memGiB),
      `${n.cpuSharePct}%`,
      `${n.memSharePct}%`,
      el("span", { class: "pill pill-info mono", text: `${n.blendedSharePct}%` }),
    ], "No namespace usage telemetry available.");
  });
}

function openHostKernelPressureModal() {
  openLiveAuditModal("Bare-Metal Linux PSI Kernel Pressure Watchdog", "Querying Linux Pressure Stall Information (CPU, Memory & I/O waiting/stalled %)…", "/v1/live/host/kernel-pressure", "host-kernel-pressure", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.dimensions || [];
    renderAuditKpiTable(slot, [kpiCard("CPU / IO Waiting (some)", `${sm.cpuSomePct ?? 0}% / ${sm.ioSomePct ?? 0}%`, sm.healthy ? "Kernel contention low" : "Investigate PSI stalls"), kpiCard("Memory / IO Full Stall", `${sm.memFullPct ?? 0}% / ${sm.ioFullPct ?? 0}%`, "5m full-stall percentage")], ["Linux PSI Dimension (5m)", "Stall %", "Status"], rows, (d) => [
      el("strong", { text: d.dimension }),
      el("span", { class: "mono", text: `${d.stallPct}%` }),
      el("span", { class: `pill ${d.status === "err" ? "pill-err" : d.status === "warn" ? "pill-warn" : "pill-ok"}`, text: d.status }),
    ], "No Linux PSI metrics reported.");
  });
}

function openContainerResourcesGapModal() {
  openLiveAuditModal("Per-Namespace CPU/Memory Requests & Limits Matrix", "Auditing container CPU & memory request/limit completeness across namespaces…", "/v1/live/workloads/container-resources-gap", "container-resources-gap", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Full 4/4 Resource Spec", `${sm.all4CompletePct ?? 0}%`, `${sm.containersScanned || 0} running containers`), kpiCard("CPU Req/Lim · Mem Req/Lim", `${sm.cpuReqPct ?? 0}% / ${sm.cpuLimPct ?? 0}%`, `Mem: ${sm.memReqPct ?? 0}% req / ${sm.memLimPct ?? 0}% lim`)], ["Namespace", "Ctrs", "CPU Req", "CPU Lim", "Mem Req", "Mem Lim", "All 4 %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.cpuReq),
      String(n.cpuLim),
      String(n.memReq),
      String(n.memLim),
      el("span", { class: `pill ${n.all4Pct >= 90 ? "pill-ok" : n.all4Pct >= 50 ? "pill-warn" : "pill-info"} mono`, text: `${n.all4Pct}%` }),
    ], "No running containers scanned.");
  });
}

function openHostpathVolumesModal() {
  openLiveAuditModal("CIS 5.2.x Pod HostPath & Sensitive Mount Scanner", "Scanning running Pods for hostPath volumes, writable mounts & sensitive host paths…", "/v1/live/security/hostpath-volumes", "hostpath-volumes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("HostPath Pods / Mounts", `${sm.podsWithHostPathCount || 0} / ${sm.hostPathMountsTotal || 0}`, `App namespaces: ${sm.appNamespaceHostPathCount || 0}`),
      kpiCard("Writable / Sensitive", `${sm.writableMountsCount || 0} / ${sm.sensitivePathMountsCount || 0}`, `${sm.runningPodsScanned || 0} pods scanned`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Host Path", "Mode", "Risk"], rows.slice(0, 45).map((m) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${m.namespace}/${m.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: m.hostPath }),
      el("span", { class: `pill ${m.readOnly ? "pill-ok" : "pill-warn"}`, text: m.readOnly ? "ro" : "rw" }),
      el("span", { class: `pill ${m.sensitive ? "pill-warn" : "pill-info"}`, text: m.sensitive ? "sensitive" : "standard" }),
    ])) : el("div", { class: "callout ok", text: "Zero hostPath volume mounts detected across running pods." }));
  });
}

function openServicePortsMatrixModal() {
  openLiveAuditModal("Cluster Service Types & Named/Unnamed Ports Matrix", "Auditing Services for ClusterIP/Headless/NodePort/LB types & port naming hygiene…", "/v1/live/network/service-ports-matrix", "service-ports-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Services / Total Ports", `${sm.servicesTotal || 0} / ${sm.portsTotal || 0}`, `${sm.unnamedPortsCount || 0} unnamed ports`),
      kpiCard("Headless / NodePort / LB", `${sm.headlessCount || 0} / ${sm.nodePortCount || 0} / ${sm.loadBalancerCount || 0}`, "Cluster service exposure mix"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Service", "Type", "Ports", "Unnamed"], rows.slice(0, 50).map((s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.service}` }),
      el("span", { class: `pill ${s.type === "NodePort" || s.type === "LoadBalancer" ? "pill-warn" : "pill-info"}`, text: s.type }),
      el("span", { class: "mono", style: "font-size:11px", text: s.ports }),
      el("span", { class: `pill ${s.unnamedPorts > 0 ? "pill-warn" : "pill-ok"}`, text: String(s.unnamedPorts) }),
    ])) : el("div", { class: "callout info", text: "No Services found." }));
  });
}

function openPromTargetsLatencyModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Latency & Series Churn", "Profiling max/avg scrape_duration_seconds & scrape_series_added per job…", "/v1/live/observability/prom-targets-latency", "prom-targets-latency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Slowest Scrape Job", `${sm.slowestJobMs ?? 0} ms`, sm.slowestJob || "—"), kpiCard("Jobs >=1000ms / Series Added", `${sm.jobsOver1000ms || 0} / ${sm.totalSeriesAdded || 0}`, `${sm.jobsCount || 0} active scrape jobs`)], ["Scrape Job", "Max Scrape (ms)", "Avg (ms)", "Series Added"], rows, (j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: j.job }),
      el("span", { class: `pill ${j.maxMs >= 1000 ? "pill-warn" : "pill-ok"} mono`, text: `${j.maxMs} ms` }),
      `${j.avgMs} ms`,
      String(j.seriesAdded),
    ], "No Prometheus scrape duration telemetry reported.");
  });
}

function openHostNetworkErrorsModal() {
  openLiveAuditModal("Bare-Metal Physical NIC 24h Errors & Drops Watchdog", "Querying 24h RX/TX hardware errors, drops & link carrier state per NIC…", "/v1/live/host/network-errors", "host-network-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("NIC Links Up / Total", `${sm.linksUpCount || 0} / ${sm.interfacesCount || 0}`, sm.healthy ? "Zero NIC hardware errors (24h)" : "NIC errors detected!"), kpiCard("24h Errors / Drops", `${sm.totalErrors24h ?? 0} / ${sm.totalDrops24h ?? 0}`, "Physical & bridge interfaces")], ["Interface", "Link", "RX/TX Errs", "RX/TX Drops"], rows, (n) => [
      cellMono(n.device, true),
      el("span", { class: `pill ${n.linkUp ? "pill-ok" : "pill-info"}`, text: n.linkUp ? "UP" : "DOWN" }),
      `${n.rxErrs24h} / ${n.txErrs24h}`,
      `${n.rxDrops24h} / ${n.txDrops24h}`,
    ], "No physical NIC error metrics reported.");
  });
}

function openPodDnsConfigModal() {
  openLiveAuditModal("Pod DNS Policy & ndots Tuning Matrix", "Auditing running Pods for dnsPolicy, ndots tuning & custom dnsConfig options…", "/v1/live/workloads/pod-dns-config", "pod-dns-config", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ClusterFirst / Tuned ndots", `${sm.clusterFirstCount || 0} / ${sm.tunedNdotsCount || 0}`, `${sm.runningPodsScanned || 0} running pods scanned`), kpiCard("Default ndots:5 Pods", String(sm.defaultNdots5Count || 0), `${sm.customDnsConfigCount || 0} with custom dnsConfig`)], ["Namespace", "Pods", "ClusterFirst", "Tuned ndots", "Custom DNS"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.clusterFirst),
      String(n.tunedNdots),
      String(n.customDnsConfig),
    ], "No running pods scanned.");
  });
}

function openPodUserGroupsModal() {
  openLiveAuditModal("Pod fsGroup, OnRootMismatch & GID=0 Audit", "Scanning running Pods for fsGroup, fsGroupChangePolicy, runAsGroup & root GID=0…", "/v1/live/security/pod-user-groups", "pod-user-groups", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("fsGroup / OnRootMismatch", `${sm.withFsGroupCount || 0} / ${sm.onRootMismatchCount || 0}`, `${sm.withRunAsGroupCount || 0} explicit runAsGroup`), kpiCard("Explicit Root GID=0", String(sm.explicitRootGid0Count || 0), `${sm.runningPodsScanned || 0} running pods scanned`)], ["Namespace", "Pods", "fsGroup", "OnRootMismatch", "runAsGroup", "GID=0"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.withFsGroup),
      String(n.onRootMismatch),
      String(n.withRunAsGroup),
      el("span", { class: `pill ${n.explicitRootGid0 > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.explicitRootGid0) }),
    ], "No running pods scanned.");
  });
}

function openPvcAccessModesModal() {
  openLiveAuditModal("PVC StorageClass & AccessMode Distribution", "Aggregating cluster PVCs by StorageClass, AccessMode (RWO/RWX/ROX) & claimed GiB…", "/v1/live/storage/pvc-access-modes", "pvc-access-modes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.groups || [];
    renderAuditKpiTable(slot, [kpiCard("Total PVCs / Claimed GiB", `${sm.pvcsTotal || 0} / ${sm.totalClaimedGiB ?? 0} GiB`, `${sm.blockModeCount || 0} Block-mode PVCs`), kpiCard("RWO / RWX / ROX", `${sm.rwoCount || 0} / ${sm.rwxCount || 0} / ${sm.roxCount || 0}`, "Storage access mode mix")], ["StorageClass", "AccessMode", "VolumeMode", "PVCs", "Claimed GiB"], rows, (g) => [
      cellMono(g.storageClass, true),
      cellMono(g.accessMode),
      g.volumeMode,
      String(g.pvcCount),
      el("span", { class: "mono", text: `${g.claimedGiB} GiB` }),
    ], "No PersistentVolumeClaims found.");
  });
}

function openPromWalCompactionsModal() {
  openLiveAuditModal("Prometheus TSDB Compactions & Query Concurrency", "Querying TSDB compactions, failures, loaded blocks & engine query concurrency…", "/v1/live/observability/prom-wal-compactions", "prom-wal-compactions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Compactions / Failed", `${sm.compactionsTotal || 0} / ${sm.compactionsFailed || 0}`, `Avg duration: ${sm.avgCompactionSec ?? 0}s`), kpiCard("Blocks / Query Slots", `${sm.blocksLoaded || 0} blks · ${sm.activeQueries || 0}/${sm.maxConcurrentQueries || 0}`, sm.healthy ? "TSDB compaction engine healthy" : "Compaction failure detected!")], ["Prometheus TSDB Metric", "Value", "Status"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
      el("span", { class: `pill ${m.status === "err" ? "pill-err" : m.status === "warn" ? "pill-warn" : "pill-ok"}`, text: m.status }),
    ], "No Prometheus TSDB compaction telemetry available.");
  });
}

function openPlatformSeal550Modal() {
  openLiveAuditModal("550-OpenAPI / 360-MCP / 203-Hub Readiness Seal", "Generating tamper-evident SHA-256 executive readiness seal across all 550+ endpoints…", "/v1/live/platform/seal-550", "platform-seal-550", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Surface", `${res.openapiPaths || 550} OpenAPI`, `${res.liveMcpTools || 360} live MCP tools · ${res.diagnosticsHubAudits || 203} Hub audits`),
      kpiCard("SHA-256 Executive Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Backend / Capability", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodRestartHistoryModal() {
  openLiveAuditModal("Fleet Container Restart & Termination Ledger", "Scanning container restartCounts and lastState.terminated exit reasons…", "/v1/live/workloads/pod-restart-history", "pod-restart-history", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Zero-Restart Containers", `${sm.cleanZeroRestartPct ?? 100}%`, `${sm.containersWithRestarts || 0}/${sm.containersScanned || 0} restarted`),
      kpiCard("Total Restarts / OOMs", `${sm.totalLifetimeRestarts || 0} / ${sm.lastTerminatedOomCount || 0}`, "Lifetime pod restarts & OOMKilled"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod / Container", "Restarts", "Last Reason", "Exit"], rows.slice(0, 45).map((c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      el("span", { class: `pill ${c.restarts >= 5 ? "pill-err" : "pill-warn"} mono`, text: String(c.restarts) }),
      cellMono(c.lastReason),
      String(c.exitCode),
    ])) : el("div", { class: "callout ok", text: "100% of running containers have zero lifetime restarts." }));
  });
}

function openPodVolumeTypesModal() {
  openLiveAuditModal("Cluster-Wide Pod Volume Source Type Distribution", "Classifying every volume mount across running Pods by volume source type…", "/v1/live/workloads/pod-volume-types", "pod-volume-types", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.types || [];
    renderAuditKpiTable(slot, [kpiCard("Total Pod Volumes", String(sm.volumesTotal || 0), `${sm.distinctTypesCount || 0} distinct volume types`), kpiCard("PVC / EmptyDir / HostPath", `${sm.pvcVolumesCount || 0} / ${sm.emptyDirVolumesCount || 0} / ${sm.hostPathVolumesCount || 0}`, "Storage mount surface")], ["Volume Source Type", "Mounts", "Share %", "Namespaces"], rows, (v) => [
      cellMono(v.volumeType, true),
      String(v.count),
      `${v.sharePct}%`,
      String(v.namespacesCount),
    ], "No pod volumes found.");
  });
}

function openPodReadinessGatesModal() {
  openLiveAuditModal("Pod Lifecycle Conditions & ReadinessGates Triage", "Inspecting PodScheduled, Initialized, ContainersReady & Ready conditions…", "/v1/live/security/pod-readiness-gates", "pod-readiness-gates", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.failingPods || [];
    renderAuditKpiTable(slot, [kpiCard("Full Lifecycle Ready", `${sm.lifecycleReadinessPct ?? 100}%`, `${sm.allConditionsTrueCount || 0}/${sm.activePodsScanned || 0} pods passing all 4`), kpiCard("Failing / Custom Gates", `${sm.failingConditionsCount || 0} / ${sm.customReadinessGatesPods || 0}`, "Pod condition bottlenecks")], ["Namespace / Pod", "Phase", "Failing Conditions", "Gates"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      p.phase,
      el("span", { class: "pill pill-warn mono", text: p.failingConditions }),
      String(p.customGates),
    ], "100% of active pods satisfy PodScheduled, Initialized, ContainersReady, and Ready.", "ok");
  });
}

function openPodMemoryHeadroomModal() {
  openLiveAuditModal("FinOps Top 20 Over-Provisioned RAM Slack Containers", "Finding containers with the largest reclaimable memory request minus working-set slack…", "/v1/live/finops/pod-memory-headroom", "pod-memory-headroom", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Total Reclaimable RAM", `${sm.totalReclaimableGiB ?? 0} GiB`, `${sm.under30PctUtilCount || 0} containers <30% utilized`), kpiCard("Largest Single Slack", `${sm.topContainerSlackMiB ?? 0} MiB`, `${sm.containersEvaluated || 0} containers evaluated`)], ["Namespace / Pod / Container", "Req / WS (MiB)", "Slack MiB", "Util %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      `${c.requestMiB} / ${c.workingSetMiB}`,
      el("span", { class: "pill pill-info mono", text: `${c.slackMiB} MiB` }),
      `${c.utilPct}%`,
    ], "No memory request headroom data reported.");
  });
}

function openHostMemoryAllocatorModal() {
  openLiveAuditModal("Bare-Metal Linux /proc/meminfo Allocator Map", "Querying AnonPages, PageCache, Buffers, Slab (Reclaimable/Unreclaimable), Shmem & PageTables…", "/v1/live/host/memory-allocator", "host-memory-allocator", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.buckets || [];
    renderAuditKpiTable(slot, [kpiCard("AnonPages / PageCache", `${sm.anonPagesGiB ?? 0} / ${sm.pageCacheGiB ?? 0} GiB`, `Shmem: ${sm.shmemGiB ?? 0} GiB`), kpiCard("Kernel Slab / PageTables", `${sm.slabTotalGiB ?? 0} / ${sm.pageTablesGiB ?? 0} GiB`, sm.healthy ? "Slab & page tables healthy" : "Inspect slab unreclaimable")], ["Linux Kernel Memory Bucket", "Allocated (GiB)"], rows, (b) => [
      el("strong", { text: b.bucket }),
      el("span", { class: "mono", text: `${b.gib} GiB` }),
    ], "No host memory allocator metrics reported.");
  });
}

function openContainerProbesDetailModal() {
  openLiveAuditModal("Container Probe Handler Mix & Aggressive Intervals", "Classifying health probes by httpGet, tcpSocket, exec & grpc and periodSeconds <= 5…", "/v1/live/workloads/container-probes-detail", "container-probes-detail", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.probes || [];
    renderAuditKpiTable(slot, [kpiCard("HTTP / TCP / Exec / gRPC", `${sm.httpGetCount || 0} / ${sm.tcpSocketCount || 0} / ${sm.execForkProbesCount || 0} / ${sm.grpcCount || 0}`, `${sm.probesTotal || 0} probes total`), kpiCard("Aggressive (<=5s) Probes", String(sm.aggressivePeriodLe5sCount || 0), "High-frequency probe overhead")], ["Namespace / Pod / Container", "Probe", "Handler", "Period / Tmo"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}:${p.container}` }),
      p.probe,
      el("span", { class: `pill ${p.handler === "exec" ? "pill-warn" : "pill-info"} mono`, text: p.handler }),
      `${p.periodSec}s / ${p.timeoutSec}s`,
    ], "Zero exec-fork or aggressive <=5s probes detected.", "ok");
  });
}

function openPodSysctlsIpcModal() {
  openLiveAuditModal("CIS 5.2 Pod Sysctls, SharePID & ProcMount Audit", "Scanning running Pods for sysctls, shareProcessNamespace, unmasked procMount & privEsc…", "/v1/live/security/pod-sysctls-ipc", "pod-sysctls-ipc", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.findings || [];
    renderAuditKpiTable(slot, [kpiCard("Sysctls / SharePID / Unmasked", `${sm.podsWithSysctlsCount || 0} / ${sm.shareProcessNamespaceCount || 0} / ${sm.unmaskedProcMountCount || 0}`, sm.cleanKernelBoundary ? "Clean kernel isolation" : "Review findings below"), kpiCard("Missing noPrivEsc Pods", String(sm.podsMissingNoPrivEscCount || 0), `${sm.runningPodsScanned || 0} running pods scanned`)], ["Namespace / Pod", "Sysctls", "SharePID", "Unmasked Proc"], rows, (f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: f.sysctls }),
      f.shareProcessNamespace ? "YES" : "no",
      f.unmaskedProcMount ? "YES" : "no",
    ], "Zero pods declare custom sysctls, shareProcessNamespace, or unmasked procMount.", "ok");
  });
}

function openIngressClassesModal() {
  openLiveAuditModal("IngressClass Distribution & Legacy Annotation Audit", "Grouping Ingresses by ingressClassName & checking deprecated annotations…", "/v1/live/network/ingress-classes", "ingress-classes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.classes || [];
    renderAuditKpiTable(slot, [kpiCard("Ingresses / Classes", `${sm.ingressesTotal || 0} / ${sm.distinctClassesCount || 0}`, `${sm.unsetClassCount || 0} unset ingressClassName`), kpiCard("Legacy Class Annotations", String(sm.legacyAnnotationCount || 0), "kubernetes.io/ingress.class")], ["IngressClass", "Ingresses", "Path Rules"], rows, (c) => [
      cellMono(c.ingressClass, true),
      String(c.ingresses),
      String(c.pathRules),
    ], "No Ingresses found.");
  });
}

function openPodCpuHeadroomModal() {
  openLiveAuditModal("FinOps Top 20 Over-Provisioned CPU Slack Containers", "Ranking containers with the largest reclaimable CPU request minus 5m usage slack…", "/v1/live/finops/pod-cpu-headroom", "pod-cpu-headroom", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.containers || [];
    renderAuditKpiTable(slot, [kpiCard("Total Reclaimable CPU", `${sm.totalReclaimableCores ?? 0} cores`, `${sm.under20PctUtilCount || 0} containers <20% utilized`), kpiCard("Top Container Slack", `${sm.topContainerSlackMilli || 0}m`, `${sm.containersEvaluated || 0} containers evaluated`)], ["Namespace / Pod / Container", "Req / Use (m)", "Slack (m)", "Util %"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      `${c.requestMilli}m / ${c.usageMilli}m`,
      el("span", { class: "pill pill-info mono", text: `${c.slackMilli}m` }),
      `${c.utilPct}%`,
    ], "No CPU request headroom data reported.");
  });
}

function openHostContextSwitchesModal() {
  openLiveAuditModal("Bare-Metal Linux Scheduler & Load-Per-Core Profiler", "Querying 5m context switches/s, forks/s, runnable/blocked procs & load-per-core…", "/v1/live/host/context-switches", "host-context-switches", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Context Switches / Forks", `${sm.contextSwitchesPerSec ?? 0}/s · ${sm.forksPerSec ?? 0}/s`, `Runnable: ${sm.procsRunning || 0} · Blocked: ${sm.procsBlocked || 0}`), kpiCard("5m Load / Thread", `${sm.load5PerCore ?? 0} (${sm.cpuThreads || 0}T)`, sm.healthy ? "Scheduler headroom healthy" : "Elevated CPU run-queue")], ["Linux Scheduler Metric", "Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No scheduler metrics reported.");
  });
}

function openContainerArgsAuditModal() {
  openLiveAuditModal("Container Entrypoint Overrides & Shell-Wrapper Audit", "Auditing running containers for custom command overrides and sh -c/bash -c SIGTERM traps…", "/v1/live/workloads/container-args-audit", "container-args-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.shellWrappers || [];
    renderAuditKpiTable(slot, [kpiCard("Direct-Exec Posture", `${sm.directExecPct ?? 100}%`, `${sm.shellWrapperCount || 0} shell-wrapped / ${sm.containersScanned || 0} containers`), kpiCard("Custom Cmd / Image Default", `${sm.customCommandCount || 0} / ${sm.imageDefaultEntrypointCount || 0}`, "Zero secret values inspected")], ["Namespace / Pod / Container", "Entrypoint", "Args"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}:${r.container}` }),
      el("span", { class: "pill pill-warn mono", text: r.entrypoint }),
      r.hasArgs ? "yes" : "no",
    ], "Zero containers wrap their PID 1 entrypoint in sh/bash.", "ok");
  });
}

function openNetworkpolicyCoverageDetailModal() {
  openLiveAuditModal("Zero-Trust Default-Deny NetworkPolicy Verification", "Checking active namespaces for podSelector:{} default-deny-ingress & default-deny-egress…", "/v1/live/security/networkpolicy-coverage-detail", "networkpolicy-coverage-detail", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Default-Deny Ingress", `${sm.defaultDenyIngressPct ?? 0}%`, `${sm.defaultDenyIngressCount || 0}/${sm.namespacesAudited || 0} namespaces`), kpiCard("Default-Deny Egress", `${sm.defaultDenyEgressPct ?? 0}%`, `${sm.defaultDenyEgressCount || 0}/${sm.namespacesAudited || 0} namespaces`)], ["Namespace", "Policies", "Default-Deny Ingress", "Default-Deny Egress"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.policies),
      el("span", { class: `pill ${n.defaultDenyIngress ? "pill-ok" : "pill-warn"}`, text: n.defaultDenyIngress ? "enforced" : "missing" }),
      el("span", { class: `pill ${n.defaultDenyEgress ? "pill-ok" : "pill-info"}`, text: n.defaultDenyEgress ? "enforced" : "open" }),
    ], "No namespaces audited.");
  });
}

function openLonghornJobsHealthModal() {
  openLiveAuditModal("Longhorn BackupVolume Footprint & Error Watchdog", "Inspecting Longhorn BackupVolumes for stored GiB, lastBackupAt & target errors…", "/v1/live/storage/longhorn-jobs-health", "longhorn-jobs-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.backupVolumes || [];
    renderAuditKpiTable(slot, [kpiCard("BackupVolumes / Stored", `${sm.backupVolumesTotal || 0} / ${sm.totalStoredGiB ?? 0} GiB`, sm.healthy ? "Zero backup target errors" : "Backup target errors found"), kpiCard("Errors / Missing Backup", `${sm.withErrorsCount || 0} / ${sm.missingLastBackupCount || 0}`, "Off-site backup integrity")], ["BackupVolume", "Stored GiB", "Last Backup", "Status"], rows, (b) => [
      el("strong", { class: "mono", style: "font-size:11px", text: b.name }),
      `${b.dataStoredGiB} GiB`,
      el("span", { class: "mono", style: "font-size:11px", text: b.lastBackupAt || b.lastBackupName }),
      el("span", { class: `pill ${b.hasErrors ? "pill-err" : "pill-ok"}`, text: b.hasErrors ? "error" : "ok" }),
    ], "No Longhorn BackupVolumes found.");
  });
}

function openPromTargetsHealthSummaryModal() {
  openLiveAuditModal("Prometheus Per-Job Relabeling & Target Health", "Comparing scrape_samples_scraped vs post_metric_relabeling and up/down targets per job…", "/v1/live/observability/prom-targets-health-summary", "prom-targets-health-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Targets Up / Down", `${sm.targetsUpTotal || 0} / ${sm.targetsDownTotal || 0}`, `${sm.jobsCount || 0} scrape jobs`), kpiCard("Dropped by Relabeling", String(sm.totalDroppedByRelabel || 0), "Samples filtered before TSDB")], ["Scrape Job", "Up/Down", "Scraped", "Kept", "Dropped"], rows, (j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: j.job }),
      el("span", { class: `pill ${j.targetsDown > 0 ? "pill-err" : "pill-ok"} mono`, text: `${j.targetsUp}/${j.targetsDown}` }),
      String(j.scrapedSamples),
      String(j.keptSamples),
      String(j.droppedByRelabel),
    ], "No Prometheus scrape job data reported.");
  });
}

function openHostDiskSpaceTrendsModal() {
  openLiveAuditModal("Bare-Metal 24h Disk Growth & 85%-Full Runway", "Comparing physical mountpoint free GiB now vs 24h ago to forecast fill rate…", "/v1/live/host/disk-space-trends", "host-disk-space-trends", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Used / 24h Growth", `${sm.peakUsedPct ?? 0}% · ${sm.maxGrowth24hGiB ?? 0} GiB/d`, `${sm.mountsTracked || 0} physical mounts`), kpiCard("Urgent (<14d to 85%)", String(sm.urgentUnder14DaysCount || 0), "Linear capacity runway")], ["Mountpoint", "Size GiB", "Used %", "24h Delta GiB", "Days to 85%"], rows, (m) => [
      cellMono(m.mountpoint, true),
      `${m.sizeGiB} GiB`,
      el("span", { class: `pill ${m.usedPct >= 85 ? "pill-err" : m.usedPct >= 75 ? "pill-warn" : "pill-ok"} mono`, text: `${m.usedPct}%` }),
      `${m.growth24hGiB > 0 ? "+" : ""}${m.growth24hGiB}`,
      m.daysTo85Pct != null ? `${m.daysTo85Pct}d` : "steady/shrinking",
    ], "No physical filesystem trend metrics reported.");
  });
}

function openPodTerminationGraceModal() {
  openLiveAuditModal("Pod TerminationGracePeriodSeconds Audit", "Classifying running Pods by graceful drain timeout (0s SIGKILL vs default 30s vs extended)…", "/v1/live/workloads/pod-termination-grace", "pod-termination-grace", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.customPods || [];
    renderAuditKpiTable(slot, [kpiCard("0s SIGKILL / <30s Short", `${sm.zeroSecondSigkillCount || 0} / ${sm.shortUnder30sCount || 0}`, `${sm.runningPodsScanned || 0} running pods scanned`), kpiCard("Default 30s / Extended >30s", `${sm.default30sCount || 0} / ${sm.extendedOver30sCount || 0}`, "Graceful drain configuration")], ["Namespace / Pod", "Grace (s)", "Tier"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      `${p.graceSeconds}s`,
      el("span", { class: `pill ${p.tier === "zero-sigkill" ? "pill-err" : p.tier === "short" ? "pill-warn" : "pill-ok"}`, text: p.tier }),
    ], "All running pods use the standard 30s graceful termination period.", "ok");
  });
}

function openDeploymentReplicasAuditModal() {
  openLiveAuditModal("Deployment Replica Tiers (Dormant / Single / HA)", "Auditing cluster Deployments by desired replicas, readiness & paused state…", "/v1/live/workloads/deployment-replicas-audit", "deployment-replicas-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("HA (>=2) / Single / Dormant", `${sm.haMultiReplicaCount || 0} / ${sm.singleReplicaCount || 0} / ${sm.dormantZeroCount || 0}`, `HA share: ${sm.haPct ?? 0}% (${sm.deploymentsTotal || 0} total)`),
      kpiCard("Unready / Paused", `${sm.unreadyCount || 0} / ${sm.pausedCount || 0}`, "Rollout convergence check"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Deployment", "Ready / Desired", "Tier", "Paused"], rows.slice(0, 50).map((d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.deployment}` }),
      el("span", { class: `pill ${d.ready < d.desired ? "pill-err" : "pill-ok"} mono`, text: `${d.ready}/${d.desired}` }),
      d.tier,
      d.paused ? "PAUSED" : "—",
    ])) : el("div", { class: "callout info", text: "No Deployments found." }));
  });
}

function openPvcOrphanClaimsModal() {
  openLiveAuditModal("Unmounted / Orphaned PVC FinOps Finder", "Cross-joining Bound PVCs against all Pod volume mounts to detect unmounted storage…", "/v1/live/storage/pvc-orphan-claims", "pvc-orphan-claims", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.unmountedPvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Mounted PVCs", `${sm.mountedPct ?? 100}%`, `${sm.mountedCount || 0}/${sm.pvcsTotal || 0} actively mounted`), kpiCard("Unmounted / Orphan PVCs", String(sm.unmountedOrphanCount || 0), "Candidate storage cleanup")], ["Namespace / PVC", "Phase", "StorageClass", "Requested"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pvc}` }),
      p.phase,
      cellMono(p.storageClass),
      p.requested,
    ], "100% of PersistentVolumeClaims are actively mounted by pods (zero orphaned PVCs).", "ok");
  });
}

function openPromSeriesChurnModal() {
  openLiveAuditModal("Prometheus TSDB 24h Series Churn & Chunks", "Querying TSDB active head series, chunks, symbol table MiB & 24h churn ratio…", "/v1/live/observability/prom-series-churn", "prom-series-churn", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Head Series / Chunks", `${sm.headSeries || 0} / ${sm.headChunks || 0}`, `Symbol table: ${sm.symbolTableMiB ?? 0} MiB`), kpiCard("24h Churn Ratio", `${sm.churnRatio24h ?? 0}x`, sm.healthy ? "Stable TSDB cardinality" : "High 24h label churn!")], ["Prometheus TSDB Churn Metric", "Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No Prometheus TSDB churn metrics reported.");
  });
}

function openHostUptimeBootAuditModal() {
  openLiveAuditModal("Bare-Metal Host Uptime, Boot & Kernel Audit", "Querying host boot timestamp, continuous uptime days, kernel release & OS identity…", "/v1/live/host/uptime-boot-audit", "host-uptime-boot-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.details || [];
    renderAuditKpiTable(slot, [kpiCard("Continuous Uptime", `${sm.uptimeDays ?? 0} days`, `Booted: ${sm.bootTimestamp || "—"}`), kpiCard("Kernel Reboot Drift (>90d)", sm.rebootDriftOver90d ? "DUE" : "FRESH", sm.kernelRelease || "Linux")], ["Bare-Metal Host Attribute", "Value"], rows, (d) => [
      el("strong", { text: d.field }),
      cellMono(String(d.value)),
    ], "No host boot telemetry reported.");
  });
}

function openPodPhaseSummaryModal() {
  openLiveAuditModal("Per-Namespace Pod Phase & Readiness Matrix", "Counting Running, Pending, Succeeded & Failed Pods and container readiness…", "/v1/live/workloads/pod-phase-summary", "pod-phase-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Container Readiness", `${sm.containerReadyPct ?? 100}%`, `${sm.readyContainers || 0}/${sm.totalContainers || 0} containers ready`), kpiCard("Running / Pending / Failed", `${sm.runningCount || 0} / ${sm.pendingCount || 0} / ${sm.failedCount || 0}`, `${sm.podsTotal || 0} pods total`)], ["Namespace", "Pods", "Running", "Pending", "Failed", "Ready Ctrs"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.running),
      el("span", { class: `pill ${n.pending > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.pending) }),
      el("span", { class: `pill ${n.failed > 0 ? "pill-err" : "pill-ok"}`, text: String(n.failed) }),
      `${n.readyContainers}/${n.totalContainers}`,
    ], "No pods found.");
  });
}

function openPodImageDigestsModal() {
  openLiveAuditModal("Supply-Chain Container Image Digest Pinning", "Auditing running containers for immutable @sha256: digests vs mutable tags…", "/v1/live/security/pod-image-digests", "pod-image-digests", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Digest-Pinned Containers", `${sm.digestPinnedPct ?? 0}%`, `${sm.digestPinnedCount || 0}/${sm.containersScanned || 0} @sha256 pinned`), kpiCard("Floating :latest Tags", String(sm.floatingLatestCount || 0), `${sm.tagOnlyCount || 0} tag-only references`)], ["Namespace", "Ctrs", "@sha256 Pinned", "Tag-Only", ":latest", "Pinned %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.digestPinned),
      String(n.tagOnly),
      el("span", { class: `pill ${n.latestTag > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.latestTag) }),
      `${n.digestPinnedPct}%`,
    ], "No running containers scanned.");
  });
}

function openIngressHostsInventoryModal() {
  openLiveAuditModal("Public Attack-Surface Ingress FQDNs Directory", "Cataloging all exposed Ingress FQDNs, apex domains, TLS flags & path counts…", "/v1/live/network/ingress-hosts-inventory", "ingress-hosts-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hosts || [];
    renderAuditKpiTable(slot, [kpiCard("Exposed FQDNs / Apexes", `${sm.uniqueHostsTotal || 0} / ${sm.apexDomainsCount || 0}`, `${sm.totalPathsExposed || 0} HTTP path rules`), kpiCard("TLS-Terminated Hosts", `${sm.tlsHostsCount || 0}/${sm.uniqueHostsTotal || 0}`, "External HTTPS posture")], ["FQDN", "Apex Domain", "Namespaces", "Paths", "TLS"], rows, (h) => [
      el("strong", { class: "mono", style: "font-size:11px", text: h.host }),
      cellMono(h.apexDomain),
      el("span", { class: "mono", style: "font-size:11px", text: h.namespaces }),
      String(h.pathsCount),
      el("span", { class: `pill ${h.tls ? "pill-ok" : "pill-err"}`, text: h.tls ? "HTTPS" : "HTTP" }),
    ], "No Ingress hosts exposed.");
  });
}

function openPromAlertRulesSummaryModal() {
  openLiveAuditModal("Prometheus Alerting & Recording Rules Matrix", "Inspecting loaded Prometheus rules by type, severity & firing/pending state…", "/v1/live/observability/prom-alert-rules-summary", "prom-alert-rules-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.severities || [];
    renderAuditKpiTable(slot, [kpiCard("Alerting / Recording Rules", `${sm.alertingRulesTotal || 0} / ${sm.recordingRulesTotal || 0}`, `${sm.groupsCount || 0} rule groups · ${sm.unhealthyRulesCount || 0} unhealthy`), kpiCard("Firing / Pending Alerts", `${sm.firingAlertsCount || 0} / ${sm.pendingAlertsCount || 0}`, "Live rule evaluation state")], ["Severity Label", "Alert Rules", "Firing", "Pending"], rows, (s) => [
      cellMono(s.severity, true),
      String(s.total),
      el("span", { class: `pill ${s.firing > 0 ? "pill-err" : "pill-ok"}`, text: String(s.firing) }),
      el("span", { class: `pill ${s.pending > 0 ? "pill-warn" : "pill-ok"}`, text: String(s.pending) }),
    ], "No Prometheus rule severities reported.");
  });
}

function openHostCpuStealIowaitModal() {
  openLiveAuditModal("Bare-Metal 1h Sustained CPU Modes & IOWait", "Querying 1-hour sustained user, system, iowait, steal, irq, softirq & idle CPU %…", "/v1/live/host/cpu-steal-iowait", "host-cpu-steal-iowait", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.modes || [];
    renderAuditKpiTable(slot, [kpiCard("1h Sustained Busy CPU", `${sm.busy1hPct ?? 0}%`, `User ${sm.user1hPct ?? 0}% · Sys ${sm.system1hPct ?? 0}%`), kpiCard("1h IOWait / Steal", `${sm.iowait1hPct ?? 0}% / ${sm.steal1hPct ?? 0}%`, sm.healthy ? "Clean bare-metal CPU profile" : "Sustained CPU/IO contention")], ["Linux CPU Mode (1h Avg)", "Share %"], rows, (m) => [
      cellMono(m.mode, true),
      el("span", { class: "mono", text: `${m.pct1h}%` }),
    ], "No 1h CPU mode metrics reported.");
  });
}

function openPodAnnotationsAuditModal() {
  openLiveAuditModal("Pod Observability, Checksum & Seccomp Annotations", "Auditing Pod prometheus.io/scrape, restartedAt, checksum/* & alpha seccomp annotations…", "/v1/live/workloads/pod-annotations-audit", "pod-annotations-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("PromScrape / Checksum", `${sm.promScrapeAnnotated || 0} / ${sm.checksumAnnotated || 0}`, `${sm.rolloutRestartedAnnotated || 0} rollout-restarted pods`), kpiCard("Deprecated Alpha Seccomp", String(sm.deprecatedAlphaSeccompCount || 0), `${sm.runningPodsScanned || 0} running pods scanned`)], ["Namespace", "Pods", "PromScrape", "RestartedAt", "Checksum", "AlphaSeccomp"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.promScrape),
      String(n.restartedAt),
      String(n.checksum),
      el("span", { class: `pill ${n.alphaSeccomp > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.alphaSeccomp) }),
    ], "No running pods scanned.");
  });
}

function openStatefulsetStorageAuditModal() {
  openLiveAuditModal("StatefulSet Storage & PodManagement Audit", "Inspecting StatefulSet podManagementPolicy, updateStrategy & volumeClaimTemplates…", "/v1/live/workloads/statefulset-storage-audit", "statefulset-storage-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.statefulsets || [];
    renderAuditKpiTable(slot, [kpiCard("OrderedReady / Parallel", `${sm.orderedReadyCount || 0} / ${sm.parallelCount || 0}`, `${sm.statefulSetsTotal || 0} StatefulSets total`), kpiCard("With VolumeTemplates", String(sm.withVolumeClaimTemplatesCount || 0), `${sm.onDeleteStrategyCount || 0} OnDelete updateStrategy`)], ["Namespace / StatefulSet", "Ready", "Service", "PodMgmt", "Update", "VCTs"], rows, (s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.name}` }),
      cellMono(s.ready),
      el("span", { class: "mono", style: "font-size:11px", text: s.serviceName }),
      s.podManagement,
      s.updateStrategy,
      String(s.volumeTemplates),
    ], "No StatefulSets found.");
  });
}

function openExternalsecretsStoresModal() {
  openLiveAuditModal("ExternalSecret SecretStore Bindings Matrix", "Grouping ExternalSecrets by SecretStore/ClusterSecretStore & refreshInterval…", "/v1/live/security/externalsecrets-stores", "externalsecrets-stores", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.stores || [];
    renderAuditKpiTable(slot, [kpiCard("ExternalSecrets Synced", `${sm.syncPct ?? 100}%`, `${sm.syncedCount || 0}/${sm.externalSecretsTotal || 0} Ready`), kpiCard("SecretStores Referenced", String(sm.storesReferencedCount || 0), "Vault ESO store bindings")], ["Store Kind", "Store Name", "Synced / Total", "Refresh Intervals"], rows, (s) => [
      s.storeKind,
      cellMono(s.storeName, true),
      el("span", { class: `pill ${s.synced < s.count ? "pill-err" : "pill-ok"} mono`, text: `${s.synced}/${s.count}` }),
      cellMono(s.intervals),
    ], "No ExternalSecrets found.");
  });
}

function openNamespaceRequestsVsLimitsModal() {
  openLiveAuditModal("FinOps Per-Namespace CPU & Memory Burst Multipliers", "Computing Limits-to-Requests overcommit ratios per namespace…", "/v1/live/finops/namespace-requests-vs-limits", "namespace-requests-vs-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster CPU / RAM Burst", `${sm.clusterCpuBurstX ?? 0}x / ${sm.clusterMemBurstX ?? 0}x`, `${sm.namespacesCount || 0} namespaces`), kpiCard("Total Limits Allocated", `${sm.totalCpuLimCores ?? 0} cores / ${sm.totalMemLimGiB ?? 0} GiB`, "Sum of container ceilings")], ["Namespace", "CPU Req/Lim", "CPU Burst", "Mem Req/Lim (GiB)", "Mem Burst"], rows, (n) => [
      cellMono(n.namespace, true),
      `${n.cpuReq} / ${n.cpuLim}`,
      el("span", { class: `pill ${n.cpuBurstX >= 8 ? "pill-warn" : "pill-info"} mono`, text: `${n.cpuBurstX}x` }),
      `${n.memReqGiB} / ${n.memLimGiB}`,
      el("span", { class: `pill ${n.memBurstX >= 4 ? "pill-warn" : "pill-info"} mono`, text: `${n.memBurstX}x` }),
    ], "No namespace request/limit telemetry reported.");
  });
}

function openHostDiskInodesDetailModal() {
  openLiveAuditModal("Bare-Metal Physical Mountpoint Inode Exhaustion Guard", "Querying physical filesystem total, used & free inode counts…", "/v1/live/host/disk-inodes-detail", "host-disk-inodes-detail", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Inode Usage", `${sm.peakInodeUsedPct ?? 0}%`, sm.healthy ? "Ample inode headroom" : "High inode usage!"), kpiCard("Total Inodes Used", String(sm.totalInodesUsed || 0), `${sm.mountsTracked || 0} physical mounts`)], ["Mountpoint", "Used Inodes", "Free Inodes", "Total", "Used %"], rows, (m) => [
      cellMono(m.mountpoint, true),
      String(m.usedInodes),
      String(m.freeInodes),
      String(m.totalInodes),
      el("span", { class: `pill ${m.usedPct >= 80 ? "pill-err" : m.usedPct >= 60 ? "pill-warn" : "pill-ok"} mono`, text: `${m.usedPct}%` }),
    ], "No physical filesystem inode metrics reported.");
  });
}

function openDaemonsetTolerationsModal() {
  openLiveAuditModal("DaemonSet Tolerations & HostNetwork Audit", "Inspecting DaemonSets for updateStrategy, hostNetwork & catch-all taint tolerations…", "/v1/live/workloads/daemonset-tolerations", "daemonset-tolerations", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.daemonsets || [];
    renderAuditKpiTable(slot, [kpiCard("DaemonSets / RollingUpdate", `${sm.daemonSetsTotal || 0} / ${sm.rollingUpdateCount || 0}`, `${sm.toleratesAllTaintsCount || 0} tolerate all taints`), kpiCard("HostNetwork DaemonSets", String(sm.hostNetworkCount || 0), "Node-level network agents")], ["Namespace / DaemonSet", "Ready", "Strategy", "HostNet", "All-Taints"], rows, (d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.name}` }),
      cellMono(d.ready),
      d.updateStrategy,
      d.hostNetwork ? "yes" : "no",
      d.toleratesAllTaints ? "yes" : "no",
    ], "No DaemonSets found.");
  });
}

function openPodServiceaccountUsageModal() {
  openLiveAuditModal("Pod ServiceAccount Identity Concentration", "Ranking Pod ServiceAccounts & measuring dedicated vs 'default' SA posture…", "/v1/live/security/pod-serviceaccount-usage", "pod-serviceaccount-usage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.serviceAccounts || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Dedicated SA Posture", `${sm.dedicatedSaPct ?? 100}%`, `${sm.distinctServiceAccounts || 0} distinct ServiceAccounts`),
      kpiCard("Shared 'default' SA Pods", String(sm.defaultSaPodsCount || 0), `${sm.runningPodsScanned || 0} running pods scanned`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / ServiceAccount", "Pods", "Identity"], rows.slice(0, 50).map((s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.serviceAccount}` }),
      String(s.pods),
      el("span", { class: `pill ${s.isDefault ? "pill-warn" : "pill-ok"}`, text: s.isDefault ? "default" : "dedicated" }),
    ])) : el("div", { class: "callout info", text: "No running pods scanned." }));
  });
}

function openIngressPathTypesModal() {
  openLiveAuditModal("Ingress HTTP PathType Portability Audit", "Analyzing Ingress rules by Prefix, Exact & ImplementationSpecific pathTypes…", "/v1/live/network/ingress-path-types", "ingress-path-types", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.types || [];
    renderAuditKpiTable(slot, [kpiCard("Portable PathTypes", `${sm.portablePathTypesPct ?? 100}%`, `${sm.pathRulesTotal || 0} total HTTP path rules`), kpiCard("ImplSpecific / Deep Paths", `${sm.implementationSpecificCount || 0} / ${sm.deepOrWildcardPathsCount || 0}`, "Controller portability check")], ["PathType", "Rules", "Share %"], rows, (r) => [
      cellMono(r.pathType, true),
      String(r.count),
      `${r.sharePct}%`,
    ], "No Ingress path rules found.");
  });
}

function openPromScrapeTargetsByNsModal() {
  openLiveAuditModal("Prometheus Targets & Samples by Namespace", "Grouping Prometheus up/down targets and scraped samples by Kubernetes namespace…", "/v1/live/observability/prom-scrape-targets-by-ns", "prom-scrape-targets-by-ns", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Targets Up / Down", `${sm.targetsUpTotal || 0} / ${sm.targetsDownTotal || 0}`, `${sm.namespacesObserved || 0} observed namespaces`), kpiCard("Total Samples / Scrape", String(sm.totalSamples || 0), "Per-namespace ingestion distribution")], ["Namespace", "Up", "Down", "Samples"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.targetsUp),
      el("span", { class: `pill ${n.targetsDown > 0 ? "pill-err" : "pill-ok"}`, text: String(n.targetsDown) }),
      cellMono(String(n.samples)),
    ], "No namespace scrape metrics reported.");
  });
}

function openHostNetworkThroughput1hModal() {
  openLiveAuditModal("Bare-Metal NIC 1h Throughput & 24h Traffic (GiB)", "Querying 1h sustained RX/TX Mbps & 24h cumulative GiB across physical NICs…", "/v1/live/host/network-throughput-1h", "host-network-throughput-1h", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("1h Sustained RX / TX", `${sm.totalRxMbps1h ?? 0} / ${sm.totalTxMbps1h ?? 0} Mbps`, `${sm.interfacesCount || 0} physical NICs`), kpiCard("24h Total RX / TX", `${sm.totalRxGiB24h ?? 0} / ${sm.totalTxGiB24h ?? 0} GiB`, "Daily bare-metal bandwidth")], ["Interface", "RX Mbps (1h)", "TX Mbps (1h)", "RX GiB (24h)", "TX GiB (24h)"], rows, (n) => [
      cellMono(n.device, true),
      String(n.rxMbps1h),
      String(n.txMbps1h),
      `${n.rxGiB24h} GiB`,
      `${n.txGiB24h} GiB`,
    ], "No physical NIC bandwidth telemetry reported.");
  });
}

function openCronjobHistoryLimitsModal() {
  openLiveAuditModal("CronJob History Limits & ConcurrencyPolicy Audit", "Auditing CronJobs for history retention limits, concurrencyPolicy & suspend state…", "/v1/live/workloads/cronjob-history-limits", "cronjob-history-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cronjobs || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Suspended", `${sm.activeCount || 0} / ${sm.suspendedCount || 0}`, `${sm.cronJobsTotal || 0} CronJobs total`), kpiCard("Forbid / Allow Concurrency", `${sm.forbidConcurrencyCount || 0} / ${sm.allowConcurrencyCount || 0}`, `${sm.highHistoryLimitCount || 0} with >5 history limit`)], ["Namespace / CronJob", "Schedule", "Concurrency", "Succ/Fail Lim", "State"], rows, (c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.name}` }),
      cellMono(c.schedule),
      c.concurrency,
      `${c.successLimit} / ${c.failedLimit}`,
      el("span", { class: `pill ${c.suspended ? "pill-warn" : "pill-ok"}`, text: c.suspended ? "suspended" : "active" }),
    ], "No CronJobs found.");
  });
}

function openPodApparmorSelinuxModal() {
  openLiveAuditModal("Pod Linux LSM Posture (AppArmor/SELinux/Seccomp)", "Auditing running containers for AppArmor, SELinux, Seccomp & privileged flags…", "/v1/live/security/pod-apparmor-selinux", "pod-apparmor-selinux", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Unprivileged Containers", `${sm.unprivilegedPct ?? 100}%`, `${sm.privilegedCount || 0} privileged / ${sm.containersScanned || 0} total`), kpiCard("Seccomp / AppArmor / SELinux", `${sm.seccompCount || 0} / ${sm.appArmorCount || 0} / ${sm.seLinuxCount || 0}`, "Linux Security Module coverage")], ["Namespace", "Ctrs", "Seccomp", "AppArmor", "SELinux", "Privileged"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.seccomp),
      String(n.appArmor),
      String(n.seLinux),
      el("span", { class: `pill ${n.privileged > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.privileged) }),
    ], "No running containers scanned.");
  });
}

function openStorageclassParametersModal() {
  openLiveAuditModal("StorageClass Provisioner, Reclaim & Binding Audit", "Inspecting StorageClasses for provisioner, reclaimPolicy, bindingMode & expansion…", "/v1/live/storage/storageclass-parameters", "storageclass-parameters", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    renderAuditKpiTable(slot, [kpiCard("Default StorageClass", sm.defaultClass || "none", `${sm.storageClassesTotal || 0} StorageClasses`), kpiCard("Retain / Expandable / WFFC", `${sm.retainPolicyCount || 0} / ${sm.expandableCount || 0} / ${sm.waitForFirstConsumerCount || 0}`, "Volume safety & expansion")], ["StorageClass", "Provisioner", "Reclaim", "Binding", "Expand"], rows, (s) => [
      el("strong", { class: "mono", text: s.isDefault ? `${s.name} ★` : s.name }),
      el("span", { class: "mono", style: "font-size:11px", text: s.provisioner }),
      s.reclaimPolicy,
      s.bindingMode,
      el("span", { class: `pill ${s.allowExpansion ? "pill-ok" : "pill-info"}`, text: s.allowExpansion ? "yes" : "no" }),
    ], "No StorageClasses found.");
  });
}

function openClusterUtilizationSummaryModal() {
  openLiveAuditModal("Executive FinOps Capacity -> Requested -> Actual Funnel", "Comparing cluster Allocatable vs Requested vs Actual Live CPU cores & RAM GiB…", "/v1/live/finops/cluster-utilization-summary", "cluster-utilization-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.funnel || [];
    renderAuditKpiTable(slot, [kpiCard("CPU Req / Actual %", `${sm.cpuRequestedPct ?? 0}% / ${sm.cpuActualPct ?? 0}%`, `Allocatable: ${sm.cpuAllocatableCores ?? 0} cores`), kpiCard("RAM Req / Actual %", `${sm.memRequestedPct ?? 0}% / ${sm.memActualPct ?? 0}%`, `Allocatable: ${sm.memAllocatableGiB ?? 0} GiB`)], ["Resource", "Allocatable", "Requested", "Actual Live", "Req %", "Actual %"], rows, (f) => [
      el("strong", { text: f.dimension }),
      String(f.allocatable),
      String(f.requested),
      cellMono(String(f.actualUsage)),
      `${f.requestedPct}%`,
      el("span", { class: "pill pill-ok mono", text: `${f.actualPct}%` }),
    ], "No cluster capacity metrics reported.");
  });
}

function openPlatformSeal400McpModal() {
  openLiveAuditModal("400-MCP / 590-OpenAPI / 243-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation for 400+ live MCP tools…", "/v1/live/platform/seal-400-mcp", "platform-seal-400-mcp", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Surface", `${res.openapiPaths || 590} OpenAPI`, `${res.liveMcpTools || 400} live MCP tools · ${res.diagnosticsHubAudits || 243} Hub audits`),
      kpiCard("SHA-256 Executive Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Backend / Capability", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodInitContainersModal() {
  openLiveAuditModal("Pod InitContainers & Native Sidecars Audit", "Inspecting initContainers, K8s native sidecar policies & init completion status…", "/v1/live/workloads/pod-init-containers", "pod-init-containers", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.initContainers || [];
    renderAuditKpiTable(slot, [kpiCard("InitContainers / Pods", `${sm.initContainersTotal || 0} / ${sm.podsWithInitContainers || 0}`, `${sm.nativeSidecarCount || 0} native sidecars`), kpiCard("Pending / Failing Inits", String(sm.failingOrPendingInitCount || 0), "Pod bootstrap health")], ["Namespace / Pod", "InitContainer", "Native Sidecar", "Restarts", "Status"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      cellMono(r.initContainer),
      r.nativeSidecar ? "yes" : "no",
      String(r.restarts),
      el("span", { class: `pill ${r.completedOrReady ? "pill-ok" : "pill-warn"}`, text: r.completedOrReady ? "ok" : "pending" }),
    ], "No pods declare initContainers.");
  });
}

function openNamespaceQuotasLimitrangesModal() {
  openLiveAuditModal("Namespace ResourceQuota & LimitRange Matrix", "Cross-joining readable namespaces with ResourceQuotas & LimitRanges…", "/v1/live/security/namespace-quotas-limitranges", "namespace-quotas-limitranges", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Quotas / LimitRanges", `${sm.withResourceQuota || 0} / ${sm.withLimitRange || 0}`, `${sm.namespacesTotal || 0} namespaces audited`), kpiCard("Both Guardrails Enforced", `${sm.bothGuardrailsPct ?? 0}%`, `${sm.withBothCount || 0}/${sm.namespacesTotal || 0} namespaces`)], ["Namespace", "ResourceQuotas", "LimitRanges", "Status"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.resourceQuotas),
      String(n.limitRanges),
      el("span", { class: `pill ${n.bothEnforced ? "pill-ok" : "pill-info"}`, text: n.bothEnforced ? "full" : "partial" }),
    ], "No namespaces audited.");
  });
}

function openServiceClusteripsModal() {
  openLiveAuditModal("Cluster Service CIDR & IPFamilyPolicy Audit", "Auditing Service ClusterIP allocations, headless services & IPFamilyPolicy…", "/v1/live/network/service-clusterips", "service-clusterips", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byPolicy || [];
    renderAuditKpiTable(slot, [kpiCard("Allocated ClusterIPs", String(sm.allocatedClusterIps || 0), `${sm.servicesTotal || 0} Services total`), kpiCard("Headless / ExternalName", `${sm.headlessCount || 0} / ${sm.externalNameCount || 0}`, `Local ETP: ${sm.localExternalTrafficPolicyCount || 0}`)], ["IPFamilyPolicy", "Services"], rows, (r) => [
      cellMono(r.ipFamilyPolicy, true),
      String(r.services),
    ], "No Services found.");
  });
}

function openPromTargetsDownHistoryModal() {
  openLiveAuditModal("Prometheus 24h Scrape Target Availability SLA", "Computing 24-hour avg_over_time(up[24h]) availability % across all scrape jobs…", "/v1/live/observability/prom-targets-down-history", "prom-targets-down-history", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet 24h Scrape SLA", `${sm.fleetAvg24hPct ?? 100}%`, `${sm.jobsTracked || 0} jobs tracked`), kpiCard("Lowest Job / <99.9%", `${sm.lowestJob24hPct ?? 100}% · ${sm.jobsUnder999Pct || 0}`, "24h transient flap detector")], ["Scrape Job", "24h Availability %"], rows, (j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: j.job }),
      el("span", { class: `pill ${j.availability24hPct < 99.0 ? "pill-err" : j.availability24hPct < 99.9 ? "pill-warn" : "pill-ok"} mono`, text: `${j.availability24hPct}%` }),
    ], "No 24h scrape history available.");
  });
}

function openHostKernelLimitsModal() {
  openLiveAuditModal("Bare-Metal Linux Kernel Resource Ceilings", "Comparing live conntrack, file descriptors & entropy pool against hard kernel limits…", "/v1/live/host/kernel-limits", "host-kernel-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ceilings || [];
    renderAuditKpiTable(slot, [kpiCard("Conntrack / FileFD %", `${sm.conntrackUsedPct ?? 0}% / ${sm.filefdUsedPct ?? 0}%`, sm.healthy ? "All kernel ceilings green" : "Approaching kernel ceiling"), kpiCard("Kernel Entropy Pool", `${sm.entropyBits || 0} bits`, "CSPRNG cryptographic headroom")], ["Kernel Table / Limit", "Current", "Limit", "Used %", "Status"], rows, (c) => [
      el("strong", { text: c.resource }),
      cellMono(String(c.current)),
      cellMono(String(c.limit)),
      `${c.usedPct}%`,
      el("span", { class: `pill ${c.status === "ok" ? "pill-ok" : "pill-warn"}`, text: c.status }),
    ], "No kernel ceiling telemetry reported.");
  });
}

function openPodEphemeralContainersModal() {
  openLiveAuditModal("kubectl-debug EphemeralContainers Watchdog", "Scanning running Pods for active or historical debug ephemeralContainers…", "/v1/live/workloads/pod-ephemeral-containers", "pod-ephemeral-containers", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sessions || [];
    renderAuditKpiTable(slot, [kpiCard("Active Debug Shells", String(sm.activeDebugShellsCount || 0), sm.cleanNoDebugShells ? "Zero active debug shells" : "Active debug session running!"), kpiCard("Total EphemeralContainers", String(sm.ephemeralContainersTotal || 0), `${sm.runningPodsScanned || 0} running pods scanned`)], ["Namespace / Pod", "EphemeralContainer", "Image", "State"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      cellMono(r.ephemeralContainer),
      el("span", { class: "mono", style: "font-size:11px", text: r.image }),
      el("span", { class: `pill ${r.running ? "pill-warn" : "pill-info"}`, text: r.running ? "RUNNING" : "stopped" }),
    ], "Zero ephemeralContainers attached across all running cluster pods.", "ok");
  });
}

function openPodHostIpcPidNetModal() {
  openLiveAuditModal("Per-Namespace Host Isolation Matrix", "Auditing hostNetwork, hostPID & hostIPC isolation across all namespaces…", "/v1/live/security/pod-host-ipc-pid-net", "pod-host-ipc-pid-net", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Isolated Pods", `${sm.isolatedPct ?? 100}%`, `${sm.fullyIsolatedCount || 0}/${sm.runningPodsScanned || 0} pods isolated`), kpiCard("App Namespace Host Leaks", String(sm.appNamespaceHostLeaks || 0), "apps/apps-int/apps-uat/corp guard")], ["Namespace", "Pods", "HostNet", "HostPID", "HostIPC", "Isolated %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.hostNetwork),
      String(n.hostPID),
      String(n.hostIPC),
      el("span", { class: `pill ${n.isolatedPct >= 100 ? "pill-ok" : "pill-info"} mono`, text: `${n.isolatedPct}%` }),
    ], "No running pods scanned.");
  });
}

function openLonghornSnapshotSizesModal() {
  openLiveAuditModal("Longhorn Snapshot Overhead & Volume Breakdown", "Aggregating Longhorn Snapshot CRDs by volume, size GiB & user/system origin…", "/v1/live/storage/longhorn-snapshot-sizes", "longhorn-snapshot-sizes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byVolume || [];
    renderAuditKpiTable(slot, [kpiCard("Snapshots / Total Size", `${sm.snapshotsTotal || 0} / ${sm.totalSnapshotGiB ?? 0} GiB`, `${sm.volumesWithSnapshots || 0} volumes`), kpiCard("User / System Snapshots", `${sm.userCreatedCount || 0} / ${sm.systemCreatedCount || 0}`, "Snapshot provenance split")], ["Longhorn Volume", "Snapshots", "User", "System", "Size GiB"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      String(v.snapshots),
      String(v.userCreated),
      String(v.systemCreated),
      el("span", { class: "mono", text: `${v.sizeGiB} GiB` }),
    ], "No Longhorn snapshots found.");
  });
}

function openPromWalSizeModal() {
  openLiveAuditModal("Prometheus TSDB Disk Blocks & Retention Span", "Querying TSDB storage blocks GiB, retention span days & WAL corruption counters…", "/v1/live/observability/prom-wal-size", "prom-wal-size", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("TSDB Blocks / Span", `${sm.blocksGiB ?? 0} GiB · ${sm.retentionSpanDays ?? 0}d`, sm.healthy ? "Zero WAL corruptions" : "WAL corruption detected!"), kpiCard("WAL Corruptions", String(sm.walCorruptions || 0), "Prometheus storage durability")], ["Prometheus TSDB Storage Metric", "Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No TSDB storage metrics reported.");
  });
}

function openPlatformSeal600Modal() {
  openLiveAuditModal("600-OpenAPI / 410-MCP / 253-Hub Executive Seal", "Generating tamper-evident SHA-256 executive attestation for 600+ OpenAPI paths…", "/v1/live/platform/seal-600", "platform-seal-600", (slot, res) => {
    const bl = res.backendsLive || {};
    const liveCnt = Object.values(bl).filter(Boolean).length;
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Enterprise Surface", `${res.openapiPaths || 600} OpenAPI`, `${res.liveMcpTools || 410} live MCP tools · ${res.diagnosticsHubAudits || 253} Hub audits`),
      kpiCard("SHA-256 Executive Seal", String(res.sha256 || "").slice(0, 16), `${liveCnt}/${Object.keys(bl).length} live backends verified`),
    ));
    slot.appendChild(buildTable(["Backend / Capability", "Status"], Object.entries(bl).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodNodeDistributionModal() {
  openLiveAuditModal("Node Pod Density & Allocatable Pod-Slot Headroom", "Comparing active Pods per Node against kubelet allocatable.pods ceiling…", "/v1/live/workloads/pod-node-distribution", "pod-node-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.nodes || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Allocatable Pods", `${sm.activePodsScheduled || 0} / ${sm.allocatablePodSlots || 0}`, `${sm.freePodSlots || 0} free pod slots`), kpiCard("Peak Node Pod Density", `${sm.peakNodeDensityPct ?? 0}%`, `${sm.unscheduledPods || 0} unscheduled pods`)], ["Node", "Active Pods", "Allocatable", "Free Slots", "Density %"], rows, (n) => [
      cellMono(n.node, true),
      String(n.activePods),
      String(n.allocatablePods),
      String(n.freeSlots),
      el("span", { class: `pill ${n.densityPct >= 85 ? "pill-err" : n.densityPct >= 70 ? "pill-warn" : "pill-ok"} mono`, text: `${n.densityPct}%` }),
    ], "No nodes reported.");
  });
}

function openPodPrivilegedEscalationModal() {
  openLiveAuditModal("CIS 5.2.5 AllowPrivilegeEscalation=false Matrix", "Auditing explicit allowPrivilegeEscalation=false across running containers…", "/v1/live/security/pod-privileged-escalation", "pod-privileged-escalation", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Blocked (false) Compliance", `${sm.hardenedPct ?? 0}%`, `${sm.blockedFalseCount || 0}/${sm.containersScanned || 0} containers`), kpiCard("Explicit True / Unset", `${sm.allowedTrueCount || 0} / ${sm.unsetCount || 0}`, "CIS 5.2.5 privilege escalation guard")], ["Namespace", "Ctrs", "False (Safe)", "True", "Unset", "Hardened %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.blockedFalse),
      el("span", { class: `pill ${n.allowedTrue > 0 ? "pill-err" : "pill-ok"}`, text: String(n.allowedTrue) }),
      String(n.unset),
      `${n.hardenedPct}%`,
    ], "No running containers scanned.");
  });
}

function openNetworkpolicySelectorsModal() {
  openLiveAuditModal("Zero-Trust NetworkPolicy CIDR & Cross-NS Audit", "Inspecting NetworkPolicy ipBlock rules, 0.0.0.0/0 CIDRs & namespaceSelectors…", "/v1/live/network/networkpolicy-selectors", "networkpolicy-selectors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Policies / ipBlock Rules", `${sm.policiesTotal || 0} / ${sm.ipBlockRulesTotal || 0}`, `${sm.namespaceSelectorsTotal || 0} cross-NS selectors`), kpiCard("Wide 0.0.0.0/0 Rules", String(sm.wideZeroCidrCount || 0), "Unrestricted CIDR egress/ingress")], ["Namespace", "Policies", "ipBlocks", "0.0.0.0/0", "NS Selectors"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.policies),
      String(n.ipBlocks),
      el("span", { class: `pill ${n.wideZeroCidr > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.wideZeroCidr) }),
      String(n.namespaceSelectors),
    ], "No NetworkPolicies found.");
  });
}

function openNamespacePodDensityModal() {
  openLiveAuditModal("FinOps Average Live mCPU & MiB per Pod", "Computing average live CPU millicores & memory MiB per running Pod by namespace…", "/v1/live/finops/namespace-pod-density", "namespace-pod-density", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Avg RAM / Pod", `${sm.fleetAvgMiBPerPod ?? 0} MiB`, `${sm.runningPodsTotal || 0} running pods across ${sm.namespacesCount || 0} NS`), kpiCard("Heaviest Pod Footprint", sm.heaviestPodNamespace || "—", "Highest avg MiB per pod")], ["Namespace", "Running Pods", "Avg mCPU / Pod", "Avg MiB / Pod"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.runningPods),
      `${n.avgMilliCpuPerPod}m`,
      el("span", { class: "mono", text: `${n.avgMiBPerPod} MiB` }),
    ], "No pod density telemetry reported.");
  });
}

function openHostVmstatPagingModal() {
  openLiveAuditModal("Bare-Metal Linux Virtual Memory Paging Profiler", "Querying 5m page faults, major faults, pgpgin/pgpgout & active RAM %…", "/v1/live/host/vmstat-paging", "host-vmstat-paging", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Major Faults / Page Faults", `${sm.pgmajfaultPerSec ?? 0}/s · ${sm.pgfaultPerSec ?? 0}/s`, sm.healthy ? "No disk-paging thrash" : "Elevated major page faults!"), kpiCard("Active Memory Ratio", `${sm.activeMemPct ?? 0}%`, `In: ${sm.pgpginPerSec ?? 0}/s · Out: ${sm.pgpgoutPerSec ?? 0}/s`)], ["Linux VMStat Paging Metric", "5m Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No vmstat paging telemetry reported.");
  });
}

function openPodRestartPoliciesModal() {
  openLiveAuditModal("Pod Controller Ownership & RestartPolicy Matrix", "Classifying active Pods by controller ownerKind & restartPolicy…", "/v1/live/workloads/pod-restart-policies", "pod-restart-policies", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byOwnerKind || [];
    renderAuditKpiTable(slot, [kpiCard("Controller-Managed Pods", `${sm.controllerManagedPct ?? 100}%`, `${sm.activePodsScanned || 0} active pods scanned`), kpiCard("Standalone (Unowned) Pods", String(sm.standaloneUnownedCount || 0), "Naked pod resilience check")], ["Controller Owner Kind", "Pods", "Share %"], rows, (r) => [
      cellMono(r.ownerKind, true),
      String(r.pods),
      `${r.sharePct}%`,
    ], "No active pods found.");
  });
}

function openPodReadonlyMountsModal() {
  openLiveAuditModal("Per-Namespace ReadOnly VolumeMounts Audit", "Auditing readOnly vs writable volumeMounts across running containers…", "/v1/live/security/pod-readonly-mounts", "pod-readonly-mounts", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("ReadOnly VolumeMounts", `${sm.readOnlyPct ?? 0}%`, `${sm.readOnlyCount || 0}/${sm.volumeMountsTotal || 0} mounts readOnly`), kpiCard("Writable VolumeMounts", String(sm.writableCount || 0), "Mutable container mount surface")], ["Namespace", "Mounts", "ReadOnly", "Writable", "RO %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.mounts),
      String(n.readOnly),
      String(n.writable),
      `${n.readOnlyPct}%`,
    ], "No volumeMounts scanned.");
  });
}

function openLonghornVolumeFrontendsModal() {
  openLiveAuditModal("Longhorn Thin-Provisioning Savings & Timeouts", "Comparing Longhorn provisioned vs actual disk GiB & staleReplicaTimeout…", "/v1/live/storage/longhorn-volume-frontends", "longhorn-volume-frontends", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Thin-Provisioning Saved", `${sm.thinSavingsGiB ?? 0} GiB (${sm.thinEfficiencyPct ?? 0}%)`, `${sm.totalActualGiB ?? 0} / ${sm.totalProvisionedGiB ?? 0} GiB used`), kpiCard("Longhorn Volumes", String(sm.volumesTotal || 0), "Provisioned vs real disk footprint")], ["PVC / Volume", "Provisioned", "Actual GiB", "Saved GiB", "Stale Tmo"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc && v.pvc !== "/" ? v.pvc : v.name }),
      `${v.provisionedGiB} GiB`,
      `${v.actualGiB} GiB`,
      el("span", { class: "pill pill-ok mono", text: `${v.savedGiB} GiB` }),
      `${v.staleTimeoutMin}m`,
    ], "No Longhorn volumes found.");
  });
}

function openPromAlertmanagerStatusModal() {
  openLiveAuditModal("Prometheus -> Alertmanager Discovery & Drops", "Verifying Prometheus active Alertmanagers & 24h notification drop counters…", "/v1/live/observability/prom-alertmanager-status", "prom-alertmanager-status", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.alertmanagers || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Dropped AMs", `${sm.activeAlertmanagers || 0} / ${sm.droppedAlertmanagers || 0}`, sm.healthy ? "Alerting pipeline connected" : "Check Alertmanager discovery"), kpiCard("24h Sent / Dropped Batches", `${sm.notificationsSent24h || 0} / ${sm.notificationsDropped24h || 0}`, "Prometheus -> AM reliability")], ["Alertmanager Endpoint URL", "State"], rows, (a) => [
      el("strong", { class: "mono", style: "font-size:11px", text: a.url }),
      cellPill(a.state, "ok"),
    ], "No active Alertmanager endpoints reported.");
  });
}

function openHostDiskQueueUtilizationModal() {
  openLiveAuditModal("Bare-Metal Physical Disk Busy % & Queue Depth", "Querying 5m block device busy utilization % and live in-flight I/O queue…", "/v1/live/host/disk-queue-utilization", "host-disk-queue-utilization", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Busy % (5m)", `${sm.peakBusyPct5m ?? 0}%`, sm.healthy ? "Zero saturated block devices" : "Disk saturation >=80%!"), kpiCard("In-Flight Queue / Devices", `${sm.totalInFlightQueue || 0} / ${sm.devicesCount || 0}`, `${sm.saturatedOver80PctCount || 0} >=80% busy`)], ["Block Device", "5m Busy %", "In-Flight Queue"], rows, (d) => [
      cellMono(d.device, true),
      el("span", { class: `pill ${d.busyPct5m >= 80 ? "pill-err" : d.busyPct5m >= 50 ? "pill-warn" : "pill-ok"} mono`, text: `${d.busyPct5m}%` }),
      String(d.inFlightQueue),
    ], "No block device queue metrics reported.");
  });
}

function openPodAutomountTokensModal() {
  openLiveAuditModal("Pod Projected SA Token Expiration & Hardening", "Inspecting projected serviceAccountToken mounts & expirationSeconds…", "/v1/live/workloads/pod-automount-tokens", "pod-automount-tokens", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Token Pods", `${sm.zeroTokenPct ?? 0}%`, `${sm.noTokenMountedCount || 0}/${sm.runningPodsScanned || 0} mount no SA token`), kpiCard("Projected / <=1h Bound", `${sm.projectedBoundTokenCount || 0} / ${sm.shortLivedLe1hCount || 0}`, "Short-lived projected tokens")], ["Namespace", "Pods", "No Token", "Projected", "<=1h TTL"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.pods),
      String(n.noTokenMounted),
      String(n.projectedBoundToken),
      String(n.shortLe1h),
    ], "No running pods scanned.");
  });
}

function openReplicasetActiveSummaryModal() {
  openLiveAuditModal("ReplicaSet Active vs Retained History Matrix", "Counting active vs zero-replica retained ReplicaSets per namespace…", "/v1/live/workloads/replicaset-active-summary", "replicaset-active-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Active / Retained Zero", `${sm.activeCount || 0} / ${sm.retainedZeroCount || 0}`, `${sm.replicaSetsTotal || 0} ReplicaSets total`), kpiCard("History Ratio", `${sm.historyRatioX ?? 0}x`, "Retained per active ReplicaSet")], ["Namespace", "Total", "Active", "Retained (0)"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.total),
      String(n.active),
      String(n.retainedZero),
    ], "No ReplicaSets found.");
  });
}

function openIngressTlsVersionsModal() {
  openLiveAuditModal("Ingress Traefik Security Middleware Capabilities", "Classifying Ingress middlewares into security/HSTS, rate/upload limits, SSO & rewrites…", "/v1/live/network/ingress-tls-versions", "ingress-tls-versions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.categories || [];
    renderAuditKpiTable(slot, [kpiCard("Ingresses / SSO Guarded", `${sm.ingressesTotal || 0} / ${sm.ssoOrAuth || 0}`, `Limits: ${sm.uploadOrRateLimit || 0} · Security: ${sm.securityHeadersOrRedirect || 0}`), kpiCard("No Middleware Attached", String(sm.noMiddleware || 0), "Direct backend pass-through")], ["Middleware Capability", "Ingresses", "Share %"], rows, (c) => [
      cellMono(c.category, true),
      String(c.ingresses),
      `${c.sharePct}%`,
    ], "No Ingresses found.");
  });
}

function openPodNetworkIoTopModal() {
  openLiveAuditModal("FinOps Top 20 Network-Heavy Pods (5m KiB/s)", "Ranking running pods by 5m receive + transmit network throughput KiB/s…", "/v1/live/finops/pod-network-io-top", "pod-network-io-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster Pod Net I/O", `${sm.totalClusterKiBps ?? 0} KiB/s`, `${sm.podsSampled || 0} pods sampled`), kpiCard("Top Pod Throughput", `${sm.topPodKiBps ?? 0} KiB/s`, "5m RX + TX combined")], ["Namespace / Pod", "RX KiB/s", "TX KiB/s", "Total KiB/s"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      String(p.rxKiBps),
      String(p.txKiBps),
      cellMono(String(p.totalKiBps)),
    ], "No pod network I/O metrics reported.");
  });
}

function openHostCpuTemperaturesPowerModal() {
  openLiveAuditModal("Bare-Metal Hardware Thermal Sensors & Headroom", "Reading physical hwmon temperature sensors (°C) and critical thermal headroom…", "/v1/live/host/cpu-temperatures-power", "host-cpu-temperatures-power", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sensors || [];
    renderAuditKpiTable(slot, [kpiCard("Peak / Avg Hardware Temp", `${sm.peakTempCelsius ?? 0}°C / ${sm.avgTempCelsius ?? 0}°C`, sm.healthy ? "Thermals within safe envelope" : "High hardware temperature!"), kpiCard("Active Thermal Sensors", String(sm.sensorsCount || 0), "Bare-metal hwmon probes")], ["Chip", "Sensor", "Temp °C", "Crit °C", "Headroom"], rows, (s) => [
      cellMono(s.chip, true),
      cellMono(s.sensor),
      el("span", { class: `pill ${s.tempCelsius >= 80 ? "pill-err" : s.tempCelsius >= 70 ? "pill-warn" : "pill-ok"} mono`, text: `${s.tempCelsius}°C` }),
      s.critCelsius != null ? `${s.critCelsius}°C` : "—",
      s.headroomCelsius != null ? `+${s.headroomCelsius}°C` : "—",
    ], "No hwmon temperature sensors reported.");
  });
}

function openJobCompletionsAuditModal() {
  openLiveAuditModal("Batch Job Completions & TTL Cleanup Audit", "Inspecting Jobs for active/succeeded/failed counts & ttlSecondsAfterFinished…", "/v1/live/workloads/job-completions-audit", "job-completions-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Succeeded / Active / Failed", `${sm.succeededCount || 0} / ${sm.activeCount || 0} / ${sm.failedCount || 0}`, `${sm.jobsTotal || 0} Jobs total`),
      kpiCard("With TTL / Deadline", `${sm.withTtlCount || 0} / ${sm.withDeadlineCount || 0}`, "Auto-cleanup & runaway guards"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Job", "Act/Suc/Fail", "TTL (s)", "Deadline (s)"], rows.slice(0, 45).map((j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${j.namespace}/${j.job}` }),
      el("span", { class: `pill ${j.failed > 0 && j.succeeded === 0 ? "pill-err" : "pill-ok"} mono`, text: `${j.active}/${j.succeeded}/${j.failed}` }),
      String(j.ttlSec),
      String(j.deadlineSec),
    ])) : el("div", { class: "callout info", text: "No Batch Jobs found." }));
  });
}

function openPodRunasNonrootModal() {
  openLiveAuditModal("CIS 5.2.6 RunAsNonRoot=true Compliance Matrix", "Checking pod & container runAsNonRoot=true posture across namespaces…", "/v1/live/security/pod-runas-nonroot", "pod-runas-nonroot", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("RunAsNonRoot=true", `${sm.nonRootPct ?? 0}%`, `${sm.nonRootTrueCount || 0}/${sm.containersScanned || 0} containers`), kpiCard("Explicit False / Unset", `${sm.explicitFalseCount || 0} / ${sm.unsetCount || 0}`, "CIS 5.2.6 non-root enforcement")], ["Namespace", "Ctrs", "NonRoot=true", "False", "Unset", "Compliant %"], rows, (n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      String(n.nonRootTrue),
      el("span", { class: `pill ${n.explicitFalse > 0 ? "pill-warn" : "pill-ok"}`, text: String(n.explicitFalse) }),
      String(n.unset),
      `${n.nonRootPct}%`,
    ], "No running containers scanned.");
  });
}

function openIngressDefaultBackendsModal() {
  openLiveAuditModal("Ingress DefaultBackend & Shared FQDNs Audit", "Scanning Ingresses for catch-all defaultBackends, hostless rules & shared FQDNs…", "/v1/live/network/ingress-default-backends", "ingress-default-backends", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.sharedHosts || [];
    renderAuditKpiTable(slot, [kpiCard("DefaultBackend / Hostless", `${sm.defaultBackendCount || 0} / ${sm.hostlessRulesCount || 0}`, `${sm.ingressesTotal || 0} Ingresses scanned`), kpiCard("Multi-Ingress Shared FQDNs", String(sm.sharedFqdnsCount || 0), "Path-split hostnames")], ["Shared FQDN", "Ingresses", "Ingress Resources"], rows, (s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: s.host }),
      String(s.ingressCount),
      el("span", { class: "mono", style: "font-size:11px", text: s.ingresses }),
    ], "Every Ingress FQDN is owned by a single dedicated Ingress resource.", "ok");
  });
}

function openPromHttpRequestsModal() {
  openLiveAuditModal("Prometheus HTTP API 24h Query Load & Errors", "Profiling 24h Prometheus HTTP requests & 5xx errors by API handler…", "/v1/live/observability/prom-http-requests", "prom-http-requests", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.handlers || [];
    renderAuditKpiTable(slot, [kpiCard("24h HTTP Requests", String(sm.totalRequests24h || 0), `${sm.handlersObserved || 0} API handlers`), kpiCard("24h HTTP 5xx Errors", String(sm.totalErrors5xx24h || 0), sm.healthy ? "Zero Prom HTTP 5xx errors" : "Prom HTTP errors detected!")], ["Prometheus HTTP Handler", "24h Requests", "5xx Errors"], rows, (h) => [
      cellMono(h.handler, true),
      cellMono(String(h.requests24h)),
      el("span", { class: `pill ${h.errors5xx24h > 0 ? "pill-err" : "pill-ok"}`, text: String(h.errors5xx24h) }),
    ], "No Prometheus HTTP request telemetry reported.");
  });
}

function openHostTimeNtpDriftModal() {
  openLiveAuditModal("Bare-Metal Linux NTP/Chrony Precision & Drift", "Querying kernel timex sync status, clock offset ms & error bounds…", "/v1/live/host/time-ntp-drift", "host-time-ntp-drift", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Clock Offset / Est Error", `${sm.offsetMs ?? 0} ms · ±${sm.estimatedErrorMs ?? 0} ms`, sm.synchronized ? "NTP synchronized" : "Clock unsynchronized!"), kpiCard("Max Error Bound", `${sm.maxErrorMs ?? 0} ms`, sm.healthy ? "Sub-50ms precision green" : "Check Chrony/NTP")], ["Kernel NTP / Timex Metric", "Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No NTP timex telemetry reported.");
  });
}

function openPodPullSecretsAuditModal() {
  openLiveAuditModal("Pod imagePullSecrets Per-Namespace Zero-Secret Audit", "Scanning running pods for imagePullSecrets names per namespace…", "/v1/live/workloads/pod-pull-secrets-audit", "pod-pull-secrets-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Pods with PullSecrets", `${sm.podsWithPullSecretCount ?? 0} / ${sm.runningPodsScanned ?? 0}`, "Private registry auth"), kpiCard("Unique PullSecrets", String(sm.uniquePullSecretsCount ?? 0), "Names only (zero secret read)")], ["Namespace", "Running Pods", "With PullSecret", "Referenced Secret Names"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      el("span", { class: `pill ${r.withPullSecret > 0 ? "pill-info" : "pill-muted"}`, text: String(r.withPullSecret) }),
      el("span", { class: "mono", style: "font-size:11px", text: r.secretNames }),
    ], "No running pods scanned.");
  });
}

function openPodCapabilitiesDropAllModal() {
  openLiveAuditModal("CIS 5.2.7/5.2.9 Capabilities drop=['ALL'] Matrix", "Auditing capabilities.drop=['ALL'] and elevated capabilities.add per namespace…", "/v1/live/security/pod-capabilities-drop-all", "pod-capabilities-drop-all", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Drop ALL Coverage", `${sm.dropAllPct ?? 0}%`, `${sm.dropAllCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Added Capabilities", String(sm.withAddedCapsCount ?? 0), sm.withAddedCapsCount ? "Review elevated caps" : "Zero elevated caps")], ["Namespace", "Containers", "Drop ALL", "Drop ALL %", "Added Caps"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.dropAll)),
      el("span", { class: `pill ${r.dropAllPct >= 90 ? "pill-ok" : (r.dropAllPct >= 50 ? "pill-warn" : "pill-muted")}`, text: `${r.dropAllPct}%` }),
      el("span", { class: "mono", style: "font-size:11px", text: r.addedCaps }),
    ], "No running containers scanned.");
  });
}

function openPvcStorageclassUsageModal() {
  openLiveAuditModal("Per-Namespace PVC Claimed GiB & Bound Chargeback", "Aggregating PVC claimed GiB and Bound counts per namespace…", "/v1/live/storage/pvc-storageclass-usage", "pvc-storageclass-usage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Claimed Storage", `${sm.totalClaimedGiB ?? 0} GiB`, `${sm.namespacesWithPvcs ?? 0} namespaces`), kpiCard("Bound PVCs", `${sm.boundTotal ?? 0} / ${sm.pvcsTotal ?? 0}`, "Active persistent volumes")], ["Namespace", "PVCs", "Bound", "Claimed GiB"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      el("span", { class: `pill ${r.bound === r.pvcs ? "pill-ok" : "pill-warn"}`, text: String(r.bound) }),
      el("strong", { class: "mono", text: `${r.claimedGiB} GiB` }),
    ], "No PersistentVolumeClaims found.");
  });
}

function openNamespaceLimitsEfficiencyModal() {
  openLiveAuditModal("FinOps Namespace Live Usage vs Resource Limits %", "Comparing 5m actual CPU/RAM usage against namespace limits…", "/v1/live/finops/namespace-limits-efficiency", "namespace-limits-efficiency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Memory Limit %", `${sm.peakMemLimitPct ?? 0}%`, `${sm.namespacesCount ?? 0} namespaces measured`), kpiCard("Peak CPU Limit %", `${sm.peakCpuLimitPct ?? 0}%`, "Live 5m actual vs limit")], ["Namespace", "CPU Used/Lim", "CPU Lim %", "Mem Used/Lim", "Mem Lim %"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: "mono", text: `${n.cpuUsageCores} / ${n.cpuLimCores}c` }),
      el("span", { class: `pill ${n.cpuLimPct >= 80 ? "pill-warn" : "pill-ok"}`, text: `${n.cpuLimPct}%` }),
      el("span", { class: "mono", text: `${n.memUsageGiB} / ${n.memLimGiB} GiB` }),
      el("span", { class: `pill ${n.memLimPct >= 80 ? "pill-warn" : "pill-ok"}`, text: `${n.memLimPct}%` }),
    ], "No namespace limit telemetry reported.");
  });
}

function openHostCpuFrequencyGovernorModal() {
  openLiveAuditModal("Bare-Metal Per-Core CPU Scaling Frequency & Turbo", "Querying live per-core scaling MHz, turbo % & 24h throttles…", "/v1/live/host/cpu-frequency-governor", "host-cpu-frequency-governor", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cores || [];
    renderAuditKpiTable(slot, [kpiCard("Avg / Peak Clock", `${sm.avgFreqMHz ?? 0} / ${sm.maxFreqMHz ?? 0} MHz`, `${sm.coresSampled ?? 0} logical cores`), kpiCard("24h Thermal Throttles", String(sm.thermalThrottles24h ?? 0), sm.healthy ? "Zero thermal throttling" : "Thermal throttle detected!")], ["CPU Core", "Current MHz", "Max MHz", "Turbo %"], rows, (c) => [
      cellMono(c.cpu, true),
      el("span", { class: "mono", text: `${c.currentMHz} MHz` }),
      el("span", { class: "mono", text: `${c.maxMHz} MHz` }),
      el("span", { class: "pill pill-info", text: `${c.turboPct}%` }),
    ], "No CPU scaling frequency telemetry reported.");
  });
}

function openKeyboardShortcutsModal() {
  const shortcuts = [
    ["Cmd / Ctrl + K", "Open Global Command Palette (search views, live pods, 680+ audits)", () => { closeModal(); openCommandPalette(); }],
    ["Shift + D", "Open Enterprise SRE Diagnostics Hub (All Live Audits + Parallel Sweeps)", () => { closeModal(); openDiagnosticsHubModal(); }],
    ["Shift + K", "Open this Keyboard Shortcuts Cheat Sheet", null],
    ["R", "Instant live refresh inside any open SRE Audit Modal", null],
    ["J", "Toggle Raw JSON / Formatted view inside any open SRE Audit Modal", null],
    ["U", "Copy API cURL command to clipboard inside any open SRE Audit Modal", null],
    ["C", "Copy Markdown summary inside any open SRE Audit Modal", null],
    ["O", "Copy full live audit JSON to clipboard inside any open SRE Audit Modal", null],
    ["E", "Export live audit JSON file inside any open SRE Audit Modal", null],
    ["V", "Export live audit CSV table inside any open SRE Audit Modal", null],
    ["/", "Focus inline table filter (in Audit Modal) or search bar (in Diagnostics Hub)", null],
    ["1 – 9", "Quick-jump directly to category tabs 1..9 inside Diagnostics Hub", null],
    ["H", "Return to Diagnostics Hub from any open SRE Audit Modal", null],
    ["A", "Toggle 15s live auto-refresh inside any open SRE Audit Modal", null],
    ["?", "Toggle Context-Aware Offline Help & Runbooks Drawer", () => { closeModal(); openHelpDrawer(state.view); }],
    ["Esc", "Clear active Hub search filter first, then close open modal / drawer", null],
    ["G then O", "Navigate to Overview Dashboard", () => { closeModal(); navigate("overview"); }],
    ["G then L", "Navigate to Live Cluster Ops (11 live tabs)", () => { closeModal(); navigate("live-cluster"); }],
    ["G then I", "Navigate to Live IAM & Identity (Keycloak + Vault)", () => { closeModal(); navigate("live-iam"); }],
    ["G then F", "Navigate to FinOps & Right-Sizing", () => { closeModal(); navigate("finops"); }],
    ["G then C", "Navigate to Compliance & OSCAL Hub", () => { closeModal(); navigate("compliance"); }],
    ["G then S", "Navigate to Security & Trust Center", () => { closeModal(); navigate("security-trust"); }],
    ["G then E", "Navigate to Developer Studio API Explorer", () => { closeModal(); state.devTab = "api-explorer"; navigate("dev-studio"); }],
    ["G then X", "Launch Live Incident Triage Modal", () => { closeModal(); openLiveIncidentTriageModal(); }],
  ];
  const wrap = el("div", {},
    el("div", { class: "card-sub", style: "margin-bottom:10px", text: "Power-user navigation chords work anywhere outside text inputs. Click Run to trigger any action immediately." }),
    buildTable(["Shortcut", "Action", "Launch"], shortcuts.map(([keys, desc, fn]) => [
      el("strong", { class: "mono", style: "font-size:12px", text: keys }),
      el("span", { style: "font-size:12px", text: desc }),
      fn ? el("button", { class: "btn btn-sm", type: "button", text: "Run", onclick: fn }) : el("span", { class: "pill pill-muted", text: "Active" }),
    ])),
  );
  openModal("Console Keyboard Shortcuts (Shift+K)", wrap, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
}

function openPlatformSealLoop500Modal() {
  openLiveAuditModal("Loop 500 Landmark Executive Seal (630 OpenAPI / 440 MCP / 283 Hub)", "Computing tamper-evident SHA-256 landmark attestation across all 6 live backends…", "/v1/live/platform/seal-loop-500", "platform-seal-loop-500", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 Landmark Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "Loop-500"),
    ));
    slot.appendChild(buildTable(["Live Backend", "Status"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodStartupReadinessModal() {
  openLiveAuditModal("Pod Startup-to-Ready Transition Latency Profiler", "Measuring Ready.lastTransitionTime minus status.startTime across running pods…", "/v1/live/workloads/pod-startup-readiness", "pod-startup-readiness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.slowestPods || [];
    renderAuditKpiTable(slot, [kpiCard("Startup P50 / P95", `${sm.p50StartupSec ?? 0}s / ${sm.p95StartupSec ?? 0}s`, `${sm.podsMeasured ?? 0} running pods measured`), kpiCard("Slowest / >60s Pods", `${sm.maxStartupSec ?? 0}s · ${sm.slowOver60sCount ?? 0}`, sm.slowOver60sCount ? "Review slow-booting workloads" : "All pods ready <=60s")], ["Namespace", "Pod", "Startup -> Ready", "Containers"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("span", { class: `pill ${p.startupSec > 60 ? "pill-warn" : "pill-ok"}`, text: `${p.startupSec}s` }),
      cellMono(String(p.containers)),
    ], "No pod startup samples measured.");
  });
}

function openPodSeccompRuntimeDefaultModal() {
  openLiveAuditModal("CIS 5.7.2 Effective Seccomp Profile Matrix (Inherited)", "Resolving container + pod-level seccompProfile inheritance per namespace…", "/v1/live/security/pod-seccomp-runtime-default", "pod-seccomp-runtime-default", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Effective Enforced %", `${sm.effectiveEnforcedPct ?? 0}%`, `${sm.runtimeDefaultCount ?? 0} RuntimeDefault · ${sm.localhostCount ?? 0} Localhost`), kpiCard("Unset / Unconfined", `${sm.unsetCount ?? 0} / ${sm.unconfinedCount ?? 0}`, `${sm.containersScanned ?? 0} containers audited`)], ["Namespace", "Containers", "RuntimeDefault", "Unset", "Enforced %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.runtimeDefault)),
      cellMono(String(r.unset)),
      el("span", { class: `pill ${r.enforcedPct >= 90 ? "pill-ok" : (r.enforcedPct >= 50 ? "pill-warn" : "pill-muted")}`, text: `${r.enforcedPct}%` }),
    ], "No running containers scanned.");
  });
}

function openLonghornReplicaLocalityModal() {
  openLiveAuditModal("Longhorn Volume Data-Locality, Frontend & Hygiene", "Inspecting Longhorn volume dataLocality, frontend mode & staleReplicaTimeout…", "/v1/live/storage/longhorn-replica-locality", "longhorn-replica-locality", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Volumes / Healthy", `${sm.healthyOrDetachedCount ?? 0} / ${sm.volumesTotal ?? 0}`, "Attached healthy or cleanly detached"), kpiCard("Locality Mix", Object.entries(sm.byDataLocality || {}).map(([k, v]) => `${k}:${v}`).join(" · ") || "—", "Data locality distribution")], ["Namespace", "PVC", "Locality", "Frontend", "Replicas", "Robustness"], rows, (v) => [
      cellMono(v.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: v.pvc }),
      cellPill(v.dataLocality),
      cellMono(v.frontend),
      cellMono(String(v.replicas)),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-muted"}`, text: v.robustness }),
    ], "No Longhorn volumes reported.");
  });
}

function openPromTsdbHeadEfficiencyModal() {
  openLiveAuditModal("Prometheus TSDB Head Memory & Chunk Efficiency", "Querying TSDB head series, chunks/series, KiB/series & 1h append volume…", "/v1/live/observability/prom-tsdb-head-efficiency", "prom-tsdb-head-efficiency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("RSS / KiB per Series", `${sm.rssMiB ?? 0} MiB · ${sm.kibPerSeries ?? 0} KiB/s`, `${(sm.headSeries ?? 0).toLocaleString()} active head series`), kpiCard("Chunks / Series", `${sm.chunksPerSeries ?? 0}×`, `${(sm.samplesAppended1h ?? 0).toLocaleString()} samples/hr`)], ["Prometheus TSDB Efficiency Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No Prometheus TSDB efficiency telemetry reported.");
  });
}

function openPodTerminationMessageAuditModal() {
  openLiveAuditModal("Container terminationMessagePolicy Hygiene Audit", "Auditing FallbackToLogsOnError vs File crash-message policy per namespace…", "/v1/live/workloads/pod-termination-message-audit", "pod-termination-message-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("FallbackToLogsOnError", `${sm.fallbackPct ?? 0}%`, `${sm.fallbackToLogsCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Default File Policy", String(sm.fileOnlyCount ?? 0), "Uses /dev/termination-log")], ["Namespace", "Containers", "FallbackToLogs", "File Only", "Fallback %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.fallbackToLogs)),
      cellMono(String(r.fileOnly)),
      el("span", { class: `pill ${r.fallbackPct >= 50 ? "pill-ok" : "pill-muted"}`, text: `${r.fallbackPct}%` }),
    ], "No running containers scanned.");
  });
}

function openPodReadonlyRootfsByNsModal() {
  openLiveAuditModal("CIS 5.2.4 ReadOnlyRootFilesystem Per-Namespace Matrix", "Auditing readOnlyRootFilesystem=true coverage across running containers…", "/v1/live/security/pod-readonly-rootfs-by-ns", "pod-readonly-rootfs-by-ns", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Read-Only RootFS %", `${sm.readOnlyPct ?? 0}%`, `${sm.readOnlyCount ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Writable RootFS", String(sm.writableCount ?? 0), sm.writableCount ? "Hardening candidates" : "100% immutable rootFS")], ["Namespace", "Containers", "Read-Only", "Writable", "RO %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.readOnly)),
      cellMono(String(r.writable)),
      el("span", { class: `pill ${r.readOnlyPct >= 90 ? "pill-ok" : (r.readOnlyPct >= 50 ? "pill-warn" : "pill-muted")}`, text: `${r.readOnlyPct}%` }),
    ], "No running containers scanned.");
  });
}

function openServiceEndpointsBalanceModal() {
  openLiveAuditModal("Service Load-Balancing Health Matrix (HA vs SPOF)", "Cross-joining Services and Endpoints for HA >=2, SPOF=1 & zero-endpoint counts…", "/v1/live/network/service-endpoints-balance", "service-endpoints-balance", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("HA Balanced / SPOF", `${sm.haBalancedCount ?? 0} HA · ${sm.singleSpofCount ?? 0} SPOF`, `${sm.servicesAudited ?? 0} Services audited`), kpiCard("Zero-Endpoint Services", String(sm.zeroEndpointsCount ?? 0), `${sm.externalNameSkipped ?? 0} ExternalName skipped`)], ["Namespace", "Services", "HA (>=2)", "Single SPOF", "Zero EPs"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.services)),
      cellPill(r.haBalanced, "ok"),
      cellPill(r.singleSpof),
      el("span", { class: `pill ${r.zeroEndpoints > 0 ? "pill-warn" : "pill-muted"}`, text: String(r.zeroEndpoints) }),
    ], "No Services found.");
  });
}

function openPodDiskIoTopModal() {
  openLiveAuditModal("FinOps Top 20 Disk I/O Bandwidth Pods (5m KiB/s)", "Querying Prometheus container_fs_reads/writes_bytes_total across running pods…", "/v1/live/finops/pod-disk-io-top", "pod-disk-io-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster Disk I/O", `${sm.totalClusterKiBps ?? 0} KiB/s`, `${sm.podsSampled ?? 0} pods measured`), kpiCard("Top Pod Bandwidth", `${sm.topPodKiBps ?? 0} KiB/s`, "5m combined Read + Write")], ["Namespace", "Pod", "Read KiB/s", "Write KiB/s", "Total KiB/s"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      cellMono(String(p.readKiBps)),
      cellMono(String(p.writeKiBps)),
      cellMono(String(p.totalKiBps), true),
    ], "No pod disk I/O telemetry reported.");
  });
}

function openHostMemoryFragmentationNumaModal() {
  openLiveAuditModal("Bare-Metal Kernel Memory Regions (Mapped/Vmalloc/Stack)", "Querying Mapped, VmallocUsed, KernelStack, Unevictable & Mlocked MiB…", "/v1/live/host/memory-fragmentation-numa", "host-memory-fragmentation-numa", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.regions || [];
    renderAuditKpiTable(slot, [kpiCard("Mapped / Vmalloc", `${sm.mappedMiB ?? 0} / ${sm.vmallocUsedMiB ?? 0} MiB`, "Memory-mapped files & kernel vmalloc"), kpiCard("KernelStack / Mlocked", `${sm.kernelStackMiB ?? 0} / ${sm.mlockedMiB ?? 0} MiB`, `${sm.unevictableMiB ?? 0} MiB unevictable`)], ["Linux Kernel Memory Region", "Footprint (MiB)"], rows, (r) => [
      el("strong", { text: r.region }),
      el("span", { class: "mono", text: `${r.mib} MiB` }),
    ], "No kernel memory region telemetry reported.");
  });
}

function openPodResourceRequestsEfficiencyModal() {
  openLiveAuditModal("Pod Spec CPU/RAM Requests & Limits Budget by Namespace", "Aggregating K8s Pod spec CPU mCPU & RAM MiB requests/limits per namespace…", "/v1/live/workloads/pod-resource-requests-efficiency", "pod-resource-requests-efficiency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("CPU Req / Limit", `${sm.totalCpuReqCores ?? 0} / ${sm.totalCpuLimCores ?? 0} cores`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("RAM Req / Limit", `${sm.totalMemReqGiB ?? 0} / ${sm.totalMemLimGiB ?? 0} GiB`, `${sm.missingRequestsCount ?? 0} missing reqs`)], ["Namespace", "Ctrs", "CPU Req/Lim (m)", "RAM Req/Lim (MiB)", "Missing Req"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      el("span", { class: "mono", text: `${r.cpuReqM} / ${r.cpuLimM}` }),
      el("span", { class: "mono", text: `${r.memReqMiB} / ${r.memLimMiB}` }),
      el("span", { class: `pill ${r.missingReq > 0 ? "pill-warn" : "pill-ok"}`, text: String(r.missingReq) }),
    ], "No running pods scanned.");
  });
}

function openPodHostPortsAuditModal() {
  openLiveAuditModal("CIS HostPort Network-Bypass Scanner", "Scanning running pod containers for hostPort bindings bypassing NetworkPolicies…", "/v1/live/security/pod-host-ports-audit", "pod-host-ports-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.bindings || [];
    renderAuditKpiTable(slot, [kpiCard("HostPort Bindings", String(sm.hostPortBindingsCount ?? 0), `${sm.runningPodsScanned ?? 0} running pods scanned`), kpiCard("App NS Bypasses", String(sm.appNamespaceBypasses ?? 0), sm.zeroAppHostPorts ? "Zero app hostPort bypasses" : "Review app hostPort!")], ["Namespace", "Pod", "Container", "HostPort", "Target"], rows, (b) => [
      cellMono(b.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: b.pod }),
      cellMono(b.container),
      cellPill(b.hostPort, "warn"),
      el("span", { class: "mono", text: `${b.containerPort}/${b.protocol}` }),
    ], "Zero hostPort bindings detected across all running pods.", "ok");
  });
}

function openPvcVolumeModesAuditModal() {
  openLiveAuditModal("PVC VolumeMode (Filesystem vs Block) & Resize Conditions", "Inspecting PVC volumeMode, StorageClass, capacity & resize conditions…", "/v1/live/storage/pvc-volume-modes-audit", "pvc-volume-modes-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Filesystem / Block", `${sm.filesystemModeCount ?? 0} FS · ${sm.blockModeCount ?? 0} Block`, `${sm.pvcsTotal ?? 0} PVCs total`), kpiCard("Pending Resizes", String(sm.resizingPendingCount ?? 0), sm.resizingPendingCount ? "Resize in progress" : "Zero pending resizes")], ["Namespace", "PVC", "StorageClass", "Mode", "Capacity", "Conditions"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pvc }),
      cellMono(p.storageClass),
      cellPill(p.volumeMode),
      cellMono(p.capacity),
      el("span", { class: "mono", style: "font-size:11px", text: p.conditions }),
    ], "No PersistentVolumeClaims found.");
  });
}

function openPromRuleEvalFailuresModal() {
  openLiveAuditModal("Prometheus 24h Rule Evaluation Failures & Missed Iterations", "Querying rule evaluation failure counters, missed iterations & eval durations…", "/v1/live/observability/prom-rule-eval-failures", "prom-rule-eval-failures", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.groups || [];
    renderAuditKpiTable(slot, [kpiCard("24h Failures / Missed", `${sm.totalFailures24h ?? 0} / ${sm.totalMissed24h ?? 0}`, `${sm.groupsTracked ?? 0} rule groups tracked`), kpiCard("Slowest Group Eval", `${sm.slowestEvalMs ?? 0} ms`, sm.healthy ? "100% clean rule evals" : "Check rule errors!")], ["Rule Group", "24h Failures", "24h Missed", "Last Eval (ms)"], rows, (g) => [
      el("strong", { class: "mono", style: "font-size:11px", text: g.group }),
      el("span", { class: `pill ${g.failures24h > 0 ? "pill-err" : "pill-ok"}`, text: String(g.failures24h) }),
      el("span", { class: `pill ${g.missed24h > 0 ? "pill-warn" : "pill-ok"}`, text: String(g.missed24h) }),
      el("span", { class: "mono", text: `${g.lastDurationMs} ms` }),
    ], "No Prometheus rule group telemetry reported.");
  });
}

function openHostFilesystemReadonlyErrorsModal() {
  openLiveAuditModal("Bare-Metal Physical Mountpoint Read-Only & Device-Error Guard", "Checking physical host filesystems for read-only remounts, errors & open FDs…", "/v1/live/host/filesystem-readonly-errors", "host-filesystem-readonly-errors", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("RO / Device Errors", `${sm.readOnlyCount ?? 0} RO · ${sm.deviceErrorCount ?? 0} Err`, `${sm.physicalMountsChecked ?? 0} physical mounts`), kpiCard("Open File Descriptors", (sm.openFileDescriptors ?? 0).toLocaleString(), sm.healthy ? "All host mounts writable & clean" : "Check host disks!")], ["Mountpoint", "Device", "FS", "RO?", "Error?"], rows, (m) => [
      cellMono(m.mountpoint, true),
      el("span", { class: "mono", style: "font-size:11px", text: m.device }),
      cellMono(m.fstype),
      el("span", { class: `pill ${m.readOnly ? "pill-err" : "pill-ok"}`, text: m.readOnly ? "RO" : "RW" }),
      el("span", { class: `pill ${m.deviceError ? "pill-err" : "pill-ok"}`, text: m.deviceError ? "ERR" : "OK" }),
    ], "No physical host mounts reported.");
  });
}

function openDeploymentProgressDeadlinesModal() {
  openLiveAuditModal("Deployment RevisionHistoryLimit & Rollout Dwell Audit", "Auditing revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds…", "/v1/live/workloads/deployment-progress-deadlines", "deployment-progress-deadlines", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.deployments || [];
    renderAuditKpiTable(slot, [kpiCard("High History (>5)", `${sm.highHistoryOver5Count ?? 0} / ${sm.deploymentsTotal ?? 0}`, "ReplicaSet retention bloat risk"), kpiCard("With minReadySeconds", String(sm.withMinReadySecCount ?? 0), "Explicit canary dwell guard")], ["Namespace", "Deployment", "History Limit", "Deadline (s)", "MinReady (s)"], rows, (d) => [
      cellMono(d.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: d.deployment }),
      el("span", { class: `pill ${d.revisionHistoryLimit > 5 ? "pill-warn" : "pill-ok"}`, text: String(d.revisionHistoryLimit) }),
      cellMono(String(d.progressDeadlineSec)),
      cellMono(String(d.minReadySec)),
    ], "No Deployments found.");
  });
}

function openPodPrivilegedContainersAuditModal() {
  openLiveAuditModal("CIS 5.2.1 Explicit Privileged=true Container Scanner", "Scanning running containers & initContainers for privileged=true…", "/v1/live/security/pod-privileged-containers-audit", "pod-privileged-containers-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.privileged || [];
    renderAuditKpiTable(slot, [kpiCard("Privileged Total", String(sm.privilegedTotal ?? 0), `${sm.containersScanned ?? 0} containers scanned`), kpiCard("App NS Violations", String(sm.appNamespaceViolations ?? 0), sm.zeroAppPrivileged ? "Zero app privileged containers" : "Remediate app violation!")], ["Namespace", "Pod", "Container", "Kind", "Scope"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      cellMono(p.container),
      cellMono(p.kind),
      el("span", { class: `pill ${p.scope === "application" ? "pill-err" : "pill-info"}`, text: p.scope }),
    ], "Zero privileged containers detected across all running pods.", "ok");
  });
}

function openIngressBackendPortsModal() {
  openLiveAuditModal("Ingress Backend Service Ports (Named vs Numeric)", "Auditing Ingress backend service port references per namespace…", "/v1/live/network/ingress-backend-ports", "ingress-backend-ports", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Ingress Paths", String(sm.totalPaths ?? 0), `${sm.namespacesWithIngress ?? 0} namespaces`), kpiCard("Named / Numeric Ports", `${sm.namedPortsCount ?? 0} / ${sm.numericPortsCount ?? 0}`, `${sm.namedPortPct ?? 0}% named port refs`)], ["Namespace", "Ingresses", "Paths", "Named Ports", "Numeric Ports"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.ingresses)),
      cellMono(String(r.paths)),
      cellPill(r.namedPorts, "ok"),
      cellPill(r.numericPorts),
    ], "No Ingresses found.");
  });
}

function openNamespaceMemoryRssVsCacheModal() {
  openLiveAuditModal("FinOps Namespace Active RSS Heap vs Page Cache Split", "Querying Prometheus container_memory_rss vs container_memory_cache…", "/v1/live/finops/namespace-memory-rss-vs-cache", "namespace-memory-rss-vs-cache", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster RSS / Cache", `${sm.totalRssGiB ?? 0} / ${sm.totalCacheGiB ?? 0} GiB`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Reclaimable Cache Share", `${sm.cacheSharePct ?? 0}%`, "Page cache vs active heap")], ["Namespace", "Active RSS (MiB)", "Page Cache (MiB)", "Total (MiB)", "Cache %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.rssMiB), true),
      cellMono(String(n.cacheMiB)),
      cellMono(String(n.totalMiB)),
      el("span", { class: "pill pill-info", text: `${n.cacheSharePct}%` }),
    ], "No container RSS/cache telemetry reported.");
  });
}

function openHostNetworkTcpRetransmitsDetailModal() {
  openLiveAuditModal("Bare-Metal Linux TCP Retransmit Ratio & Error Watchdog", "Querying 5m TCP retransmit ratio %, 24h InErrs, Timeouts & ListenOverflows…", "/v1/live/host/network-tcp-retransmits-detail", "host-network-tcp-retransmits-detail", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("TCP Retransmit Ratio", `${sm.retransmitRatioPct ?? 0}%`, `${sm.retransPerSec ?? 0} segs/s (5m)`), kpiCard("24h InErrs / Overflows", `${sm.tcpInErrs24h ?? 0} / ${sm.listenOverflows24h ?? 0}`, sm.healthy ? "Clean TCP/UDP stack" : "Check TCP errors")], ["Linux TCP / UDP Health Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No TCP/UDP telemetry reported.");
  });
}

function openPodEnvVarDensityModal() {
  openLiveAuditModal("Zero-Secret Container Env Variable Density & envFrom Audit", "Counting env keys and envFrom refs per namespace (zero secret values read)…", "/v1/live/workloads/pod-env-var-density", "pod-env-var-density", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Total Env Keys / Avg", `${sm.totalEnvKeys ?? 0} · ${sm.avgEnvPerContainer ?? 0}/ctr`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("envFrom Refs / >50 Env", `${sm.totalEnvFromRefs ?? 0} · ${sm.containersOver50Env ?? 0}`, "Zero secret values inspected")], ["Namespace", "Ctrs", "Env Keys", "envFrom Refs", "Max Env/Ctr"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.envKeys)),
      cellMono(String(r.envFromRefs)),
      el("span", { class: `pill ${r.maxEnvInCtr > 50 ? "pill-warn" : "pill-ok"}`, text: String(r.maxEnvInCtr) }),
    ], "No running containers scanned.");
  });
}

function openPodProcMountAndUmaskModal() {
  openLiveAuditModal("CIS Container Kernel Isolation (procMount & sharePID)", "Checking procMount=Unmasked and shareProcessNamespace across running pods…", "/v1/live/security/pod-proc-mount-and-umask", "pod-proc-mount-and-umask", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Unmasked /proc Mounts", String(sm.unmaskedProcMountCount ?? 0), sm.cleanProcIsolation ? "100% masked /proc" : "Unmasked procMount found!"), kpiCard("shareProcessNamespace", String(sm.shareProcessNamespaceCount ?? 0), `${sm.runningPodsScanned ?? 0} running pods scanned`)], ["Namespace", "Pods", "Containers", "Unmasked /proc", "sharePID"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellMono(String(r.containers)),
      el("span", { class: `pill ${r.unmaskedProc > 0 ? "pill-err" : "pill-ok"}`, text: String(r.unmaskedProc) }),
      el("span", { class: `pill ${r.sharePid > 0 ? "pill-warn" : "pill-ok"}`, text: String(r.sharePid) }),
    ], "No running pods scanned.");
  });
}

function openLonghornBackupFreshnessSlaModal() {
  openLiveAuditModal("Longhorn Off-Site Backup Freshness SLA (26h RPO)", "Measuring hours since lastBackupAt across Longhorn BackupVolumes…", "/v1/live/storage/longhorn-backup-freshness-sla", "longhorn-backup-freshness-sla", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.backupVolumes || [];
    renderAuditKpiTable(slot, [kpiCard("26h RPO Compliance", `${sm.slaCompliancePct ?? 0}%`, `${sm.freshWithin26hCount ?? 0} / ${sm.backupVolumesTotal ?? 0} fresh <=26h`), kpiCard("Stale / No-Backup", `${sm.staleOver26hCount ?? 0} stale · ${sm.noBackupCount ?? 0} none`, "Off-site S3 backup freshness")], ["BackupVolume", "Age (h)", "Stored GiB", "Last Backup", "SLA"], rows, (b) => [
      el("strong", { class: "mono", style: "font-size:11px", text: b.backupVolume }),
      el("span", { class: "mono", text: b.ageHours >= 0 ? `${b.ageHours}h` : "—" }),
      el("span", { class: "mono", text: `${b.storedGiB} GiB` }),
      el("span", { class: "mono", style: "font-size:11px", text: b.lastBackupAt }),
      el("span", { class: `pill ${b.slaStatus === "fresh" ? "pill-ok" : "pill-warn"}`, text: b.slaStatus }),
    ], "No Longhorn BackupVolumes found.");
  });
}

function openPromScrapeSampleLimitsModal() {
  openLiveAuditModal("Prometheus Scrape Sample Limits & Cardinality Headroom", "Comparing max samples scraped per target vs post-relabeling kept samples…", "/v1/live/observability/prom-scrape-sample-limits", "prom-scrape-sample-limits", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Single Target", (sm.peakSamplesSingleTarget ?? 0).toLocaleString(), `${sm.jobsTracked ?? 0} scrape jobs tracked`), kpiCard("Total Kept Samples", (sm.totalKeptSamples ?? 0).toLocaleString(), "Post metric_relabeling")], ["Scrape Job", "Targets", "Max Scraped/Target", "Total Kept"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(String(j.targets)),
      el("span", { class: `pill ${j.maxScrapedPerTarget > 50000 ? "pill-warn" : "pill-info"}`, text: j.maxScrapedPerTarget.toLocaleString() }),
      cellMono(j.totalKeptPostRelabel.toLocaleString()),
    ], "No Prometheus scrape sample telemetry reported.");
  });
}

function openPlatformSeal650Modal() {
  openLiveAuditModal("650-OpenAPI / 460-MCP / 303-Hub Executive Seal", "Computing tamper-evident SHA-256 executive attestation across 650+ OpenAPI paths…", "/v1/live/platform/seal-650", "platform-seal-650", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 650-Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "650-OpenAPI"),
    ));
    slot.appendChild(buildTable(["Live Platform Backend", "State"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodImageRegistriesBreakdownModal() {
  openLiveAuditModal("Container Image Registry Host Distribution", "Grouping running container images by registry host (private vs public)…", "/v1/live/workloads/pod-image-registries-breakdown", "pod-image-registries-breakdown", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.registries || [];
    renderAuditKpiTable(slot, [kpiCard("Private Registry Share", `${sm.privateSharePct ?? 0}%`, `${sm.privateRegistryContainers ?? 0} / ${sm.containersScanned ?? 0} containers`), kpiCard("Unique Registries", String(sm.registriesCount ?? 0), "Upstream image provenance")], ["Registry Host", "Scope", "Containers", "Unique Images"], rows, (r) => [
      cellMono(r.registry, true),
      el("span", { class: `pill ${r.scope === "private" ? "pill-ok" : "pill-info"}`, text: r.scope }),
      cellMono(String(r.containers)),
      cellMono(String(r.uniqueImages)),
    ], "No running containers scanned.");
  });
}

function openExternalsecretsRefreshIntervalsModal() {
  openLiveAuditModal("ExternalSecret RefreshInterval & CreationPolicy Audit", "Auditing ExternalSecret refresh cadences & Owner creationPolicy…", "/v1/live/security/externalsecrets-refresh-intervals", "externalsecrets-refresh-intervals", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byInterval || [];
    renderAuditKpiTable(slot, [kpiCard("ExternalSecrets Total", String(sm.externalSecretsTotal ?? 0), `${sm.uniqueIntervalsCount ?? 0} refresh cadences`), kpiCard("Owner Policy / Manual", `${sm.ownerCreationPolicyPct ?? 0}% · ${sm.manualZeroRefreshCount ?? 0} manual`, "Vault -> K8s sync hygiene")], ["RefreshInterval", "ExternalSecrets", "Owner CreationPolicy"], rows, (r) => [
      cellMono(r.refreshInterval, true),
      cellMono(String(r.count)),
      cellPill(r.ownerPolicyCount, "ok"),
    ], "No ExternalSecrets found.");
  });
}

function openServiceTypeDistributionModal() {
  openLiveAuditModal("Kubernetes Service Type Distribution & Traffic Policy", "Grouping Services by ClusterIP, Headless, NodePort, LB & ExternalName…", "/v1/live/network/service-type-distribution", "service-type-distribution", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byType || [];
    renderAuditKpiTable(slot, [kpiCard("Services Total", String(sm.servicesTotal ?? 0), `${sm.typesCount ?? 0} distinct Service types`), kpiCard("LB/NodePort / Local", `${sm.exposedLbOrNodePortCount ?? 0} exposed · ${sm.externalTrafficLocalCount ?? 0} Local`, "ExternalTrafficPolicy")], ["Service Type", "Count", "Share %"], rows, (r) => [
      cellMono(r.serviceType, true),
      cellMono(String(r.count)),
      el("span", { class: "pill pill-info", text: `${r.sharePct}%` }),
    ], "No Services found.");
  });
}

function openNamespaceCpuThrottlingShareModal() {
  openLiveAuditModal("FinOps Per-Namespace 5m CFS CPU Throttling %", "Querying Prometheus container_cpu_cfs_throttled_periods_total by namespace…", "/v1/live/finops/namespace-cpu-throttling-share", "namespace-cpu-throttling-share", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Peak NS Throttle %", `${sm.peakThrottledPct ?? 0}%`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Namespaces >5%", String(sm.namespacesOver5Pct ?? 0), sm.namespacesOver5Pct ? "Review tight CPU limits" : "Zero CPU-starved namespaces")], ["Namespace", "Throttled/s", "Total Periods/s", "Throttled %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.throttledPerSec)),
      cellMono(String(n.periodsPerSec)),
      el("span", { class: `pill ${n.throttledPct > 5 ? "pill-warn" : "pill-ok"}`, text: `${n.throttledPct}%` }),
    ], "No CPU throttling telemetry reported.");
  });
}

function openHostDiskInodePressureSummaryModal() {
  openLiveAuditModal("Bare-Metal Physical Disk Space & Inode Pressure", "Checking physical host mountpoint space used % & inode saturation %…", "/v1/live/host/disk-inode-pressure-summary", "host-disk-inode-pressure-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Space %", `${sm.peakSpaceUsedPct ?? 0}%`, `${sm.mountsChecked ?? 0} physical mounts`), kpiCard("Peak Inode Used %", `${sm.peakInodeUsedPct ?? 0}%`, sm.healthy ? "Plenty of disk & inode headroom" : "Disk/inode pressure!")], ["Mountpoint", "Size GiB", "Free GiB", "Space %", "Inode %"], rows, (m) => [
      cellMono(m.mountpoint, true),
      cellMono(String(m.sizeGiB)),
      cellMono(String(m.freeGiB)),
      el("span", { class: `pill ${m.spaceUsedPct >= 85 ? "pill-err" : (m.spaceUsedPct >= 70 ? "pill-warn" : "pill-ok")}`, text: `${m.spaceUsedPct}%` }),
      el("span", { class: `pill ${m.inodeUsedPct >= 85 ? "pill-err" : "pill-ok"}`, text: `${m.inodeUsedPct}%` }),
    ], "No physical mountpoint telemetry reported.");
  });
}

function openCronjobScheduleCatalogModal() {
  openLiveAuditModal("CronJob Complete Schedule Catalog & Concurrency", "Listing all cluster CronJobs, cron expressions, concurrency & lastSuccess…", "/v1/live/workloads/cronjob-schedule-catalog", "cronjob-schedule-catalog", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.cronJobs || [];
    renderAuditKpiTable(slot, [kpiCard("CronJobs Enabled / Susp", `${sm.enabledCount ?? 0} / ${sm.suspendedCount ?? 0}`, `${sm.cronJobsTotal ?? 0} total CronJobs`), kpiCard("Active Running Jobs", String(sm.activeRunningJobs ?? 0), "Live scheduled executions")], ["Namespace", "CronJob", "Schedule", "Concurrency", "Status", "Last Success"], rows, (c) => [
      cellMono(c.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: c.cronJob }),
      cellMono(c.schedule),
      cellPill(c.concurrency),
      el("span", { class: `pill ${c.suspended ? "pill-muted" : "pill-ok"}`, text: c.suspended ? "Suspended" : "Active" }),
      el("span", { class: "mono", style: "font-size:11px", text: c.lastSuccessful }),
    ], "No CronJobs found.");
  });
}

function openPodVolumesProjectedAuditModal() {
  openLiveAuditModal("Pod Projected Volumes vs Raw Secret Mounts Audit", "Comparing projected volumes against raw Secret & ConfigMap volume mounts…", "/v1/live/security/pod-volumes-projected-audit", "pod-volumes-projected-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Projected / Raw Secrets", `${sm.projectedVolumesTotal ?? 0} / ${sm.rawSecretVolumesTotal ?? 0}`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("ConfigMap Volumes", String(sm.configMapVolumesTotal ?? 0), "Mounted across running pods")], ["Namespace", "Pods", "Projected", "Raw Secret", "ConfigMap"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellPill(r.projectedVols, "ok"),
      cellPill(r.rawSecretVols),
      cellMono(String(r.configMapVols)),
    ], "No running pods scanned.");
  });
}

function openPvcNamespaceDensityModal() {
  openLiveAuditModal("Stateful Storage Density (Claimed GiB per Stateful Pod)", "Cross-joining PVCs and running pods for per-namespace stateful GiB density…", "/v1/live/storage/pvc-namespace-density", "pvc-namespace-density", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Avg GiB / Pod", `${sm.fleetAvgGiBPerStatefulPod ?? 0} GiB`, `${sm.statefulPodsTotal ?? 0} stateful pods`), kpiCard("Total Claimed Storage", `${sm.totalClaimedGiB ?? 0} GiB`, `${sm.statefulNamespaces ?? 0} stateful namespaces`)], ["Namespace", "PVCs", "Stateful Pods", "Claimed GiB", "Avg GiB/Pod"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pvcs)),
      cellMono(String(r.statefulPods)),
      el("strong", { class: "mono", text: `${r.claimedGiB} GiB` }),
      el("span", { class: "pill pill-info", text: `${r.avgGiBPerStatefulPod} GiB` }),
    ], "No stateful namespaces found.");
  });
}

function openPromTargetsRelabelEfficiencyModal() {
  openLiveAuditModal("Prometheus Metric-Relabeling Cardinality Reduction %", "Measuring dropped vs kept scrape samples per job via metric_relabel_configs…", "/v1/live/observability/prom-targets-relabel-efficiency", "prom-targets-relabel-efficiency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Noise Dropped", `${sm.fleetReductionPct ?? 0}%`, `${(sm.totalDropped ?? 0).toLocaleString()} samples stripped`), kpiCard("Scraped -> Kept", `${(sm.totalScraped ?? 0).toLocaleString()} -> ${(sm.totalKept ?? 0).toLocaleString()}`, `${sm.jobsAnalyzed ?? 0} scrape jobs`)], ["Scrape Job", "Scraped", "Kept", "Dropped", "Reduction %"], rows, (j) => [
      cellMono(j.job, true),
      cellMono(j.scraped.toLocaleString()),
      cellMono(j.kept.toLocaleString()),
      cellMono(j.dropped.toLocaleString()),
      el("span", { class: `pill ${j.reductionPct > 0 ? "pill-ok" : "pill-muted"}`, text: `${j.reductionPct}%` }),
    ], "No Prometheus relabel telemetry reported.");
  });
}

function openHostCpuContextSwitchRateModal() {
  openLiveAuditModal("Bare-Metal Linux Scheduler Context Switches & RunQueue", "Querying 5m context switches/s, forks/s, runnable & I/O-blocked processes…", "/v1/live/host/cpu-context-switch-rate", "host-cpu-context-switch-rate", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Ctx Switches / Forks", `${(sm.contextSwitchesPerSec ?? 0).toLocaleString()}/s · ${sm.forksPerSec ?? 0}/s`, "5m kernel scheduler activity"), kpiCard("Running / Blocked", `${sm.procsRunning ?? 0} run · ${sm.procsBlocked ?? 0} blocked`, sm.healthy ? "Zero I/O queue stall" : "Processes blocked on I/O!")], ["Linux Kernel Scheduler Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No kernel scheduler telemetry reported.");
  });
}

function openPodSecurityContextCoverageModal() {
  openLiveAuditModal("Holistic 5-Point Pod SecurityContext Coverage by Namespace", "Scoring nonRoot, dropALL, noPrivEsc, seccomp & fsGroup per namespace…", "/v1/live/workloads/pod-security-context-coverage", "pod-security-context-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Security Score", `${sm.fleetSecurityScorePct ?? 0}%`, `${sm.namespacesOver80Pct ?? 0} / ${sm.namespacesCount ?? 0} namespaces >=80%`), kpiCard("Namespaces Audited", String(sm.namespacesCount ?? 0), "Composite 5-point PSS + fsGroup")], ["Namespace", "Containers", "With fsGroup", "5-Pt Score %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.withFsGroup)),
      el("span", { class: `pill ${r.scorePct >= 80 ? "pill-ok" : (r.scorePct >= 50 ? "pill-warn" : "pill-muted")}`, text: `${r.scorePct}%` }),
    ], "No running pods scanned.");
  });
}

function openIngressTlsHostsMatrixModal() {
  openLiveAuditModal("Ingress Rule Host vs TLS Certificate Coverage Audit", "Cross-checking every Ingress rule host against spec.tls[].hosts…", "/v1/live/network/ingress-tls-hosts-matrix", "ingress-tls-hosts-matrix", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.hosts || [];
    renderAuditKpiTable(slot, [kpiCard("TLS Host Coverage", `${sm.tlsHostCoveragePct ?? 0}%`, `${sm.tlsCoveredCount ?? 0} / ${sm.hostsAudited ?? 0} hosts covered`), kpiCard("Plaintext Leaks", String(sm.plaintextUncoveredCount ?? 0), sm.plaintextUncoveredCount ? "Missing TLS block!" : "Zero plaintext public hosts")], ["Namespace", "Ingress", "Hostname", "TLS"], rows, (h) => [
      cellMono(h.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: h.ingress }),
      el("span", { class: "mono", style: "font-size:11px", text: h.host }),
      el("span", { class: `pill ${h.tlsCovered ? "pill-ok" : "pill-err"}`, text: h.tlsCovered ? "TLS" : "HTTP" }),
    ], "No Ingress host rules found.");
  });
}

function openLonghornVolumeEngineImagesModal() {
  openLiveAuditModal("Longhorn Volume Engine Image Drift Detector", "Comparing Longhorn volume spec.image vs status.currentImage…", "/v1/live/storage/longhorn-volume-engine-images", "longhorn-volume-engine-images", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Engine Drift Count", String(sm.driftedCount ?? 0), sm.zeroEngineDrift ? "Zero engine image drift" : "Pending live engine upgrade"), kpiCard("Unique Engine Tags", String(sm.uniqueEngineTagsCount ?? 0), `${sm.volumesTotal ?? 0} Longhorn volumes`)], ["Namespace", "PVC", "Desired Tag", "Current Tag", "Status"], rows, (v) => [
      cellMono(v.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: v.pvc }),
      cellMono(v.desiredTag),
      cellMono(v.currentTag),
      el("span", { class: `pill ${v.drifted ? "pill-warn" : "pill-ok"}`, text: v.drifted ? "Drifted" : "Synced" }),
    ], "No Longhorn volumes found.");
  });
}

function openNamespacePvcEfficiencyModal() {
  openLiveAuditModal("FinOps Per-Namespace Live PVC Used vs Capacity GiB", "Querying kubelet_volume_stats_used_bytes vs capacity_bytes per namespace…", "/v1/live/finops/namespace-pvc-efficiency", "namespace-pvc-efficiency", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Used / Capacity", `${sm.totalUsedGiB ?? 0} / ${sm.totalCapacityGiB ?? 0} GiB`, `${sm.namespacesCount ?? 0} stateful namespaces`), kpiCard("Fleet Storage Util %", `${sm.fleetUsedPct ?? 0}%`, "Actual live filesystem usage")], ["Namespace", "Used GiB", "Capacity GiB", "Slack GiB", "Used %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.usedGiB), true),
      cellMono(String(n.capacityGiB)),
      cellMono(String(n.slackGiB)),
      el("span", { class: `pill ${n.usedPct >= 80 ? "pill-warn" : "pill-info"}`, text: `${n.usedPct}%` }),
    ], "No kubelet PVC usage telemetry reported.");
  });
}

function openHostNetworkInterfaceBandwidthModal() {
  openLiveAuditModal("Bare-Metal Physical NIC 5m RX/TX Mbps Bandwidth", "Querying physical network interfaces RX/TX Mbps & operational link state…", "/v1/live/host/network-interface-bandwidth", "host-network-interface-bandwidth", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    renderAuditKpiTable(slot, [kpiCard("Physical NICs Up", `${sm.nicsUpCount ?? 0} / ${sm.physicalNicsCount ?? 0}`, "Operational carrier state"), kpiCard("5m RX / TX Mbps", `${sm.totalRxMbps ?? 0} / ${sm.totalTxMbps ?? 0} Mbps`, "Combined physical NIC throughput")], ["Interface", "Link", "RX Mbps", "TX Mbps", "Total Mbps"], rows, (i) => [
      cellMono(i.device, true),
      el("span", { class: `pill ${i.up ? "pill-ok" : "pill-muted"}`, text: i.up ? "UP" : "DOWN" }),
      cellMono(String(i.rxMbps)),
      cellMono(String(i.txMbps)),
      cellMono(String(i.totalMbps), true),
    ], "No physical NIC telemetry reported.");
  });
}

function openPodQosEvictionRiskModal() {
  openLiveAuditModal("Pod QoS OOM-Eviction Risk & BestEffort Pods", "Auditing Guaranteed, Burstable & BestEffort eviction tiers across running pods…", "/v1/live/workloads/pod-qos-eviction-risk", "pod-qos-eviction-risk", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.bestEffortPods || [];
    renderAuditKpiTable(slot, [kpiCard("OOM-Protected QoS %", `${sm.protectedPct ?? 0}%`, `${sm.guaranteedCount ?? 0} Guaranteed · ${sm.burstableCount ?? 0} Burstable`), kpiCard("BestEffort Eviction Risk", String(sm.bestEffortCount ?? 0), `${sm.runningPodsTotal ?? 0} running pods scanned`)], ["Namespace", "BestEffort Pod", "Containers", "QoS Class"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      cellMono(String(p.containers)),
      cellPill(p.qosClass, "warn"),
    ], "Zero BestEffort pods detected — 100% of running pods are Guaranteed or Burstable.", "ok");
  });
}

function openNetworkpolicyEgressRulesModal() {
  openLiveAuditModal("Per-Namespace Egress NetworkPolicy & Default-Deny Audit", "Checking Egress NetworkPolicy counts & default-deny-egress coverage…", "/v1/live/security/networkpolicy-egress-rules", "networkpolicy-egress-rules", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Egress Coverage", `${sm.egressCoveragePct ?? 0}%`, `${sm.namespacesWithEgressCount ?? 0} / ${sm.namespacesTotal ?? 0} namespaces`), kpiCard("Default-Deny Egress", String(sm.defaultDenyEgressCount ?? 0), `${sm.egressPoliciesTotal ?? 0} total Egress policies`)], ["Namespace", "Egress Policies", "Default-Deny Egress"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.egressPolicies)),
      el("span", { class: `pill ${r.defaultDenyEgress ? "pill-ok" : "pill-muted"}`, text: r.defaultDenyEgress ? "Enforced" : "None" }),
    ], "No namespaces audited.");
  });
}

function openPvcResizeConditionsModal() {
  openLiveAuditModal("PVC Requested vs Actual Capacity Convergence Check", "Comparing spec.resources.requests.storage vs status.capacity.storage…", "/v1/live/storage/pvc-resize-conditions", "pvc-resize-conditions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Resize Mismatches", String(sm.resizeMismatchCount ?? 0), sm.allSizesConverged ? "100% PVC sizes converged" : "Pending online expansion"), kpiCard("PVCs Checked", String(sm.pvcsTotal ?? 0), "Requested vs mounted capacity")], ["Namespace", "PVC", "Requested", "Actual Capacity", "Phase", "Status"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pvc }),
      cellMono(p.requested),
      cellMono(p.actualCapacity),
      cellMono(p.phase),
      el("span", { class: `pill ${p.resizeMismatch ? "pill-warn" : "pill-ok"}`, text: p.resizeMismatch ? "Pending Resize" : "Converged" }),
    ], "No PVCs found.");
  });
}

function openPromTargetsScrapeIntervalsModal() {
  openLiveAuditModal("Prometheus Per-Job Scrape Duration Profiler (ms)", "Querying max & avg scrape_duration_seconds across all Prometheus jobs…", "/v1/live/observability/prom-targets-scrape-intervals", "prom-targets-scrape-intervals", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Slowest Scrape Job", `${sm.slowestScrapeMs ?? 0} ms`, `${sm.jobsTracked ?? 0} jobs measured`), kpiCard("Jobs >1000ms", String(sm.over1000msJobsCount ?? 0), sm.over1000msJobsCount ? "Slow exporter detected" : "All scrapes sub-second")], ["Scrape Job", "Avg Scrape (ms)", "Max Scrape (ms)"], rows, (j) => [
      cellMono(j.job, true),
      el("span", { class: "mono", text: `${j.avgMs} ms` }),
      el("span", { class: `pill ${j.maxMs > 1000 ? "pill-warn" : "pill-ok"}`, text: `${j.maxMs} ms` }),
    ], "No scrape duration telemetry reported.");
  });
}

function openHostKernelEntropyAndLoadModal() {
  openLiveAuditModal("Bare-Metal Kernel Entropy Pool & Per-Core CPU Load", "Querying entropy pool bits & normalized 1m/5m/15m CPU load per core…", "/v1/live/host/kernel-entropy-and-load", "host-kernel-entropy-and-load", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Entropy Pool", `${sm.entropyBits ?? 0} bits (${sm.entropyPct ?? 0}%)`, "Cryptographic CSPRNG health"), kpiCard("5m Load / Core", `${sm.load5 ?? 0} (${sm.load5PerCore ?? 0}/c)`, `${sm.cores ?? 0} logical cores`)], ["Linux Entropy / Load Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No entropy/load telemetry reported.");
  });
}

function openPodRestartVelocityByNsModal() {
  openLiveAuditModal("Per-Namespace Container Restart Ledger & Stability %", "Aggregating lifetime container restarts & zero-restart stability per namespace…", "/v1/live/workloads/pod-restart-velocity-by-ns", "pod-restart-velocity-by-ns", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Restart Stability", `${sm.zeroRestartPct ?? 0}%`, `${sm.runningPodsTotal ?? 0} running pods`), kpiCard("Total Restarts", String(sm.totalRestarts ?? 0), `Top NS: ${sm.topRestartNamespace || "none"}`)], ["Namespace", "Pods", "Zero-Restart", "Total Restarts", "Clean %"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      cellMono(String(r.zeroRestartPods)),
      el("span", { class: `pill ${r.totalRestarts > 0 ? "pill-warn" : "pill-ok"}`, text: String(r.totalRestarts) }),
      el("span", { class: "mono", text: `${r.cleanPct}%` }),
    ], "No running pods scanned.");
  });
}

function openPodHostPidIpcNetSummaryModal() {
  openLiveAuditModal("HostNetwork / HostPID / HostIPC Pod Inventory", "Scanning running pods for hostNetwork, hostPID & hostIPC flags…", "/v1/live/security/pod-host-pid-ipc-net-summary", "pod-host-pid-ipc-net-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Host-NS Pods", String(sm.hostNamespacePodsCount ?? 0), `${sm.runningPodsScanned ?? 0} running pods scanned`), kpiCard("App NS Leaks", String(sm.appNamespaceLeaks ?? 0), sm.zeroAppLeaks ? "Zero application host leaks" : "Remediate app leak!")], ["Namespace", "Pod", "Host Flags", "Scope"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      cellMono(p.flags),
      el("span", { class: `pill ${p.scope === "application" ? "pill-err" : "pill-info"}`, text: p.scope }),
    ], "Zero host-namespace pods detected.", "ok");
  });
}

function openIngressTlsCertExpiryMapModal() {
  openLiveAuditModal("TLS Certificate Expiry Countdown Map (cert-manager)", "Ranking all live cert-manager.io/v1 Certificates by soonest days remaining…", "/v1/live/network/ingress-tls-cert-expiry-map", "ingress-tls-cert-expiry-map", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.certificates || [];
    renderAuditKpiTable(slot, [kpiCard("Soonest Expiry", `${sm.soonestExpiryDays ?? 0}d`, `${sm.certificatesTotal ?? 0} Certificates tracked`), kpiCard("NotReady / <14d", `${sm.notReadyCount ?? 0} / ${sm.expiringUnder14dCount ?? 0}`, "Auto-renewal health")], ["Namespace", "Certificate", "Ready", "Days Left", "NotAfter"], rows, (c) => [
      cellMono(c.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: c.certificate }),
      el("span", { class: `pill ${c.ready ? "pill-ok" : "pill-err"}`, text: c.ready ? "Ready" : "NotReady" }),
      el("span", { class: `pill ${c.daysLeft >= 0 && c.daysLeft < 14 ? "pill-warn" : "pill-info"}`, text: c.daysLeft >= 0 ? `${c.daysLeft}d` : "—" }),
      el("span", { class: "mono", style: "font-size:11px", text: c.notAfter }),
    ], "No cert-manager Certificates found.");
  });
}

function openNamespaceMemoryLimitsSlackModal() {
  openLiveAuditModal("FinOps Per-Namespace Memory Limits Headroom Slack", "Comparing Prometheus memory limits vs working-set GiB per namespace…", "/v1/live/finops/namespace-memory-limits-slack", "namespace-memory-limits-slack", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("WorkingSet / Limits", `${sm.totalWorkingSetGiB ?? 0} / ${sm.totalLimitGiB ?? 0} GiB`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Total Limit Headroom", `${sm.totalHeadroomGiB ?? 0} GiB`, "Unconsumed memory limit buffer")], ["Namespace", "WorkingSet GiB", "Limit GiB", "Headroom GiB", "Util %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.workingSetGiB)),
      cellMono(String(n.limitGiB)),
      cellMono(String(n.headroomGiB), true),
      el("span", { class: `pill ${n.utilPct >= 80 ? "pill-warn" : "pill-ok"}`, text: `${n.utilPct}%` }),
    ], "No memory limit telemetry reported.");
  });
}

function openHostDiskIoLatencySummaryModal() {
  openLiveAuditModal("Bare-Metal Physical Disk 5m IOPS & Await Latency", "Querying 5m physical disk read/write IOPS & average I/O await ms…", "/v1/live/host/disk-io-latency-summary", "host-disk-io-latency-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Total Disk IOPS", `${sm.totalIops ?? 0} IOPS`, `${sm.devicesCount ?? 0} block devices`), kpiCard("Peak Avg Await", `${sm.peakAwaitMs ?? 0} ms`, sm.healthy ? "Low storage latency (<50ms)" : "High disk latency!")], ["Device", "Read IOPS", "Write IOPS", "Total IOPS", "Avg Await (ms)"], rows, (d) => [
      cellMono(d.device, true),
      cellMono(String(d.readIops)),
      cellMono(String(d.writeIops)),
      cellMono(String(d.totalIops), true),
      el("span", { class: `pill ${d.avgAwaitMs >= 50 ? "pill-warn" : "pill-ok"}`, text: `${d.avgAwaitMs} ms` }),
    ], "No block device IOPS telemetry reported.");
  });
}

function openPlatformSealLoop550Modal() {
  openLiveAuditModal("Loop 550 Executive Seal (680 OpenAPI / 490 MCP / 333 Hub)", "Computing tamper-evident SHA-256 executive attestation for Loop 550…", "/v1/live/platform/seal-loop-550", "platform-seal-loop-550", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 Loop-550 Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "Loop-550"),
    ));
    slot.appendChild(buildTable(["Live Control-Plane Backend", "Status"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openStatefulsetPodReadinessModal() {
  openLiveAuditModal("StatefulSet Replica Readiness & Revision Convergence", "Inspecting StatefulSet readyReplicas, updateStrategy & revision sync…", "/v1/live/workloads/statefulset-pod-readiness", "statefulset-pod-readiness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.statefulSets || [];
    renderAuditKpiTable(slot, [kpiCard("StatefulSets / Degraded", `${sm.statefulSetsTotal ?? 0} · ${sm.degradedCount ?? 0} deg`, sm.allHealthy ? "All StatefulSets converged" : "Check degraded STS!"), kpiCard("Revision Drift", String(sm.revisionDriftCount ?? 0), "currentRevision == updateRevision")], ["Namespace", "StatefulSet", "Ready", "Strategy", "PodMgmt", "Status"], rows, (s) => [
      cellMono(s.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: s.statefulSet }),
      cellMono(s.ready),
      cellMono(s.updateStrategy),
      cellMono(s.podManagement),
      el("span", { class: `pill ${s.healthy && s.revisionSynced ? "pill-ok" : "pill-warn"}`, text: s.healthy ? (s.revisionSynced ? "Healthy" : "Drifted") : "Degraded" }),
    ], "No StatefulSets found.");
  });
}

function openPodImagePullPolicyAuditModal() {
  openLiveAuditModal("Container ImagePullPolicy Matrix & Anti-Pattern Guard", "Auditing IfNotPresent/Always/Never & digest-Always/latest-IfNotPresent traps…", "/v1/live/security/pod-image-pull-policy-audit", "pod-image-pull-policy-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("IfNotPresent / Always", `${sm.ifNotPresentCount ?? 0} / ${sm.alwaysCount ?? 0}`, `${sm.containersScanned ?? 0} containers`), kpiCard("Pull Anti-Patterns", String(sm.antiPatternCount ?? 0), sm.antiPatternCount ? "Always@sha256 or IfNotPresent:latest" : "Zero pull policy anti-patterns")], ["Namespace", "Ctrs", "IfNotPresent", "Always", "Anti-Patterns"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.ifNotPresent)),
      cellMono(String(r.always)),
      el("span", { class: `pill ${r.antiPatterns > 0 ? "pill-warn" : "pill-ok"}`, text: String(r.antiPatterns) }),
    ], "No running containers scanned.");
  });
}

function openBlackboxTlsVersionsModal() {
  openLiveAuditModal("Blackbox Live HTTPS TLS 1.3 & HTTP/2 Protocol Audit", "Querying Prometheus probe_tls_version_info & probe_http_version across endpoints…", "/v1/live/observability/blackbox-tls-versions", "blackbox-tls-versions", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.endpoints || [];
    renderAuditKpiTable(slot, [kpiCard("TLS 1.3 Coverage", `${sm.tls13Pct ?? 0}%`, `${sm.tls13Count ?? 0} / ${sm.endpointsTotal ?? 0} endpoints`), kpiCard("HTTP/2 Enabled", String(sm.http2Count ?? 0), "Live synthetic blackbox probes")], ["Namespace", "HTTPS Endpoint", "TLS Version", "HTTP"], rows, (e) => [
      cellMono(e.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: e.endpoint }),
      el("span", { class: `pill ${String(e.tlsVersion).includes("1.3") ? "pill-ok" : "pill-warn"}`, text: e.tlsVersion }),
      cellPill(e.httpVersion),
    ], "No Blackbox TLS telemetry reported.");
  });
}

function openHostSystemdAndBootAgeModal() {
  openLiveAuditModal("Bare-Metal Linux Kernel Release & Boot Uptime", "Querying node_uname_info & node_boot_time_seconds via Prometheus…", "/v1/live/host/systemd-and-boot-age", "host-systemd-and-boot-age", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.details || [];
    renderAuditKpiTable(slot, [kpiCard("Kernel Release", sm.kernelRelease || "—", sm.hostname || "bare-metal"), kpiCard("Continuous Uptime", `${sm.uptimeDays ?? 0} days`, `Booted ${sm.bootTimeUtc || "—"}`)], ["Bare-Metal Host Identity Field", "Live Value"], rows, (d) => [
      el("strong", { text: d.field }),
      cellMono(String(d.value)),
    ], "No host boot telemetry reported.");
  });
}

function openDaemonsetPodReadinessModal() {
  openLiveAuditModal("DaemonSet Desired vs Ready Node Agents Audit", "Inspecting cluster DaemonSets for readiness & misscheduled agents…", "/v1/live/workloads/daemonset-pod-readiness", "daemonset-pod-readiness", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.daemonSets || [];
    renderAuditKpiTable(slot, [kpiCard("DaemonSets / Degraded", `${sm.daemonSetsTotal ?? 0} · ${sm.degradedCount ?? 0} deg`, sm.allHealthy ? "All node agents ready" : "Check degraded DS!"), kpiCard("Misscheduled Pods", String(sm.misscheduledTotal ?? 0), "Node taint alignment")], ["Namespace", "DaemonSet", "Ready", "Missched", "Strategy", "Status"], rows, (d) => [
      cellMono(d.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: d.daemonSet }),
      cellMono(d.ready),
      cellMono(String(d.misscheduled)),
      cellMono(d.updateStrategy),
      el("span", { class: `pill ${d.healthy ? "pill-ok" : "pill-warn"}`, text: d.healthy ? "Healthy" : "Degraded" }),
    ], "No DaemonSets found.");
  });
}

function openPodSeccompAndApparmorGapModal() {
  openLiveAuditModal("Containers Missing Effective SeccompProfile (Gap List)", "Identifying exact containers lacking RuntimeDefault/Localhost seccomp…", "/v1/live/security/pod-seccomp-and-apparmor-gap", "pod-seccomp-and-apparmor-gap", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("Seccomp Compliance", `${sm.compliantPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Remaining Gaps", String(sm.missingSeccompCount ?? 0), rows.length ? "Hardening candidates" : "100% seccomp enforced")], ["Namespace", "Pod", "Container", "Effective Seccomp"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      cellPill(g.effectiveSeccomp, "warn"),
    ], "Zero seccomp gaps detected — 100% of containers enforce RuntimeDefault or Localhost.", "ok");
  });
}

function openIngressRateLimitCoverageModal() {
  openLiveAuditModal("Ingress Traefik Middleware & Rate-Limit Protection", "Auditing router.middlewares annotations across all cluster Ingresses…", "/v1/live/network/ingress-rate-limit-coverage", "ingress-rate-limit-coverage", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    renderAuditKpiTable(slot, [kpiCard("Middleware Coverage", `${sm.middlewareCoveragePct ?? 0}%`, `${sm.withMiddlewareCount ?? 0} / ${sm.ingressesTotal ?? 0} Ingresses`), kpiCard("Rate/Security Guards", String(sm.withRateOrSecurityCount ?? 0), "Limit/buffering/headers middlewares")], ["Namespace", "Ingress", "Hosts", "Middlewares", "State"], rows, (i) => [
      cellMono(i.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: i.ingress }),
      el("span", { class: "mono", style: "font-size:11px", text: i.hosts }),
      el("span", { class: "mono", style: "font-size:11px", text: i.middlewares }),
      el("span", { class: `pill ${i.protected ? "pill-ok" : "pill-muted"}`, text: i.protected ? "Guarded" : "None" }),
    ], "No Ingresses found.");
  });
}

function openBlackboxProbeLatencyTopModal() {
  openLiveAuditModal("Blackbox Synthetic Probe Latency & Availability Ranking", "Querying Prometheus probe_duration_seconds, probe_success & HTTP status…", "/v1/live/observability/blackbox-probe-latency-top", "blackbox-probe-latency-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.probes || [];
    renderAuditKpiTable(slot, [kpiCard("Probes UP / Total", `${sm.probesUp ?? 0} / ${sm.probesTotal ?? 0}`, `${sm.probesDown ?? 0} down`), kpiCard("Slowest Endpoint", `${sm.slowestMs ?? 0} ms`, "Live blackbox HTTP/HTTPS probe")], ["Endpoint URL", "State", "HTTP", "Latency (ms)"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: p.endpoint }),
      el("span", { class: `pill ${p.up ? "pill-ok" : "pill-err"}`, text: p.up ? "UP" : "DOWN" }),
      cellMono(String(p.httpStatus)),
      el("span", { class: `pill ${p.latencyMs > 500 ? "pill-warn" : "pill-info"}`, text: `${p.latencyMs} ms` }),
    ], "No Blackbox probe telemetry reported.");
  });
}

function openHostMemorySwapAndZramModal() {
  openLiveAuditModal("Bare-Metal Physical RAM Availability & Swap Summary", "Querying MemTotal, MemAvailable, SwapTotal & SwapFree GiB…", "/v1/live/host/memory-swap-and-zram", "host-memory-swap-and-zram", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.metrics || [];
    renderAuditKpiTable(slot, [kpiCard("Available RAM", `${sm.memAvailableGiB ?? 0} / ${sm.memTotalGiB ?? 0} GiB`, `${sm.memFreePct ?? 0}% free headroom`), kpiCard("Swap Used", `${sm.swapUsedGiB ?? 0} / ${sm.swapTotalGiB ?? 0} GiB`, `${sm.swapUsedPct ?? 0}% swap utilization`)], ["Linux RAM / Swap Metric", "Live Value"], rows, (m) => [
      el("strong", { text: m.metric }),
      cellMono(String(m.value)),
    ], "No RAM/swap telemetry reported.");
  });
}

function openPodStartupProbesAuditModal() {
  openLiveAuditModal("Pod Startup/Readiness/Liveness Probe Coverage Audit", "Auditing startupProbe, readinessProbe & unguarded livenessProbe counts…", "/v1/live/workloads/pod-startup-probes-audit", "pod-startup-probes-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("Startup / Readiness / Liveness", `${sm.startupProbeCount ?? 0} / ${sm.readinessProbeCount ?? 0} / ${sm.livenessProbeCount ?? 0}`, `${sm.containersScanned ?? 0} containers`), kpiCard("Liveness w/o Startup", String(sm.livenessWithoutStartupCount ?? 0), "Slow-start crash-loop risk")], ["Namespace", "Ctrs", "Startup", "Readiness", "Liveness", "Live w/o Start"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.containers)),
      cellMono(String(r.startup)),
      cellMono(String(r.readiness)),
      cellMono(String(r.liveness)),
      el("span", { class: `pill ${r.livenessNoStartup > 0 ? "pill-info" : "pill-ok"}`, text: String(r.livenessNoStartup) }),
    ], "No running containers scanned.");
  });
}

function openPodWritableRootfsGapsModal() {
  openLiveAuditModal("CIS 5.2.4 Writable RootFS Container Gap Punch-List", "Identifying exact running containers missing readOnlyRootFilesystem=true…", "/v1/live/security/pod-writable-rootfs-gaps", "pod-writable-rootfs-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("Immutable RootFS %", `${sm.immutablePct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Writable Gaps", String(sm.writableRootfsCount ?? 0), rows.length ? "Targeted CIS 5.2.4 punch-list" : "100% immutable rootFS")], ["Namespace", "Pod", "Container"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellPill(g.container, "warn"),
    ], "Zero writable rootFS gaps detected!", "ok");
  });
}

function openLonghornSnapshotCountTopModal() {
  openLiveAuditModal("Longhorn Volume Snapshot Count & GiB Ranking", "Ranking Longhorn volumes by live snapshot count & snapshot GiB overhead…", "/v1/live/storage/longhorn-snapshot-count-top", "longhorn-snapshot-count-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("Total Snapshots / GiB", `${sm.snapshotsTotal ?? 0} · ${sm.totalSnapshotGiB ?? 0} GiB`, `${sm.volumesWithSnapshots ?? 0} volumes`), kpiCard("Deepest Chain", `${sm.maxSnapshotsPerVolume ?? 0} snaps`, "Single-volume snapshot depth")], ["Longhorn Volume", "Snapshots", "User Snaps", "Snapshot GiB"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      el("span", { class: `pill ${v.snapshots >= 10 ? "pill-warn" : "pill-info"}`, text: String(v.snapshots) }),
      cellMono(String(v.userCreated)),
      el("strong", { class: "mono", text: `${v.snapshotGiB} GiB` }),
    ], "No Longhorn snapshots found.");
  });
}

function openPromGoGoroutinesMemModal() {
  openLiveAuditModal("Go Platform Services Runtime Telemetry (Goroutines/Heap/FDs)", "Querying go_goroutines, go_memstats_alloc_bytes & process_open_fds…", "/v1/live/observability/prom-go-goroutines-mem", "prom-go-goroutines-mem", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.services || [];
    renderAuditKpiTable(slot, [kpiCard("Go Services / Peak GR", `${sm.goServicesCount ?? 0} · ${(sm.peakGoroutines ?? 0).toLocaleString()}`, "Live goroutine ceiling"), kpiCard("Total Go Heap Alloc", `${sm.totalHeapAllocMiB ?? 0} MiB`, "Combined live heap across Go jobs")], ["Scraped Go Service", "Goroutines", "Heap Alloc (MiB)", "Open FDs"], rows, (s) => [
      cellMono(s.job, true),
      cellMono(s.goroutines.toLocaleString()),
      cellMono(String(s.heapAllocMiB)),
      cellMono(String(s.openFds)),
    ], "No Go runtime telemetry reported.");
  });
}

function openPlatformSeal500McpModal() {
  openLiveAuditModal("500-Live-MCP / 690-OpenAPI / 343-Hub Executive Seal", "Computing tamper-evident SHA-256 executive attestation for 500+ Live MCP tools…", "/v1/live/platform/seal-500-mcp", "platform-seal-500-mcp", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Live MCP / OpenAPI", `${res.liveMcpTools ?? 0} / ${res.openapiPaths ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 500-MCP Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "500-Live-MCP"),
    ));
    slot.appendChild(buildTable(["Live Backend Service", "Health"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodNodeSelectorAuditModal() {
  openLiveAuditModal("Pod NodeSelector, Hostname Pins & Custom Schedulers", "Scanning running pods for nodeSelector constraints & hostname pins…", "/v1/live/workloads/pod-node-selector-audit", "pod-node-selector-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.constrainedPods || [];
    renderAuditKpiTable(slot, [kpiCard("NodeSelector / Hostname Pins", `${sm.withNodeSelectorCount ?? 0} · ${sm.hostnamePinnedCount ?? 0} pins`, `${sm.runningPodsScanned ?? 0} running pods`), kpiCard("Custom Schedulers", String(sm.customSchedulerCount ?? 0), "Non-default schedulerName")], ["Namespace", "Pod", "NodeSelector", "Scheduler"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("span", { class: "mono", style: "font-size:11px", text: p.nodeSelector }),
      cellMono(p.scheduler),
    ], "Zero nodeSelector constraints — all running pods are freely schedulable.", "ok");
  });
}

function openPodRunasUserGapsModal() {
  openLiveAuditModal("CIS 5.2.6 Missing RunAsNonRoot Container Gap Punch-List", "Identifying exact running containers missing effective runAsNonRoot=true…", "/v1/live/security/pod-runas-user-gaps", "pod-runas-user-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.gaps || [];
    renderAuditKpiTable(slot, [kpiCard("RunAsNonRoot Compliance", `${sm.compliantPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Remaining Gaps", String(sm.missingNonRootCount ?? 0), rows.length ? "Targeted CIS 5.2.6 punch-list" : "100% runAsNonRoot enforced")], ["Namespace", "Pod", "Container", "Effective Setting"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      el("span", { class: `pill ${g.effectiveRunAsNonRoot === "false" ? "pill-err" : "pill-warn"}`, text: g.effectiveRunAsNonRoot }),
    ], "Zero runAsNonRoot gaps detected!", "ok");
  });
}

function openIngressTlsSecretRefsModal() {
  openLiveAuditModal("Ingress TLS SecretName References & ACME Resolver", "Grouping Ingress spec.tls[].secretName references (zero secret data read)…", "/v1/live/network/ingress-tls-secret-refs", "ingress-tls-secret-refs", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.secrets || [];
    renderAuditKpiTable(slot, [kpiCard("TLS Blocks / Unique Refs", `${sm.tlsBlocksTotal ?? 0} · ${sm.uniqueSecretRefsCount ?? 0}`, "Zero secret data read"), kpiCard("Default ACME Blocks", String(sm.defaultAcmeResolverBlocks ?? 0), "Traefik auto-ACME cert resolver")], ["Namespace", "TLS Secret / Resolver", "Ingresses", "Hosts"], rows, (s) => [
      cellMono(s.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: s.secretName }),
      cellMono(String(s.ingressCount)),
      cellPill(s.hostCount),
    ], "No Ingress TLS blocks found.");
  });
}

function openNamespaceNetworkBandwidthSplitModal() {
  openLiveAuditModal("FinOps Per-Namespace 5m Network Bandwidth Chargeback", "Querying 5m container_network_receive/transmit_bytes_total by namespace…", "/v1/live/finops/namespace-network-bandwidth-split", "namespace-network-bandwidth-split", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    renderAuditKpiTable(slot, [kpiCard("Cluster Bandwidth", `${sm.totalClusterKiBps ?? 0} KiB/s`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Top Traffic Namespace", sm.topNamespace || "—", "5m combined RX + TX")], ["Namespace", "RX KiB/s", "TX KiB/s", "Total KiB/s", "Share %"], rows, (n) => [
      cellMono(n.namespace, true),
      cellMono(String(n.rxKiBps)),
      cellMono(String(n.txKiBps)),
      cellMono(String(n.totalKiBps), true),
      el("span", { class: "pill pill-info", text: `${n.sharePct}%` }),
    ], "No namespace network bandwidth telemetry reported.");
  });
}

function openHostDiskFilesystemTypesModal() {
  openLiveAuditModal("Bare-Metal Mounted Filesystem Types & Capacity", "Grouping host filesystems by fstype (mount counts & GiB capacity)…", "/v1/live/host/disk-filesystem-types", "host-disk-filesystem-types", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.fstypes || [];
    renderAuditKpiTable(slot, [kpiCard("Filesystem Types / Mounts", `${sm.fstypesCount ?? 0} · ${sm.totalMounts ?? 0} mounts`, "Excludes kubelet CSI paths"), kpiCard("Total Capacity", `${sm.totalCapacityGiB ?? 0} GiB`, "Sum across host fstypes")], ["Filesystem Type", "Mounts", "Total Capacity (GiB)"], rows, (f) => [
      cellMono(f.fstype, true),
      cellMono(String(f.mounts)),
      el("strong", { class: "mono", text: `${f.totalGiB} GiB` }),
    ], "No host filesystem telemetry reported.");
  });
}

function openPodTerminationGraceSummaryModal() {
  openLiveAuditModal("Per-Namespace Pod TerminationGracePeriodSeconds Distribution", "Auditing 0s, <30s, 30s default & extended >30s graceful shutdown timers…", "/v1/live/workloads/pod-termination-grace-summary", "pod-termination-grace-summary", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("0s / <30s Short Drain", `${sm.zeroSecondCount ?? 0} / ${sm.under30sCount ?? 0}`, `${sm.runningPodsScanned ?? 0} running pods`), kpiCard("30s Default / >30s Ext", `${sm.default30sCount ?? 0} / ${sm.extendedOver30sCount ?? 0}`, "Graceful SIGTERM window")], ["Namespace", "Pods", "0s", "<30s", "30s", ">30s"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.pods)),
      el("span", { class: `pill ${r.zeroSec > 0 ? "pill-err" : "pill-ok"}`, text: String(r.zeroSec) }),
      cellMono(String(r.under30s)),
      cellMono(String(r.default30s)),
      cellPill(r.extendedOver30s),
    ], "No running pods scanned.");
  });
}

function openPodCapabilitiesAddedGapsModal() {
  openLiveAuditModal("CIS 5.2.9 Elevated Linux Capabilities.Add Punch-List", "Listing exact running containers explicitly granting capabilities.add…", "/v1/live/security/pod-capabilities-added-gaps", "pod-capabilities-added-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.grants || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Add Clean %", `${sm.cleanNoAddedCapsPct ?? 0}%`, `${sm.containersScanned ?? 0} containers scanned`), kpiCard("Containers w/ Added Caps", String(sm.containersWithAddedCaps ?? 0), rows.length ? "Review elevated Linux caps" : "Zero elevated caps")], ["Namespace", "Pod", "Container", "Added Capabilities"], rows, (g) => [
      cellMono(g.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: g.pod }),
      cellMono(g.container),
      cellPill(g.addedCapabilities, "warn"),
    ], "Zero containers grant elevated Linux capabilities.add!", "ok");
  });
}

function openLonghornVolumeAccessModesModal() {
  openLiveAuditModal("Longhorn Volume AccessMode, Encryption & Migratable Audit", "Inspecting RWO/RWX accessMode, encrypted & migratable flags across volumes…", "/v1/live/storage/longhorn-volume-access-modes", "longhorn-volume-access-modes", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.volumes || [];
    renderAuditKpiTable(slot, [kpiCard("RWO / RWX Volumes", `${sm.rwoCount ?? 0} RWO · ${sm.rwxCount ?? 0} RWX`, `${sm.volumesTotal ?? 0} Longhorn volumes`), kpiCard("Encrypted / Migratable", `${sm.encryptedCount ?? 0} enc · ${sm.migratableCount ?? 0} mig`, "Storage security & live-migration")], ["Namespace", "PVC", "Mode", "Encrypted", "Migratable", "State"], rows, (v) => [
      cellMono(v.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: v.pvc }),
      cellPill(v.accessMode),
      el("span", { class: `pill ${v.encrypted ? "pill-ok" : "pill-muted"}`, text: v.encrypted ? "Yes" : "No" }),
      cellMono(v.migratable ? "Yes" : "No"),
      cellMono(v.state),
    ], "No Longhorn volumes found.");
  });
}

function openPromTargetsByJobHealthModal() {
  openLiveAuditModal("Prometheus Per-Job UP vs DOWN Scrape Target Matrix", "Querying live UP vs DOWN target availability across every scrape job…", "/v1/live/observability/prom-targets-by-job-health", "prom-targets-by-job-health", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.jobs || [];
    renderAuditKpiTable(slot, [kpiCard("Fleet Scrape Health", `${sm.fleetUpPct ?? 0}%`, `${sm.targetsUp ?? 0} UP · ${sm.targetsDown ?? 0} DOWN`), kpiCard("Scrape Jobs", String(sm.jobsTotal ?? 0), "Live Prometheus targets")], ["Scrape Job", "UP", "DOWN", "Total", "UP %"], rows, (j) => [
      cellMono(j.job, true),
      cellPill(j.up, "ok"),
      el("span", { class: `pill ${j.down > 0 ? "pill-err" : "pill-muted"}`, text: String(j.down) }),
      cellMono(String(j.total)),
      el("span", { class: "mono", text: `${j.upPct}%` }),
    ], "No Prometheus target telemetry reported.");
  });
}

function openPlatformSeal700Modal() {
  openLiveAuditModal("700-OpenAPI / 510-MCP / 353-Hub Historic Executive Seal", "Computing tamper-evident SHA-256 executive attestation for 700+ OpenAPI paths…", "/v1/live/platform/seal-700", "platform-seal-700", (slot, res) => {
    const be = res.backendsLive || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI / Live MCP", `${res.openapiPaths ?? 0} / ${res.liveMcpTools ?? 0}`, `${res.diagnosticsHubAudits ?? 0} Diagnostics Hub audits`),
      kpiCard("SHA-256 700-Seal", String(res.sha256 || "").slice(0, 12), res.milestone || "700-OpenAPI"),
    ));
    slot.appendChild(buildTable(["Live Control-Plane Backend", "Status"], Object.entries(be).map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: `pill ${v ? "pill-ok" : "pill-warn"}`, text: v ? "LIVE" : "OFFLINE" }),
    ])));
  });
}

function openPodEnvSecretRefsAuditModal() {
  openLiveAuditModal("Zero-Secret Env secretKeyRef & envFrom Surface Audit", "Counting Secret references per namespace (zero Secret data read)…", "/v1/live/workloads/pod-env-secret-refs-audit", "pod-env-secret-refs-audit", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.byNamespace || [];
    renderAuditKpiTable(slot, [kpiCard("secretKeyRef / envFrom", `${sm.totalSecretKeyRefs ?? 0} / ${sm.totalEnvFromSecretRefs ?? 0}`, `${sm.namespacesCount ?? 0} namespaces`), kpiCard("Unique Secrets Referenced", String(sm.uniqueSecretsReferenced ?? 0), "Names only — zero values read")], ["Namespace", "secretKeyRefs", "envFrom SecretRefs", "Unique Secrets"], rows, (r) => [
      cellMono(r.namespace, true),
      cellMono(String(r.secretKeyRefs)),
      cellMono(String(r.envFromSecretRefs)),
      cellPill(r.uniqueSecretsCount),
    ], "No running pods scanned.");
  });
}

function openPodAutomountSaGapsModal() {
  openLiveAuditModal("CIS 5.1.6 ServiceAccount Token AutoMount Gap Punch-List", "Listing running pods mounting a ServiceAccount token (default SA first)…", "/v1/live/security/pod-automount-sa-gaps", "pod-automount-sa-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Zero-Token Hardened %", `${sm.zeroTokenHardenedPct ?? 0}%`, `${sm.mountedTokenPodsCount ?? 0} / ${sm.runningPodsScanned ?? 0} mount tokens`), kpiCard("Default SA w/ Token", String(sm.defaultSaWithTokenCount ?? 0), sm.defaultSaWithTokenCount ? "Consider automount=false" : "Zero default SA token mounts")], ["Namespace", "Pod", "ServiceAccount", "AutoMount"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("span", { class: `pill ${p.serviceAccount === "default" ? "pill-warn" : "pill-info"}`, text: p.serviceAccount }),
      cellMono(p.automount),
    ], "Zero pods mount ServiceAccount tokens!", "ok");
  });
}

function openIngressAnnotationsInventoryModal() {
  openLiveAuditModal("Ingress Annotation Keys Inventory & Legacy Detector", "Cataloging all distinct annotation keys across cluster Ingresses…", "/v1/live/network/ingress-annotations-inventory", "ingress-annotations-inventory", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.annotations || [];
    renderAuditKpiTable(slot, [kpiCard("Unique Annotation Keys", String(sm.uniqueAnnotationKeys ?? 0), `${sm.ingressesScanned ?? 0} Ingresses scanned`), kpiCard("Legacy Annotation Refs", String(sm.legacyAnnotationRefs ?? 0), sm.legacyAnnotationRefs ? "Review deprecated keys" : "Zero legacy annotations")], ["Ingress Annotation Key", "Ingresses", "Status"], rows, (a) => [
      el("strong", { class: "mono", style: "font-size:11px", text: a.annotationKey }),
      cellMono(String(a.ingressCount)),
      el("span", { class: `pill ${a.status === "legacy" ? "pill-warn" : "pill-ok"}`, text: a.status }),
    ], "No Ingress annotations found.");
  });
}

function openPodCpuUsageTopModal() {
  openLiveAuditModal("FinOps Top 20 Live CPU-Consuming Pods (5m mCPU)", "Querying 5m container_cpu_usage_seconds_total grouped by pod…", "/v1/live/finops/pod-cpu-usage-top", "pod-cpu-usage-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pods || [];
    renderAuditKpiTable(slot, [kpiCard("Total Cluster CPU", `${sm.totalClusterCores ?? 0} cores`, `${sm.podsSampled ?? 0} pods measured`), kpiCard("Top Pod Usage", `${sm.topPodMillicores ?? 0} mCPU`, "5m live burn rate")], ["Namespace", "Pod", "CPU (mCPU)", "Cluster Share %"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pod }),
      el("strong", { class: "mono", text: `${p.cpuMillicores} m` }),
      el("span", { class: "pill pill-info", text: `${p.sharePct}%` }),
    ], "No pod CPU telemetry reported.");
  });
}

function openHostDiskThroughputIopsTopModal() {
  openLiveAuditModal("Bare-Metal Physical Disk 5m Read + Write MiB/s", "Querying physical block device read/write MiB/s throughput…", "/v1/live/host/disk-throughput-iops-top", "host-disk-throughput-iops-top", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.devices || [];
    renderAuditKpiTable(slot, [kpiCard("Total Read / Write", `${sm.totalReadMiBps ?? 0} / ${sm.totalWriteMiBps ?? 0} MiB/s`, `${sm.devicesCount ?? 0} block devices`), kpiCard("Peak Device", `${sm.peakDeviceMiBps ?? 0} MiB/s`, "5m sustained throughput")], ["Device", "Read MiB/s", "Write MiB/s", "Total MiB/s"], rows, (d) => [
      cellMono(d.device, true),
      cellMono(String(d.readMiBps)),
      cellMono(String(d.writeMiBps)),
      cellMono(String(d.totalMiBps), true),
    ], "No physical disk throughput telemetry reported.");
  });
}

function openPodInitContainerStatusModal() {
  openLiveAuditModal("Pod InitContainers Completion & Native Sidecar Status", "Inspecting initContainerStatuses across all running pods…", "/v1/live/workloads/pod-init-container-status", "pod-init-container-status", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.initContainers || [];
    renderAuditKpiTable(slot, [kpiCard("InitContainers / Sidecars", `${sm.initContainersTotal ?? 0} · ${sm.nativeSidecarRunningCount ?? 0} sidecars`, "Active running pods"), kpiCard("Restarted InitContainers", String(sm.restartedInitCount ?? 0), sm.restartedInitCount ? "Check slow/flaky init loops" : "Zero init restarts")], ["Namespace", "Pod", "InitContainer", "State", "Restarts"], rows, (i) => [
      cellMono(i.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: i.pod }),
      cellMono(i.initContainer),
      cellPill(i.state),
      el("span", { class: `pill ${i.restarts > 0 ? "pill-warn" : "pill-ok"}`, text: String(i.restarts) }),
    ], "No initContainers found on running pods.");
  });
}

function openPodHostpathMountGapsModal() {
  openLiveAuditModal("CIS 5.2 HostPath Volume Mounts Punch-List", "Scanning running pods for hostPath mounts, readOnly status & app scope…", "/v1/live/security/pod-hostpath-mount-gaps", "pod-hostpath-mount-gaps", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.mounts || [];
    renderAuditKpiTable(slot, [kpiCard("HostPath Mounts / RW", `${sm.hostPathMountsTotal ?? 0} · ${sm.writableCount ?? 0} writable`, "Across running pods"), kpiCard("App NS HostPaths", String(sm.appNamespaceMounts ?? 0), sm.zeroAppHostPaths ? "Zero app hostPath mounts" : "Remediate app hostPath!")], ["Namespace", "Pod", "Host Path", "Access", "Scope"], rows, (m) => [
      cellMono(m.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: m.pod }),
      el("span", { class: "mono", style: "font-size:11px", text: m.hostPath }),
      el("span", { class: `pill ${m.readOnly ? "pill-ok" : "pill-warn"}`, text: m.readOnly ? "RO" : "RW" }),
      el("span", { class: `pill ${m.scope === "application" ? "pill-err" : "pill-info"}`, text: m.scope }),
    ], "Zero hostPath volume mounts detected!", "ok");
  });
}

function openPvcPendingOrLostGuardModal() {
  openLiveAuditModal("PVC Pending / Lost Instant Storage Availability Watchdog", "Checking every PersistentVolumeClaim phase across all namespaces…", "/v1/live/storage/pvc-pending-or-lost-guard", "pvc-pending-or-lost-guard", (slot, res) => {
    const sm = res.summary || {};
    const rows = res.pvcs || [];
    renderAuditKpiTable(slot, [kpiCard("Bound / Total PVCs", `${sm.boundCount ?? 0} / ${sm.pvcsTotal ?? 0}`, sm.allBound ? "100% PVCs Bound" : "Non-Bound PVCs detected!"), kpiCard("Pending / Lost", `${sm.pendingCount ?? 0} Pend · ${sm.lostCount ?? 0} Lost`, "Storage availability guard")], ["Namespace", "PVC", "Phase", "StorageClass", "Capacity"], rows, (p) => [
      cellMono(p.namespace, true),
      el("span", { class: "mono", style: "font-size:11px", text: p.pvc }),
      el("span", { class: `pill ${p.phase === "Bound" ? "pill-ok" : "pill-err"}`, text: p.phase }),
      cellMono(p.storageClass),
      cellMono(p.capacity),
    ], "No PVCs found.");
  });
}

