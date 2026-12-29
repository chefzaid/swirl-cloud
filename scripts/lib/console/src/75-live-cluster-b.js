async function renderLiveTabCves(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabDatastores(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabPipelines(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabArgocd(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabDbAccess(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabBackups(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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

async function renderLiveTabNodes(slot, ctx) {
  const { summary, workloads, argo, backups, c } = ctx;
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
}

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

    const liveTabCtx = { summary, workloads, argo, backups, c };
    const tabRenderers = {
      apps360: renderLiveTabApps360,
      workloads: renderLiveTabWorkloads,
      cronjobs: renderLiveTabCronjobs,
      routing: renderLiveTabRouting,
      alerts: renderLiveTabAlerts,
      cves: renderLiveTabCves,
      datastores: renderLiveTabDatastores,
      pipelines: renderLiveTabPipelines,
      argocd: renderLiveTabArgocd,
      "db-access": renderLiveTabDbAccess,
      backups: renderLiveTabBackups,
      nodes: renderLiveTabNodes,
    };
    const renderTab = tabRenderers[state.liveTab] || renderLiveTabNodes;
    await renderTab(slot, liveTabCtx);
  } catch (err) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(err));
  }
}

