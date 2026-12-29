/* ---------- Live Cluster Operations Studio (Real K3s / Argo CD / Longhorn Mutations) ---------- */
function openLivePodLogsModal(pod) {
  const contSel = el("select", { style: "max-width:200px" },
    ...(pod.containers && pod.containers.length ? pod.containers : [""]).map((c) => el("option", { value: c, text: c || "(default)" })),
  );
  const tailSel = el("select", { style: "max-width:130px" },
    ...[100, 200, 500, 1000].map((n) => {
      const o = el("option", { value: String(n), text: `Last ${n} lines` });
      if (n === 200) o.selected = true;
      return o;
    }),
  );
  const filterIn = el("input", { type: "search", placeholder: "Filter log lines…", style: "max-width:200px" });
  const prevCb = el("input", { type: "checkbox", checked: false });
  const pre = el("pre", { class: "code-box", style: "max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word", text: t("loading") });
  let rawLogs = "";

  function paintFiltered() {
    const q = filterIn.value.trim().toLowerCase();
    if (!q) {
      pre.textContent = rawLogs || "(no log output)";
      return;
    }
    const matched = rawLogs.split("\n").filter((l) => l.toLowerCase().includes(q));
    pre.textContent = matched.length ? matched.join("\n") : `(0 lines matched "${filterIn.value.trim()}")`;
  }

  let autoTimer = null;
  const autoBtn = el("button", { class: "btn btn-sm", type: "button", text: "Auto-Tail (3s): OFF" });

  async function fetchLogs(silent = false) {
    if (!silent) pre.textContent = t("loading");
    try {
      const qs = new URLSearchParams({ tail: tailSel.value });
      if (contSel.value) qs.set("container", contSel.value);
      if (prevCb.checked) qs.set("previous", "true");
      const r = await apiGet(`/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/logs?${qs.toString()}`);
      rawLogs = r.logs || "";
      paintFiltered();
      if (silent) pre.scrollTop = pre.scrollHeight;
    } catch (e) {
      if (!silent) pre.textContent = `Error loading live logs: ${e.message}`;
    }
  }

  function stopAutoTail() {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
      autoBtn.textContent = "Auto-Tail (3s): OFF";
      autoBtn.className = "btn btn-sm";
    }
  }

  autoBtn.onclick = () => {
    if (autoTimer) {
      stopAutoTail();
    } else {
      autoBtn.textContent = "Auto-Tail (3s): ON";
      autoBtn.className = "btn btn-sm btn-primary";
      fetchLogs(true);
      autoTimer = setInterval(() => fetchLogs(true), 3000);
    }
  };

  contSel.addEventListener("change", () => fetchLogs(false));
  tailSel.addEventListener("change", () => fetchLogs(false));
  prevCb.addEventListener("change", () => { if (prevCb.checked) stopAutoTail(); fetchLogs(false); });
  filterIn.addEventListener("input", paintFiltered);

  openModal(`Live Pod Logs — ${pod.namespace}/${pod.name}`, el("div", null,
    el("div", { class: "page-actions", style: "margin-bottom:10px;flex-wrap:wrap" },
      contSel,
      tailSel,
      filterIn,
      el("label", { style: "display:flex;align-items:center;gap:5px;font-size:12px" }, prevCb, "Previous (--previous)"),
      el("button", { class: "btn btn-sm", type: "button", text: "Errors", onclick: () => { filterIn.value = "error"; paintFiltered(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "Warn", onclick: () => { filterIn.value = "warn"; paintFiltered(); } }),
      el("button", { class: "btn btn-sm", type: "button", text: "All", onclick: () => { filterIn.value = ""; paintFiltered(); } }),
      autoBtn,
      el("button", { class: "btn btn-sm", type: "button", text: "Refresh", onclick: () => fetchLogs(false) }),
    ),
    pre,
  ), [
    el("button", { class: "btn btn-sm", type: "button", text: "Copy Logs", onclick: () => copyText(rawLogs, `${pod.name} logs`) }),
    el("button", { class: "btn btn-sm", type: "button", text: "Download .log", onclick: () => downloadFile(`${pod.namespace}-${pod.name}.log`, rawLogs, "text/plain") }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ], stopAutoTail);
  fetchLogs(false);
}

function openLivePodDetailModal(pod) {
  const bodySlot = el("div", { text: t("loading") });
  openModal(`Pod Inspector — ${pod.namespace}/${pod.name}`, bodySlot, [
    el("button", { class: "btn btn-sm", type: "button", text: "Live Logs", onclick: () => { closeModal(); openLivePodLogsModal(pod); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  apiGet(`/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/detail`).then((d) => {
    bodySlot.textContent = "";
    const fmtRes = (o) => Object.entries(o || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "—";
    bodySlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Phase / QoS", d.phase || "—", d.qosClass || "—"),
      kpiCard("Node / Pod IP", d.nodeName || "—", d.podIP || "—"),
      kpiCard("ServiceAccount", d.serviceAccount || "default", formatDate(d.createdAt)),
      kpiCard("Containers", String((d.containers || []).length), `${(d.volumes || []).length} volumes · ${(d.events || []).length} events`),
    ));
    const metricsGrid = el("div", { class: "grid-3", style: "margin-bottom:12px" }, el("div", { class: "card-sub", text: "Loading live pod CPU, memory & network telemetry…" }));
    const winBar = el("div", { style: "display:flex;gap:4px" });
    let podWin = "1h";
    async function loadPodMetrics(win) {
      podWin = win;
      for (const b of winBar.querySelectorAll("button")) {
        b.className = b.dataset.win === win ? "btn btn-sm btn-primary" : "btn btn-sm";
      }
      try {
        const pm = await apiGet(`/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/metrics?window=${encodeURIComponent(win)}`);
        metricsGrid.textContent = "";
        if (!pm.available || !(pm.series || []).length) {
          metricsGrid.appendChild(el("div", { class: "card-sub", text: "Live pod Prometheus metrics not available." }));
          return;
        }
        for (const s of pm.series) metricsGrid.appendChild(renderTrendChartCard(s));
      } catch (e) {
        metricsGrid.textContent = "";
        metricsGrid.appendChild(el("div", { class: "card-sub", text: e.message }));
      }
    }
    for (const w of ["1h", "6h", "24h"]) {
      const btn = el("button", { class: w === podWin ? "btn btn-sm btn-primary" : "btn btn-sm", type: "button", text: w, onclick: () => loadPodMetrics(w) });
      btn.dataset.win = w;
      winBar.appendChild(btn);
    }
    bodySlot.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin:8px 0 6px" },
      el("h4", { style: "margin:0", text: "Live Resource Telemetry (Prometheus)" }),
      winBar,
    ));
    bodySlot.appendChild(metricsGrid);
    loadPodMetrics("1h");
    bodySlot.appendChild(el("h4", { style: "margin:8px 0 6px", text: "Containers & Hardening Posture" }));
    bodySlot.appendChild(buildTable(["Container", "State / Last State", "Requests / Limits", "Security"], (d.containers || []).map((c) => [
      el("div", null, el("strong", { text: c.name }), el("div", { class: "mono card-sub", text: c.image.split("@")[0].split("/").slice(-2).join("/") })),
      el("div", null, el("div", { text: c.state }), c.lastState ? el("div", { class: "card-sub", text: `Last: ${c.lastState}` }) : null),
      el("div", { class: "mono" }, el("div", { text: `req: ${fmtRes(c.requests)}` }), el("div", { text: `lim: ${fmtRes(c.limits)}` })),
      el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" },
        el("span", { class: `pill ${c.runAsNonRoot ? "pill-ok" : "pill-warn"}`, text: c.runAsNonRoot ? "NonRoot" : "Root?" }),
        el("span", { class: `pill ${c.readOnlyRootFilesystem ? "pill-ok" : "pill-muted"}`, text: c.readOnlyRootFilesystem ? "RO-FS" : "RW-FS" }),
        c.allowPrivilegeEscalation === false ? cellPill("NoPrivEsc", "ok") : null,
      ),
    ])));
    if ((d.volumes || []).length) {
      bodySlot.appendChild(el("h4", { style: "margin:12px 0 6px", text: "Volumes (Metadata Only)" }));
      bodySlot.appendChild(buildTable(["Name", "Type", "Reference"], d.volumes.map((v) => [cellMono(v.name), v.kind, cellMono(v.ref || "—")])));
    }
    bodySlot.appendChild(el("h4", { style: "margin:12px 0 6px", text: `Pod Events (${(d.events || []).length})` }));
    bodySlot.appendChild((d.events || []).length
      ? buildTable(["Type", "Reason", "Count", "Message"], d.events.map((ev) => [
          el("span", { class: `pill ${ev.type === "Warning" ? "pill-warn" : "pill-info"}`, text: ev.type }),
          ev.reason, String(ev.count), ev.message,
        ]))
      : el("div", { class: "card-sub", text: "No recent Kubernetes events for this pod." }));
  }).catch((e) => { bodySlot.textContent = ""; bodySlot.appendChild(renderActionableError(e)); });
}

async function renderLiveIam(container) {
  const isLiveKc = Boolean(state.me && state.me.live_keycloak);
  const searchIn = el("input", { type: "search", placeholder: "Search username, email, or name…", style: "max-width:260px" });
  const slot = el("div", { text: t("loading") });
  let cachedGroups = [];

  function openInviteModal() {
    const uIn = el("input", { type: "text", placeholder: "e.g. jane.doe" });
    const eIn = el("input", { type: "email", placeholder: "jane.doe@example.eu" });
    const fnIn = el("input", { type: "text", placeholder: "Jane" });
    const lnIn = el("input", { type: "text", placeholder: "Doe" });
    const totpCb = el("input", { type: "checkbox", checked: "checked" });
    const mailCb = el("input", { type: "checkbox", checked: "checked" });
    const gChecks = cachedGroups.map((g) => {
      const cb = el("input", { type: "checkbox", value: g.id });
      return { cb, row: el("label", { class: "check-row" }, cb, el("span", { text: `${g.name} (${g.memberCount})` })) };
    });
    const mErr = el("div");
    openModal("Invite User to Live Keycloak Realm", el("div", null,
      mErr,
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "Username" }), uIn),
        el("div", { class: "field" }, el("label", { text: "Email" }), eIn),
      ),
      el("div", { class: "form-row" },
        el("div", { class: "field" }, el("label", { text: "First Name" }), fnIn),
        el("div", { class: "field" }, el("label", { text: "Last Name" }), lnIn),
      ),
      el("label", { class: "check-row", style: "margin:8px 0" }, totpCb, el("span", { text: "Require MFA (TOTP Authenticator) on first login" })),
      el("label", { class: "check-row", style: "margin-bottom:10px" }, mailCb, el("span", { text: "Send Keycloak invite & password setup email" })),
      gChecks.length ? el("div", { class: "field" }, el("label", { text: "Assign Realm Groups" }), el("div", { style: "max-height:140px;overflow:auto;padding:6px;border:1px solid var(--border);border-radius:8px" }, ...gChecks.map((x) => x.row))) : null,
    ), [
      el("button", { class: "btn", type: "button", text: t("cancel"), onclick: closeModal }),
      el("button", {
        class: "btn btn-primary",
        type: "button",
        text: "Create & Invite User",
        onclick: async () => {
          mErr.textContent = "";
          try {
            const gIds = gChecks.filter((x) => x.cb.checked).map((x) => x.cb.value);
            const res = await apiRequest("POST", "/v1/live/iam/users", {
              username: uIn.value.trim(),
              email: eIn.value.trim(),
              firstName: fnIn.value.trim(),
              lastName: lnIn.value.trim(),
              groupIds: gIds,
              requireTotp: totpCb.checked,
              sendEmail: mailCb.checked,
            });
            closeModal();
            toast(res.emailSent ? `Invited ${res.username} (email sent)` : `Created ${res.username} (${res.emailNote || "required actions set"})`, "ok");
            loadIam();
          } catch (err) { mErr.appendChild(renderActionableError(err)); }
        },
      }),
    ]);
  }

  function openGroupEditor(user) {
    const memberIds = new Set((user.groups || []).map((g) => g.id));
    const listWrap = el("div");
    cachedGroups.forEach((g) => {
      const isMem = memberIds.has(g.id);
      const btn = el("button", {
        class: isMem ? "btn btn-sm btn-danger" : "btn btn-sm btn-primary",
        type: "button",
        text: isMem ? "Remove" : "Add",
        onclick: async () => {
          try {
            if (isMem) {
              await apiRequest("DELETE", `/v1/live/iam/users/${encodeURIComponent(user.id)}/groups/${encodeURIComponent(g.id)}`);
              toast(`Removed ${user.username} from ${g.name}`, "warn");
            } else {
              await apiRequest("PUT", `/v1/live/iam/users/${encodeURIComponent(user.id)}/groups/${encodeURIComponent(g.id)}`, {});
              toast(`Added ${user.username} to ${g.name}`, "ok");
            }
            closeModal();
            loadIam();
          } catch (err) { toast(err.message, "err"); }
        },
      });
      listWrap.appendChild(el("div", { class: "toolbar", style: "padding:6px 0;border-bottom:1px solid var(--border)" },
        el("div", null, el("strong", { text: g.name }), el("span", { class: "card-sub", style: "margin-left:8px", text: g.path })),
        btn,
      ));
    });
    openModal(`Manage Groups — ${user.username}`, listWrap, [
      el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
    ]);
  }

  container.appendChild(pageHeader(t("navLiveIam"), t("liveIamDesc"), "overview", [
    isLiveKc ? el("button", { class: "btn btn-sm btn-primary", type: "button", text: "+ Invite User", onclick: openInviteModal }) : null,
    el("button", { class: "btn btn-sm", type: "button", text: t("refresh"), onclick: () => loadIam() }),
  ].filter(Boolean)));

  if (!isLiveKc) {
    container.appendChild(el("div", { class: "card" },
      el("div", { class: "callout info", text: "Live Keycloak IAM service account (cloud-control-plane-iam) is not configured in this environment. Provision secret/infra/cloud-control-plane-iam in Vault and run keycloak-sso-reconcile to activate live user, group, and MFA management." }),
    ));
    return;
  }

  container.appendChild(slot);

  async function loadIam() {
    slot.textContent = t("loading");
    try {
      const q = searchIn.value.trim();
      const [uRes, gRes, oidcRes] = await Promise.all([
        apiGet(`/v1/live/iam/users${q ? `?search=${encodeURIComponent(q)}` : ""}`),
        apiGet("/v1/live/iam/groups"),
        apiGet("/v1/live/iam/oidc-status").catch(() => ({ available: false, keys: [] })),
      ]);
      const users = uRes.users || [];
      cachedGroups = gRes.groups || [];
      const enabledCount = users.filter((u) => u.enabled).length;
      const totpCount = users.filter((u) => u.totp).length;
      const mfaPct = users.length ? Math.round((totpCount / users.length) * 100) : 100;
      const privNoMfa = users.filter((u) => u.enabled && !u.totp && (u.groups || []).some((g) => /admin|ops|owner/i.test(g.name || "")));

      slot.textContent = "";
      slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:14px" },
        kpiCard("Realm", uRes.realm || "—", "Keycloak OIDC"),
        kpiCard("Users", String(users.length), `${enabledCount} enabled`),
        kpiCard("MFA / TOTP Coverage", `${totpCount}/${users.length} (${mfaPct}%)`, privNoMfa.length ? `${privNoMfa.length} privileged lacking TOTP` : "All privileged accounts protected"),
        kpiCard("Groups", String(cachedGroups.length), "Service & role access"),
      ));

      if (privNoMfa.length) {
        slot.appendChild(el("div", { class: "callout warn", style: "margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap" },
          el("span", { text: `IAM Access Review Alert: ${privNoMfa.length} enabled privileged user(s) lack TOTP MFA (${privNoMfa.map((u) => u.username).join(", ")}).` }),
          el("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Enforce TOTP on Flagged",
            onclick: async () => {
              try {
                for (const pu of privNoMfa) {
                  await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(pu.id)}/actions`, { actions: ["CONFIGURE_TOTP"] });
                }
                toast(`Set CONFIGURE_TOTP required action on ${privNoMfa.length} account(s)`, "ok");
                loadIam();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ));
      }

      const grpFilter = el("select", { style: "max-width:170px" },
        el("option", { value: "", text: "All groups" }),
        ...cachedGroups.map((g) => el("option", { value: g.name, text: `${g.name} (${g.memberCount})` })),
      );
      const mfaFilter = el("select", { style: "max-width:150px" },
        el("option", { value: "", text: "All MFA states" }),
        el("option", { value: "totp", text: "TOTP Active" }),
        el("option", { value: "none", text: "Missing TOTP" }),
      );
      const usersTableSlot = el("div");
      function renderUsersTable() {
        const gf = grpFilter.value;
        const mf = mfaFilter.value;
        const filtered = users.filter((u) => {
          if (gf && !(u.groups || []).some((g) => g.name === gf)) return false;
          if (mf === "totp" && !u.totp) return false;
          if (mf === "none" && u.totp) return false;
          return true;
        });
        usersTableSlot.textContent = "";
        usersTableSlot.appendChild(filtered.length ? buildTable(
          ["User", "Name", "Status", "MFA / Actions", "Groups", "Operations"],
          filtered.map((u) => [
            el("div", null, el("strong", { text: u.username }), el("div", { class: "card-sub", text: u.email || "—" })),
            `${u.firstName || ""} ${u.lastName || ""}`.trim() || "—",
            el("span", { class: `pill ${u.enabled ? "pill-ok" : "pill-err"}`, text: u.enabled ? "Enabled" : "Disabled" }),
            el("div", null,
              el("span", { class: `pill ${u.totp ? "pill-ok" : "pill-warn"}`, text: u.totp ? "TOTP Active" : "No TOTP" }),
              (u.requiredActions || []).length ? el("div", { class: "card-sub", text: `Pending: ${u.requiredActions.join(", ")}` }) : null,
            ),
            el("div", { style: "display:flex;flex-wrap:wrap;gap:4px" },
              ...(u.groups || []).map((g) => cellPill(g.name)),
              !(u.groups || []).length ? el("span", { class: "card-sub", text: "none" }) : null,
            ),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Groups", onclick: () => openGroupEditor(u) }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Sessions",
                onclick: async () => {
                  const sSlot = el("div", { text: t("loading") });
                  openModal(`Active SSO Sessions — ${u.username}`, sSlot, [
                    el("button", {
                      class: "btn btn-sm btn-danger",
                      type: "button",
                      text: "Force Sign-Out All Sessions",
                      onclick: async () => {
                        try {
                          await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/logout`, {});
                          closeModal();
                          toast(`Revoked all active SSO sessions for ${u.username}`, "warn");
                        } catch (e) { toast(e.message, "err"); }
                      },
                    }),
                    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                  ]);
                  try {
                    const sr = await apiGet(`/v1/live/iam/users/${encodeURIComponent(u.id)}/sessions`);
                    const slist = sr.sessions || [];
                    sSlot.textContent = "";
                    sSlot.appendChild(slist.length ? buildTable(["IP Address", "Clients", "Started", "Last Access"], slist.map((s) => [
                      cellMono(s.ipAddress || "—"),
                      (s.clients || []).join(", ") || "—",
                      s.startTimestamp ? formatDate(new Date(s.startTimestamp * 1000).toISOString()) : "—",
                      s.lastAccessTimestamp ? formatDate(new Date(s.lastAccessTimestamp * 1000).toISOString()) : "—",
                    ])) : el("div", { class: "callout info", text: `No active SSO sessions currently open for ${u.username}.` }));
                  } catch (e) { sSlot.textContent = ""; sSlot.appendChild(renderActionableError(e)); }
                },
              }),
              el("button", {
                class: "btn btn-sm",
                type: "button",
                text: "Reset PW/MFA",
                onclick: async () => {
                  try {
                    const r = await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/actions`, { actions: ["UPDATE_PASSWORD", "CONFIGURE_TOTP"] });
                    toast(r.emailSent ? `Sent reset email to ${u.username}` : `Set required actions for ${u.username}`, "ok");
                    loadIam();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              el("button", {
                class: `btn btn-sm ${u.enabled ? "btn-danger" : "btn-primary"}`,
                type: "button",
                text: u.enabled ? "Disable" : "Enable",
                onclick: async () => {
                  try {
                    await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(u.id)}/enabled`, { enabled: !u.enabled });
                    toast(`${u.enabled ? "Disabled" : "Enabled"} ${u.username}`, u.enabled ? "warn" : "ok");
                    loadIam();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
            ),
          ]),
        ) : el("div", { class: "card-sub", text: "No matching Keycloak users found." }));
      }
      grpFilter.addEventListener("change", renderUsersTable);
      mfaFilter.addEventListener("change", renderUsersTable);
      renderUsersTable();

      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Keycloak Users (${users.length})` }),
            el("div", { class: "card-sub", text: "Least-privilege client cloud-control-plane-iam (manage-users, view-users, query-groups only)." }),
          ),
          el("div", { class: "check-row", style: "flex-wrap:wrap" },
            grpFilter,
            mfaFilter,
            searchIn,
            el("button", { class: "btn btn-sm", type: "button", text: "Search", onclick: loadIam }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "IAM Security Audit",
              onclick: async () => {
                const aSlot = el("div", { class: "card-sub", text: "Auditing live Keycloak realm MFA, privileged admins, email verification, and OIDC posture…" });
                openModal("Live Keycloak IAM Security Posture Audit", aSlot, [
                  el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
                ]);
                try {
                  const res = await apiGet("/v1/live/iam/security-audit");
                  aSlot.textContent = "";
                  if (!res || !res.available) {
                    aSlot.appendChild(el("div", { class: "callout warn", text: (res && res.reason) || "IAM security audit unavailable." }));
                    return;
                  }
                  const sm = res.summary || {};
                  const findings = res.findings || [];
                  aSlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
                    kpiCard("IAM Security Score", `${res.score ?? 0} / 100`, `${sm.findingsCount || 0} finding(s)`),
                    kpiCard("MFA Coverage", `${sm.mfaCoveragePct ?? 0}%`, `${sm.enabledUsers || 0} enabled users`),
                    kpiCard("Privileged Admins", String(sm.privilegedAdmins || 0), `${sm.privilegedAdminsWithoutMfa || 0} without TOTP`),
                  ));
                  if (findings.length) {
                    aSlot.appendChild(el("div", { style: "margin-bottom:8px;display:flex;justify-content:flex-end" },
                      el("button", {
                        class: "btn btn-sm",
                        type: "button",
                        text: "Export CSV",
                        onclick: () => downloadCsv("swirl-iam-security-audit.csv", ["Severity", "Control", "Detail", "Remediation"], findings.map((f) => [f.severity, f.control, f.detail, f.remediation])),
                      }),
                    ));
                    aSlot.appendChild(buildTable(["Severity", "Control", "Finding", "Remediation"], findings.map((f) => [
                      el("span", { class: `pill ${f.severity === "critical" ? "pill-err" : (f.severity === "warning" ? "pill-warn" : "pill-info")}`, text: f.severity }),
                      el("strong", { class: "mono", style: "font-size:12px", text: f.control }),
                      f.detail,
                      el("span", { style: "font-size:12px;color:var(--muted)", text: f.remediation }),
                    ])));
                  } else {
                    aSlot.appendChild(el("div", { class: "callout ok", text: "100/100 — All enabled accounts and privileged admins enforce TOTP MFA, verified emails, and clean offboarding." }));
                  }
                } catch (e) {
                  aSlot.textContent = "";
                  aSlot.appendChild(renderActionableError(e));
                }
              },
            }),
            el("button", {
              class: "btn btn-sm",
              type: "button",
              text: "Export CSV",
              onclick: () => downloadCsv(
                "swirl-live-iam-users.csv",
                ["Username", "Email", "Name", "Enabled", "TOTP", "RequiredActions", "Groups"],
                users.map((u) => [
                  u.username, u.email || "", `${u.firstName || ""} ${u.lastName || ""}`.trim(),
                  u.enabled ? "yes" : "no", u.totp ? "yes" : "no",
                  (u.requiredActions || []).join(";"), (u.groups || []).map((g) => g.name).join(";"),
                ]),
              ),
            }),
          ),
        ),
        usersTableSlot,
      ));

      const sessCard = el("div", { class: "card", style: "margin-bottom:14px;display:none" });
      slot.appendChild(sessCard);
      apiGet("/v1/live/iam/sessions/summary").then((ss) => {
        if (!ss || !ss.available) return;
        const sm = ss.summary || {};
        const list = ss.sessions || [];
        sessCard.style.display = "";
        sessCard.appendChild(el("div", { class: "card-header" },
          el("div", null,
            el("h3", { class: "card-title", text: `Live Active Keycloak SSO Sessions (${sm.activeSessionsTotal || 0} sessions · ${sm.usersOnline || 0} users online)` }),
            el("div", { class: "card-sub", text: `${sm.uniqueIps || 0} unique source IP(s) across realm OIDC clients — click Revoke to terminate all sessions for a user immediately.` }),
          ),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            text: "Export CSV",
            onclick: () => downloadCsv("swirl-live-sso-sessions.csv", ["Username", "Email", "IPAddress", "Clients", "Started", "LastAccess"], list.map((s) => [s.username, s.email, s.ipAddress, (s.clients || []).join(";"), s.startTimestamp || "", s.lastAccessTimestamp || ""])),
          }),
        ));
        sessCard.appendChild(list.length ? buildTable(["User", "Source IP", "OIDC Clients", "Last Access", "Action"], list.slice(0, 30).map((s) => [
          el("div", null, el("strong", { text: s.username }), el("div", { class: "card-sub", text: s.email || "—" })),
          cellMono(s.ipAddress || "—"),
          (s.clients || []).join(", ") || "—",
          s.lastAccessTimestamp ? formatDate(new Date(s.lastAccessTimestamp * 1000).toISOString()) : "—",
          el("button", {
            class: "btn btn-sm btn-danger",
            type: "button",
            text: "Revoke All",
            onclick: async () => {
              try {
                await apiRequest("POST", `/v1/live/iam/users/${encodeURIComponent(s.userId)}/logout`, {});
                toast(`Revoked active SSO sessions for ${s.username}`, "warn");
                loadIam();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ])) : el("div", { class: "card-sub", text: "No active Keycloak SSO sessions open right now." }));
      }).catch(() => {});

      slot.appendChild(el("div", { class: "card", style: "margin-bottom:14px" },
        el("div", { class: "card-header" },
          el("h3", { class: "card-title", text: `Realm Groups & Service Access (${cachedGroups.length})` }),
          cellPill("LIVE KEYCLOAK", "ok"),
        ),
        cachedGroups.length ? buildTable(
          ["Group", "Path", "Members"],
          cachedGroups.map((g) => [el("strong", { text: g.name }), cellMono(g.path), String(g.memberCount)]),
        ) : el("div", { class: "card-sub", text: "No groups found in realm." }),
      ));

      if (oidcRes && oidcRes.available) {
        const jwks = oidcRes.keys || [];
        slot.appendChild(el("div", { class: "card" },
          el("div", { class: "card-header" },
            el("div", null,
              el("h3", { class: "card-title", text: `OIDC Discovery & Active JWKS Keys (${jwks.length})` }),
              el("div", { class: "card-sub mono", text: oidcRes.issuer || `Realm: ${oidcRes.realm}` }),
            ),
            el("span", { class: "pill pill-info", text: `${oidcRes.signingKeyCount || 0} signing key(s)` }),
          ),
          jwks.length ? buildTable(["Key ID (kid)", "Use", "Algorithm", "Key Type"], jwks.map((k) => [
            cellMono(k.kid),
            el("span", { class: `pill ${k.use === "sig" ? "pill-ok" : "pill-muted"}`, text: k.use || "—" }),
            cellMono(k.alg || "—", true),
            k.kty || "—",
          ])) : el("div", { class: "card-sub", text: "No public JWKS keys returned." }),
        ));
      }
    } catch (err) { slot.textContent = ""; slot.appendChild(renderActionableError(err)); }
  }
  loadIam();
}

function openLivePodExecModal(pod) {
  const isProd = pod.namespace === "apps" || pod.namespace === "corp";
  const containers = pod.containers && pod.containers.length ? pod.containers : [""];
  const cSel = el("select", { style: "max-width:180px" }, ...containers.map((c) => el("option", { value: c, text: c || "default" })));
  const cmdIn = el("input", { type: "text", value: "id && uname -a", placeholder: "Diagnostic shell command (<=15s)" });
  const jitIn = el("input", { type: "text", placeholder: "Required for prod (apps/corp): JIT Grant ID from Dev Studio" });
  const outPre = el("pre", { class: "code-box", style: "max-height:360px;overflow:auto", text: "Enter a diagnostic command and click Run Audited Command." });
  const metaSlot = el("div", { class: "card-sub", style: "margin-bottom:8px", text: isProd ? "Production pod: requires an active dual-person JIT break-glass grant (Dev Studio -> Audited Pod Shell / JIT)." : "Non-production pod: every command & output SHA-256 is logged in audit_events." });
  const runBtn = el("button", {
    class: "btn btn-sm btn-primary",
    type: "button",
    text: "Run Audited Command",
    onclick: async () => {
      outPre.textContent = "Executing inside container via K8s v5 WebSocket…";
      try {
        const res = await apiRequest("POST", `/v1/live/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}/exec`, {
          container: cSel.value || null,
          command: cmdIn.value.trim(),
          jit_grant_id: jitIn.value.trim() || null,
        });
        metaSlot.textContent = `Exit code: ${res.exitCode} · Output SHA-256: ${res.outputSha256} · Audited at ${formatDate(res.executedAt)}`;
        outPre.textContent = [res.stdout, res.stderr ? `\n--- STDERR ---\n${res.stderr}` : ""].join("").trim() || "(no output)";
        toast(`Executed audited command (exit ${res.exitCode})`, res.exitCode === 0 ? "ok" : "warn");
      } catch (e) {
        outPre.textContent = `Error: ${e.message}`;
        toast(e.message, "err");
      }
    },
  });
  const execPresets = [
    ["Identity & Kernel", "id && uname -a"],
    ["Processes", "ps aux 2>/dev/null || ps -ef"],
    ["Disk Usage", "df -h"],
    ["DNS Config", "cat /etc/resolv.conf"],
    ["Env Keys Only", "env | cut -d= -f1 | sort"],
    ["Open Ports", "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || cat /proc/net/tcp"],
  ];
  const presetBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" },
    ...execPresets.map(([lbl, cmd]) => el("button", {
      class: "filter-pill",
      type: "button",
      text: lbl,
      onclick: () => { cmdIn.value = cmd; cmdIn.focus(); },
    })),
  );
  openModal(`Audited Container Exec — ${pod.namespace}/${pod.name}`, el("div", null,
    metaSlot,
    presetBar,
    el("div", { class: "form-row" },
      el("div", { class: "field" }, el("label", { text: "Container" }), cSel),
      el("div", { class: "field" }, el("label", { text: "Shell Command" }), cmdIn),
    ),
    isProd ? el("div", { class: "field", style: "margin-bottom:10px" }, el("label", { text: "Prod JIT Grant ID (Dual-Person Approved)" }), jitIn) : null,
    outPre,
  ), [
    runBtn,
    el("button", { class: "btn btn-sm", type: "button", text: "Copy Output", onclick: () => copyText(outPre.textContent || "") }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
}

function openLiveRolloutWatchModal(namespace, deployment) {
  const bodySlot = el("div", { class: "card-sub", text: `Inspecting rollout status for ${namespace}/${deployment}…` });
  let pollTimer = null;
  function stopPoll() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }
  async function refreshRollout() {
    try {
      const r = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/rollout`);
      bodySlot.textContent = "";
      const stCls = r.state === "complete" ? "pill-ok" : (r.state === "degraded" ? "pill-err" : (r.state === "scaled-to-zero" ? "pill-muted" : "pill-info"));
      const pct = r.replicas > 0 ? Math.min(100, Math.round((r.readyReplicas / r.replicas) * 100)) : 100;
      bodySlot.appendChild(el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px" },
        el("span", { class: `pill ${stCls}`, text: `Rollout: ${(r.state || "unknown").toUpperCase()}` }),
        el("span", { class: "mono card-sub", text: `Gen ${r.observedGeneration}/${r.generation} · Checked ${formatDate(r.checkedAt)}` }),
      ));
      bodySlot.appendChild(el("div", { style: "height:8px;border-radius:4px;background:var(--border);overflow:hidden;margin-bottom:12px" },
        el("div", { style: `height:100%;width:${pct}%;background:${r.state === "complete" ? "#16a34a" : (r.state === "degraded" ? "#ef4444" : "#e8650f")}` }),
      ));
      bodySlot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Desired / Updated", `${r.updatedReplicas} / ${r.replicas}`, "Updated replica template"),
        kpiCard("Ready / Available", `${r.readyReplicas} / ${r.availableReplicas}`, `${r.unavailableReplicas || 0} unavailable`),
        kpiCard("Backing Pods", String((r.pods || []).length), "Live pod instances"),
      ));
      if ((r.conditions || []).length) {
        bodySlot.appendChild(el("div", { style: "margin-bottom:12px" },
          buildTable(["Condition", "Status", "Reason", "Message"], r.conditions.map((c) => [
            el("strong", { text: c.type }),
            el("span", { class: `pill ${c.status === "True" ? "pill-ok" : "pill-warn"}`, text: c.status }),
            cellMono(c.reason || "—"),
            c.message || "—",
          ])),
        ));
      }
      if ((r.pods || []).length) {
        bodySlot.appendChild(buildTable(["Pod", "Phase", "Ready", "Restarts", "Actions"], r.pods.map((p) => {
          const pRef = { namespace, name: p.name, containers: [] };
          return [
            cellMono(p.name),
            el("span", { class: `pill ${p.phase === "Running" ? "pill-ok" : "pill-warn"}`, text: p.phase }),
            el("span", { class: `pill ${p.ready ? "pill-ok" : "pill-warn"}`, text: p.ready ? "Ready" : "NotReady" }),
            String(p.restarts || 0),
            el("div", { class: "page-actions" },
              el("button", { class: "btn btn-sm", type: "button", text: "Logs", onclick: () => { stopPoll(); openLivePodLogsModal(pRef); } }),
              el("button", { class: "btn btn-sm", type: "button", text: "Charts", onclick: () => { stopPoll(); openLivePodDetailModal(pRef); } }),
            ),
          ];
        })));
      }
      if (r.state === "complete" || r.state === "scaled-to-zero") stopPoll();
    } catch (e) {
      stopPoll();
      bodySlot.textContent = "";
      bodySlot.appendChild(renderActionableError(e));
    }
  }
  openModal(`Live Rollout Tracker — ${namespace}/${deployment}`, bodySlot, [
    el("button", { class: "btn btn-sm", type: "button", text: "Refresh Now", onclick: () => refreshRollout() }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Revision History",
      onclick: async () => {
        stopPoll();
        const hSlot = el("div", { class: "card-sub", text: `Loading ReplicaSet revision history for ${namespace}/${deployment}…` });
        openModal(`Deployment Revision History — ${namespace}/${deployment}`, hSlot, [
          el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
        ]);
        try {
          const hist = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/history`);
          const revs = hist.revisions || [];
          const canRollbackNonProd = (namespace === "apps-int" || namespace === "apps-uat");
          hSlot.textContent = "";
          hSlot.appendChild(revs.length ? buildTable(["Rev", "ReplicaSet", "State", "Images", "Created", "Action"], revs.map((r) => [
            el("strong", { class: "mono", text: `#${r.revision}` }),
            el("span", { class: "mono", style: "font-size:11px", text: r.replicaSet }),
            el("span", { class: `pill ${r.active ? "pill-ok" : "pill-muted"}`, text: r.active ? `Active (${r.readyReplicas}/${r.replicas})` : "Retired" }),
            el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: (r.images || []).join(" · ") }),
            formatDate(r.createdAt),
            (!r.active && canRollbackNonProd) ? el("button", {
              class: "btn btn-sm btn-danger",
              type: "button",
              text: "Roll Back Here",
              onclick: async () => {
                try {
                  await apiRequest("POST", `/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/rollback`, { revision: r.revision });
                  toast(`Rolled back ${namespace}/${deployment} to revision #${r.revision}`, "warn");
                  closeModal();
                  openLiveRolloutWatchModal(namespace, deployment);
                } catch (err) { toast(err.message, "err"); }
              },
            }) : (r.active ? cellPill("Current", "ok") : el("span", { class: "card-sub", text: "GitOps only" })),
          ])) : el("div", { class: "card-sub", text: "No ReplicaSet revisions found." }));
        } catch (e) {
          hSlot.textContent = "";
          hSlot.appendChild(el("div", { class: "callout err", text: e.message || "Failed to load revision history" }));
        }
      },
    }),
    el("button", {
      class: "btn btn-sm",
      type: "button",
      text: "Env Keys & Diff",
      onclick: () => {
        stopPoll();
        openLiveDeploymentEnvKeysModal(namespace, deployment);
      },
    }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ], stopPoll);
  refreshRollout();
  pollTimer = setInterval(refreshRollout, 2500);
}

function openLiveDeploymentEnvKeysModal(namespace, deployment) {
  const cmpSel = el("select", { style: "max-width:200px" },
    el("option", { value: "", text: "No cross-env comparison" }),
    ...["apps", "apps-uat", "apps-int", "corp", "infra"].filter((n) => n !== namespace).map((n) => el("option", { value: n, text: `Compare vs ${n}` })),
  );
  const holder = el("div", { class: "card-sub", text: `Inspecting zero-secret env keys for ${namespace}/${deployment}…` });
  async function loadKeys() {
    holder.textContent = "Inspecting environment key metadata (zero secret or literal values exposed)…";
    try {
      const qs = cmpSel.value ? `?compareNamespace=${encodeURIComponent(cmpSel.value)}` : "";
      const res = await apiGet(`/v1/live/workloads/${encodeURIComponent(namespace)}/${encodeURIComponent(deployment)}/env-keys${qs}`);
      const sm = res.summary || {};
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Total Env Keys", String(sm.totalKeys || 0), `${sm.containers || 0} container(s) · values redacted`),
        kpiCard("Secret Refs", String(sm.secretKeyRefs || 0), `envFrom blocks: ${sm.envFromCount || 0}`),
        kpiCard("ConfigMap Refs", String(sm.configMapKeyRefs || 0), `Literal keys: ${sm.literalKeys || 0}`),
      ));
      if (res.diff) {
        const df = res.diff;
        if (!df.found) {
          holder.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px", text: `Deployment "${deployment}" not found in ${df.compareNamespace} (${df.error || "missing"}).` }));
        } else if (df.inParity) {
          holder.appendChild(el("div", { class: "callout ok", style: "margin-bottom:12px", text: `100% Env Key Parity between ${namespace}/${deployment} and ${df.compareNamespace}/${deployment}!` }));
        } else {
          holder.appendChild(el("div", { class: "callout warn", style: "margin-bottom:12px" },
            el("strong", { text: `Env Key Drift vs ${df.compareNamespace}: ` }),
            el("span", { text: `Only in ${namespace}: ${(df.onlyInPrimary || []).length} · Only in ${df.compareNamespace}: ${(df.onlyInCompare || []).length} · Source changed: ${(df.sourceChanged || []).length}` }),
          ));
          const driftRows = [
            ...(df.onlyInPrimary || []).map((k) => [cellMono(k), el("span", { class: "pill pill-warn", text: `Only in ${namespace}` })]),
            ...(df.onlyInCompare || []).map((k) => [cellMono(k), el("span", { class: "pill pill-err", text: `Missing (only in ${df.compareNamespace})` })]),
            ...(df.sourceChanged || []).map((s) => [cellMono(s.key), el("span", { class: "pill pill-warn", text: `${s.primarySource} -> ${s.compareSource}` })]),
          ];
          if (driftRows.length) holder.appendChild(el("div", { style: "margin-bottom:12px" }, buildTable(["Container:Key", "Cross-Env Drift"], driftRows)));
        }
      }
      for (const c of (res.containers || [])) {
        holder.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:8px 0 4px", text: `${c.initContainer ? "initContainer" : "container"}: ${c.container} (${c.envCount} keys)` }));
        if ((c.envFrom || []).length) {
          holder.appendChild(el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px" },
            ...c.envFrom.map((ef) => el("span", { class: "pill pill-muted mono", text: `${ef.source}:${ef.refName}` })),
          ));
        }
        if ((c.keys || []).length) {
          holder.appendChild(buildTable(["Key Name", "Source", "Reference"], c.keys.map((k) => [
            el("strong", { class: "mono", style: "font-size:12px", text: k.name }),
            el("span", { class: `pill ${k.source === "secretKeyRef" ? "pill-ok" : (k.source === "configMapKeyRef" ? "pill-muted" : "pill-warn")}`, text: k.source }),
            el("span", { class: "mono", style: "font-size:11px", text: k.refName ? `${k.refName}${k.refKey ? `/${k.refKey}` : ""}` : (k.refKey || "(redacted)") }),
          ])));
        }
      }
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  cmpSel.addEventListener("change", loadKeys);
  openModal(`Zero-Secret Env Keys — ${namespace}/${deployment}`, el("div", {},
    el("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:10px" },
      el("span", { class: "card-sub", text: "Cross-env parity:" }),
      cmpSel,
    ),
    holder,
  ), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadKeys();
}

async function openLonghornRecurringJobsModal() {
  const slot = el("div", { class: "card-sub", text: "Loading Longhorn RecurringJob schedules and volume backup coverage…" });
  openModal("Longhorn Recurring Jobs & Backup Policy Coverage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/recurring-jobs");
    const sm = res.summary || {};
    const jobs = res.jobs || [];
    const uncov = res.uncoveredVolumes || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.error || "Longhorn RecurringJobs not readable." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Recurring Jobs", String(sm.totalJobs || 0), `${sm.backupJobs || 0} backup · ${sm.snapshotJobs || 0} snap · ${sm.trimJobs || 0} trim`),
      kpiCard("Backup Policy Coverage", `${sm.coveragePct ?? 0}%`, `${sm.backupCoveredVolumes || 0} / ${sm.totalVolumes || 0} volumes covered`),
      kpiCard("Uncovered Volumes", String(sm.uncoveredVolumes || 0), sm.uncoveredVolumes ? "No matching backup job" : "All volumes protected"),
    ));
    slot.appendChild(jobs.length ? buildTable(["Job Name", "Task", "Cron", "Retain", "Groups", "Matched Vols"], jobs.map((j) => [
      cellMono(j.name, true),
      el("span", { class: `pill ${j.task.includes("backup") ? "pill-ok" : "pill-muted"}`, text: j.task }),
      cellMono(j.cron),
      String(j.retain),
      el("span", { class: "mono", style: "font-size:11px", text: (j.groups || []).join(", ") || "—" }),
      String(j.matchedVolumes),
    ])) : el("div", { class: "callout warn", text: "No Longhorn RecurringJob policies configured." }));
    if (uncov.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: `Volumes Without Matching Backup RecurringJob (${uncov.length})` }));
      slot.appendChild(buildTable(["PVC / Volume", "State", "Size GiB", "Groups"], uncov.map((u) => [
        el("strong", { class: "mono", style: "font-size:12px", text: u.pvc }),
        u.state,
        String(u.sizeGiB),
        el("span", { class: "mono", style: "font-size:11px", text: (u.groups || []).join(", ") || "none" }),
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPodVolumeMountsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing live Pod volume mounts across readable namespaces…" });
  openModal("Kubernetes Pod Volume & Mount Topology Auditor", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/mounts");
    const sm = res.summary || {};
    const risks = res.riskFindings || [];
    const mounts = res.mounts || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Total Live Mounts", String(sm.totalMounts || 0), `PVC ${sm.pvcMounts || 0} · CM ${sm.configMapMounts || 0} · Secret ${sm.secretMounts || 0}`),
      kpiCard("Writable HostPath", String(sm.writableHostPathCount || 0), `${sm.hostPathMounts || 0} total hostPath mount(s)`),
      kpiCard("Unbounded EmptyDir", String(sm.unboundedEmptyDirCount || 0), `${sm.emptyDirMounts || 0} total emptyDir mount(s)`),
    ));
    const displayRows = risks.length ? risks : mounts.slice(0, 40);
    slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: risks.length ? `Risk Findings (${risks.length} writable hostPath / unbounded emptyDir)` : `Top Live Volume Mounts (${mounts.length} total)` }));
    slot.appendChild(buildTable(["Namespace / Pod", "Type", "Source", "Mount Path", "RO", "Risk"], displayRows.slice(0, 40).map((m) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${m.namespace}/${m.pod}` }),
      el("span", { class: "pill pill-muted", text: m.type }),
      el("span", { class: "mono", style: "font-size:11px", text: m.source }),
      el("span", { class: "mono", style: "font-size:11px", text: m.mountPath }),
      m.readOnly ? "RO" : "RW",
      el("span", { class: `pill ${m.risk === "ok" ? "pill-ok" : (m.risk === "writable-hostpath" ? "pill-err" : "pill-warn")}`, text: m.risk }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openProbeHistoryModal(targetUrl) {
  let win = "24h";
  const holder = el("div", { class: "card-sub", text: `Loading ${win} synthetic latency & uptime trend for ${targetUrl}…` });
  const winBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadHist() {
    winBar.textContent = "";
    for (const opt of ["6h", "24h", "7d"]) {
      winBar.appendChild(el("button", {
        class: `filter-pill${win === opt ? " active" : ""}`,
        type: "button",
        text: opt,
        onclick: () => { win = opt; loadHist(); },
      }));
    }
    holder.textContent = `Querying Prometheus ${win} probe history…`;
    try {
      const res = await apiGet(`/v1/live/probes/history?target=${encodeURIComponent(targetUrl)}&window=${encodeURIComponent(win)}`);
      const sm = res.summary || {};
      const pts = res.points || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard(`${win} Uptime`, `${sm.uptimePct ?? 100}%`, `${sm.outagesCount || 0} outage sample(s)`),
        kpiCard("Avg / P95 Latency", sm.avgLatencyMs != null ? `${sm.avgLatencyMs} ms` : "—", `P95: ${sm.p95LatencyMs ?? "—"} ms`),
        kpiCard("Peak Latency", sm.maxLatencyMs != null ? `${sm.maxLatencyMs} ms` : "—", `${sm.samples || 0} sample(s)`),
      ));
      const vals = pts.filter((p) => p.latencyMs != null);
      if (vals.length >= 2) {
        const w = 620, h = 130, pad = 16;
        const maxV = Math.max(...vals.map((p) => p.latencyMs), 10);
        const minV = Math.min(...vals.map((p) => p.latencyMs), 0);
        const span = Math.max(maxV - minV, 1);
        const coords = vals.map((p, i) => {
          const x = pad + (i / (vals.length - 1)) * (w - pad * 2);
          const y = h - pad - ((p.latencyMs - minV) / span) * (h - pad * 2);
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        }).join(" ");
        const area = `${pad},${h - pad} ${coords} ${w - pad},${h - pad}`;
        const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, style: "width:100%;height:140px;display:block;border:1px solid var(--border);border-radius:8px;background:var(--bg-elev)", role: "img", "aria-label": `${targetUrl} latency trend` });
        svg.appendChild(svgEl("polygon", { points: area, fill: "#6a33a6", "fill-opacity": "0.18" }));
        svg.appendChild(svgEl("polyline", { points: coords, fill: "none", stroke: "#e8650f", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
        holder.appendChild(svg);
      } else {
        holder.appendChild(el("div", { class: "callout info", text: "Insufficient time-series samples yet for this window." }));
      }
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal(`Synthetic Probe Trend — ${targetUrl}`, el("div", {}, winBar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadHist();
}

function openClusterChangesModal() {
  let hrs = 24;
  const holder = el("div", { class: "card-sub", text: "Scanning recent Argo CD syncs, ReplicaSet rollouts, and Warning events…" });
  const winBar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadChanges() {
    winBar.textContent = "";
    for (const hOpt of [6, 24, 72]) {
      winBar.appendChild(el("button", {
        class: `filter-pill${hrs === hOpt ? " active" : ""}`,
        type: "button",
        text: `Last ${hOpt}h`,
        onclick: () => { hrs = hOpt; loadChanges(); },
      }));
    }
    holder.textContent = `Scanning cluster changes in the last ${hrs}h…`;
    try {
      const res = await apiGet(`/v1/live/workloads/changes?hours=${hrs}`);
      const sm = res.summary || {};
      const rows = res.changes || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Total Changes", String(sm.totalChanges || 0), `Window: ${res.hours || hrs}h`),
        kpiCard("Argo CD Syncs", String(sm.argocdSyncs || 0), `ReplicaSet rollouts: ${sm.replicaSetRollouts || 0}`),
        kpiCard("Warning Events", String(sm.warningEvents || 0), sm.warningEvents ? "Inspect below" : "Quiet cluster"),
      ));
      holder.appendChild(rows.length ? buildTable(["Timestamp", "Type", "Namespace / Resource", "Detail"], rows.slice(0, 60).map((c) => [
        formatDate(c.timestamp),
        el("span", { class: `pill ${c.severity === "warning" ? "pill-warn" : "pill-muted"}`, text: c.category }),
        el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.resource}` }),
        el("span", { style: "font-size:12px", text: c.detail }),
      ])) : el("div", { class: "callout ok", text: `No deployments, Argo CD syncs, or Warning events recorded in the last ${hrs}h.` }));
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal("What Changed Recently? — SRE Cluster Change Timeline", el("div", {}, winBar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadChanges();
}

async function openClusterDensityModal() {
  const slot = el("div", { class: "card-sub", text: "Computing live CPU, RAM, Pod, and PVC density across every namespace…" });
  openModal("Live Multi-Namespace Resource Density & Cluster Share Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cluster/density");
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Namespaces", String(sm.namespacesCount || 0), `${sm.totalPods || 0} pods · ${sm.totalPvcs || 0} PVCs`),
      kpiCard("Live Cluster RAM", `${sm.totalMemoryGiB ?? 0} GiB`, "Sum of running working sets"),
      kpiCard("Live Cluster CPU", `${sm.totalCpuCores ?? 0} cores`, "5m live rate"),
    ));
    slot.appendChild(buildTable(["Namespace", "RAM GiB (Share)", "CPU Cores (Share)", "Pods", "Deploy / STS", "PVCs", "Ingresses"], rows.map((n) => [
      cellMono(n.namespace, true),
      `${n.memoryGiB} GiB (${n.memorySharePct}%)`,
      `${n.cpuCores}c (${n.cpuSharePct}%)`,
      String(n.pods),
      `${n.deployments} / ${n.statefulSets}`,
      String(n.pvcs),
      String(n.ingresses),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openTerminationReasonsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning live container termination exit codes and active Waiting/CrashLoop states…" });
  openModal("Container Termination & Exit-Code Forensics", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/termination-reasons");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Findings", String(sm.findingsTotal || 0), `${sm.distinctExitCodes || 0} distinct exit code(s)`),
      kpiCard("OOMKills (137)", String(sm.oomKills || 0), sm.oomKills ? "Inspect memory limits" : "Zero OOMKills"),
      kpiCard("Active Waiting Errors", String(sm.activeWaitingErrors || 0), "CrashLoop / ImagePull / ConfigErr"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Container", "Reason / Code", "Restarts", "Remediation Hint"], rows.slice(0, 50).map((f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: f.container }),
      el("span", { class: `pill ${f.state === "waiting" || f.exitCode === 137 ? "pill-err" : "pill-warn"}`, text: `${f.reason}${f.exitCode != null ? ` (${f.exitCode})` : ""}` }),
      String(f.restartCount),
      el("span", { style: "font-size:12px", text: f.hint }),
    ])) : el("div", { class: "callout ok", text: "Clean fleet! Zero container crash terminations or Waiting errors detected." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRoutingOrphansModal() {
  const slot = el("div", { class: "card-sub", text: "Cross-checking all Ingress backends against live Services and Endpoints…" });
  openModal("Live Ingress & Service Orphan / Dead-Route Detector", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/orphans");
    const sm = res.summary || {};
    const broken = res.brokenIngresses || [];
    const empty = res.emptyServices || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Routing Integrity", `${sm.routingIntegrityPct ?? 100}%`, `${sm.totalIngressBackends || 0} Ingress backend(s)`),
      kpiCard("Broken Ingress Routes", String(sm.brokenIngressBackends || 0), sm.brokenIngressBackends ? "503 risk" : "All routes backed"),
      kpiCard("Zero-Endpoint Services", String(sm.emptyServices || 0), `${sm.totalServices || 0} Services checked`),
    ));
    if (broken.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: `Broken Ingress Backends (${broken.length})` }));
      slot.appendChild(buildTable(["Namespace / Ingress", "Host / Path", "Service", "Issue"], broken.map((b) => [
        el("strong", { class: "mono", style: "font-size:11px", text: `${b.namespace}/${b.ingress}` }),
        el("span", { class: "mono", style: "font-size:11px", text: `${b.host}${b.path}` }),
        cellMono(b.service),
        cellPill(b.issue, "err"),
      ])));
    } else {
      slot.appendChild(el("div", { class: "callout ok", style: "margin-bottom:10px", text: `100% Ingress Routing Integrity — all ${sm.totalIngressBackends || 0} Ingress backends point to live Services with Ready endpoints.` }));
    }
    if (empty.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:10px 0 6px", text: `Zero-Endpoint Services (${empty.length})` }));
      slot.appendChild(buildTable(["Namespace", "Service", "Type", "Issue"], empty.slice(0, 30).map((s) => [
        cellMono(s.namespace),
        cellMono(s.service, true),
        s.type,
        s.issue,
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostKernelModal() {
  const slot = el("div", { class: "card-sub", text: "Querying live bare-metal Linux kernel load, conntrack, file descriptors, TCP sockets, and PSI…" });
  openModal("Bare-Metal Linux Kernel & Socket Saturation Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/kernel");
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Load (1m / 5m / 15m)", `${m.load1 ?? "—"} / ${m.load5 ?? "—"} / ${m.load15 ?? "—"}`, `${m.cpuCores || 0} cores · ${m.loadPerCore ?? "—"}/core`),
      kpiCard("Conntrack Table", m.conntrackPct != null ? `${m.conntrackPct}%` : "—", `${m.conntrackEntries ?? "—"} / ${m.conntrackLimit ?? "—"}`),
      kpiCard("Open File Descriptors", m.fileFdPct != null ? `${m.fileFdPct}%` : "—", `${m.fileFdAllocated ?? "—"} / ${m.fileFdMax ?? "—"}`),
      kpiCard("TCP Sockets", String(m.tcpEstablished ?? "—"), `TIME_WAIT: ${m.tcpTimeWait ?? "—"}`),
    ));
    slot.appendChild(buildTable(["Kernel Pressure Signal (5m PSI)", "Value", "Assessment"], [
      ["CPU Stall Wait %", m.psiCpuWaitPct != null ? `${m.psiCpuWaitPct}%` : "—", el("span", { class: `pill ${(m.psiCpuWaitPct || 0) > 10 ? "pill-warn" : "pill-ok"}`, text: (m.psiCpuWaitPct || 0) > 10 ? "elevated" : "healthy" })],
      ["Memory Stall Wait %", m.psiMemWaitPct != null ? `${m.psiMemWaitPct}%` : "—", el("span", { class: `pill ${(m.psiMemWaitPct || 0) > 5 ? "pill-warn" : "pill-ok"}`, text: (m.psiMemWaitPct || 0) > 5 ? "elevated" : "healthy" })],
      ["Disk I/O Stall Wait %", m.psiIoWaitPct != null ? `${m.psiIoWaitPct}%` : "—", el("span", { class: `pill ${(m.psiIoWaitPct || 0) > 10 ? "pill-warn" : "pill-ok"}`, text: (m.psiIoWaitPct || 0) > 10 ? "elevated" : "healthy" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openExecutiveDigestModal() {
  const slot = el("div", { class: "card-sub", text: "Computing SHA-256 Executive Compliance & SRE Certification Digest…" });
  let cachedMd = "";
  openModal("Executive Compliance & SRE Certification Digest (SHA-256)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Markdown Brief", onclick: () => { if (cachedMd) copyText(cachedMd, "Executive Certification Markdown"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/compliance/executive-digest");
    cachedMd = res.markdown || "";
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Certification Grade", `${res.grade || "—"} (${res.overallScore ?? 0}/100)`, `SHA-256: ${String(res.integritySha256 || "").slice(0, 14)}…`),
      kpiCard("Passing Pillars", `${(res.pillars || []).filter((p) => p.status === "pass").length} / ${(res.pillars || []).length}`, formatDate(res.checkedAt)),
    ));
    slot.appendChild(buildTable(["Control Pillar", "Live Score", "Status"], (res.pillars || []).map((p) => [
      el("strong", { text: p.pillar }),
      `${p.scorePct}%`,
      el("span", { class: `pill ${p.status === "pass" ? "pill-ok" : "pill-warn"}`, text: p.status.toUpperCase() }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openVaultEsMapModal() {
  const slot = el("div", { class: "card-sub", text: "Mapping Vault KV paths to ExternalSecrets and target Kubernetes Secrets (zero values read)…" });
  openModal("Vault KV -> ExternalSecret Dependency Map", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/vault/externalsecrets/map");
    const sm = res.summary || {};
    const paths = res.byVaultPath || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("ExternalSecrets", `${sm.readyCount || 0} / ${sm.externalSecretsTotal || 0}`, `${sm.notReadyCount || 0} not ready`),
      kpiCard("Unique Vault Paths", String(sm.uniqueVaultPaths || 0), `${sm.sharedVaultPaths || 0} shared across multiple ES`),
      kpiCard("SecretStores", String(sm.secretStoresCount || 0), "Zero secret plaintext read"),
    ));
    slot.appendChild(paths.length ? buildTable(["Vault KV Path", "Consumers", "ExternalSecrets (ns/name)"], paths.slice(0, 60).map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: p.vaultPath }),
      el("span", { class: `pill ${p.consumersCount > 1 ? "pill-warn" : "pill-ok"} mono`, text: String(p.consumersCount) }),
      el("span", { class: "mono", style: "font-size:11px;word-break:break-word", text: (p.consumers || []).join(", ") }),
    ])) : el("div", { class: "callout info", text: "No ExternalSecret mappings found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openStorageClassesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Kubernetes StorageClasses, reclaim policies, and live PVC allocation…" });
  openModal("Kubernetes StorageClasses & PVC Provisioning Governance", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/classes");
    const sm = res.summary || {};
    const rows = res.storageClasses || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("StorageClasses", String(sm.storageClassesTotal || 0), `${sm.defaultClasses || 0} default · ${sm.expandableClasses || 0} expandable`),
      kpiCard("Allocated PVCs", `${sm.totalAllocatedGiB ?? 0} GiB`, `${sm.deletePolicyInUse || 0} class(es) using Delete reclaim`),
    ));
    slot.appendChild(buildTable(["StorageClass", "Provisioner", "Reclaim", "Binding", "Expand", "PVCs / GiB"], rows.map((r) => [
      el("strong", { class: "mono", text: `${r.name}${r.isDefault ? " (default)" : ""}` }),
      el("span", { class: "mono", style: "font-size:11px", text: r.provisioner }),
      el("span", { class: `pill ${r.reclaimPolicy === "Retain" ? "pill-ok" : "pill-warn"}`, text: r.reclaimPolicy }),
      r.volumeBindingMode,
      r.allowVolumeExpansion ? "Yes" : "No",
      `${r.pvcCount} (${r.allocatedGiB} GiB)`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openGitLabBranchesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing default-branch protection and stale branches (>30d) across GitLab projects…" });
  openModal("GitLab Branch Hygiene & Protection Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/gitlab/branches");
    const sm = res.summary || {};
    const rows = res.projects || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "GitLab API not configured." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Projects / Branches", `${sm.projectsScanned || 0} / ${sm.totalBranches || 0}`, `${sm.unprotectedDefaults || 0} unprotected default`),
      kpiCard("Stale (>30d) / Merged", `${sm.staleBranches || 0} / ${sm.mergedUnpruned || 0}`, "Cleanup candidates"),
    ));
    slot.appendChild(buildTable(["Project", "Default", "Protected", "Branches", "Stale >30d", "Merged Unpruned"], rows.map((p) => [
      el("strong", { class: "mono", style: "font-size:12px", text: p.project }),
      cellMono(p.defaultBranch),
      el("span", { class: `pill ${p.defaultProtected ? "pill-ok" : "pill-err"}`, text: p.defaultProtected ? "Protected" : "Unprotected" }),
      String(p.branchesTotal),
      el("span", { class: `pill ${p.staleBranches > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(p.staleBranches) }),
      String(p.mergedUnpruned),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertRoutingModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting live Alertmanager notification routing tree and receivers…" });
  openModal("Alertmanager Notification Routing Tree & Receivers", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/routing");
    const sm = res.summary || {};
    const recvs = res.receivers || [];
    const routes = res.routeSummary || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "Alertmanager not configured." }));
      return;
    }
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Receivers", String(sm.receiversCount || 0), `${sm.activeChannelReceivers || 0} active · ${sm.nullReceivers || 0} null/sink`),
      kpiCard("Inhibit Rules", String(sm.inhibitRulesCount || 0), `Alertmanager v${res.version || "?"} (${res.clusterStatus || "ready"})`),
    ));
    slot.appendChild(buildTable(["Receiver Name", "Configured Channels"], recvs.map((r) => [
      cellMono(r.name, true),
      (r.channels || []).length ? (r.channels || []).join(", ") : "(null / sink receiver)",
    ])));
    if (routes.length) {
      slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin:12px 0 6px", text: "Live Route Directives (Credentials Redacted)" }));
      slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:10px;background:var(--bg-elev);border-radius:8px;overflow:auto;max-height:220px", text: routes.join("\n") }));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openImageRegistriesModal() {
  const slot = el("div", { class: "card-sub", text: "Analyzing running container images by upstream registry host…" });
  openModal("Container Image Registry Provenance & Sovereign Share", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/registries");
    const sm = res.summary || {};
    const rows = res.registries || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Upstream Registries", String(sm.registriesCount || 0), `${sm.totalContainers || 0} running containers`),
      kpiCard("Sovereign Pull Share", `${sm.sovereignSharePct ?? 0}%`, `${sm.sovereignContainers || 0} sovereign · ${sm.externalContainers || 0} external`),
    ));
    slot.appendChild(buildTable(["Registry Host", "Type", "Unique Images", "Containers", "Digest Pinned %"], rows.map((r) => [
      cellMono(r.registry, true),
      el("span", { class: `pill ${r.sovereign ? "pill-ok" : "pill-muted"}`, text: r.sovereign ? "Sovereign" : "External" }),
      String(r.uniqueImages),
      String(r.containerCount),
      `${r.digestPinnedPct}%`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromAlertsStateModal() {
  const slot = el("div", { class: "card-sub", text: "Querying Prometheus /api/v1/alerts for firing and early-warning pending alerts…" });
  openModal("Prometheus Firing & Pending Alerts Radar", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/alerts-state");
    const sm = res.summary || {};
    const rows = res.alerts || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Firing Alerts", String(sm.firingCount || 0), "Active in Prometheus"), kpiCard("Pending (Early Warning)", String(sm.pendingCount || 0), `${sm.totalActive || 0} total active`)], ["Alert", "State", "Severity", "Namespace", "Active Since"], rows, (a) => [
      cellMono(a.alertname, true),
      el("span", { class: `pill ${a.state === "firing" ? "pill-err" : "pill-warn"}`, text: a.state }),
      a.severity,
      a.namespace || "—",
      formatDate(a.activeAt),
    ], "Zero firing or pending alerts in Prometheus (Watchdog excluded).", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRoutingErrorsModal() {
  const slot = el("div", { class: "card-sub", text: "Querying 6h Traefik HTTP 4xx/5xx error distribution per backend service…" });
  openModal("6h Traefik Edge HTTP 4xx / 5xx Error Forensics", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/errors");
    const sm = res.summary || {};
    const rows = res.errors || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("6h 5xx Errors", String(sm.total5xx6h || 0), `${sm.servicesWith5xx || 0} service(s) affected`),
      kpiCard("6h 4xx Errors", String(sm.total4xx6h || 0), `${sm.bucketsCount || 0} (service, code) buckets`),
    ));
    slot.appendChild(rows.length ? buildTable(["Traefik Service", "HTTP Code", "6h Count", "Error Share %"], rows.slice(0, 50).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: r.service }),
      el("span", { class: `pill ${r.severity === "critical" ? "pill-err" : "pill-warn"} mono`, text: r.code }),
      String(r.count6h),
      `${r.errorSharePct}%`,
    ])) : el("div", { class: "callout ok", text: "Zero HTTP 4xx/5xx errors observed across Traefik backends in the last 6 hours." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openUnreadyPodsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning active Pods for Ready=False or unready containers…" });
  openModal("Live Unready Pods & Container Readiness Triage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/unready");
    const sm = res.summary || {};
    const rows = res.unreadyPods || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Fleet Pod Readiness", `${sm.readyPct ?? 100}%`, `${sm.activePodsTotal || 0} active pod(s)`), kpiCard("Unready Pods", String(sm.unreadyPodsCount || 0), sm.unreadyPodsCount ? "Needs investigation" : "100% Ready")], ["Namespace / Pod", "Phase", "Reason", "Unready Containers", "Restarts"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      p.phase,
      cellPill(p.reason, "err"),
      el("span", { class: "mono", style: "font-size:11px", text: (p.unreadyContainers || []).join(", ") || "—" }),
      String(p.restarts),
    ], `100% Ready! All ${sm.activePodsTotal || 0} active Pods across readable namespaces pass Readiness.`, "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openLonghornReplicasModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Longhorn volume thin-provisioning ratio, replicas, robustness, and encryption…" });
  openModal("Longhorn Thin-Provisioning, Replicas & Encryption Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/replicas");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Actual / Provisioned", `${sm.actualUsedGiB ?? 0} / ${sm.provisionedGiB ?? 0} GiB`, `Thin usage: ${sm.thinUsagePct ?? 0}%`),
      kpiCard("Health & Encryption", `${sm.volumesTotal || 0} vols`, `${sm.degradedOrFaulted || 0} degraded · ${sm.encryptedVolumes || 0} encrypted`),
    ));
    slot.appendChild(buildTable(["PVC / Volume", "Robustness", "Replicas", "Actual / Prov GiB", "Util %", "Encrypted"], rows.slice(0, 50).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.pvc }),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-warn"}`, text: v.robustness }),
      String(v.replicas),
      `${v.actualGiB} / ${v.provisionedGiB}`,
      `${v.utilizationPct}%`,
      v.encrypted ? "Yes" : "No",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openControlPlaneSelfCheckModal() {
  const slot = el("div", { class: "card-sub", text: "Running live Control Plane self-diagnostic (SQLite quick_check & integration audit)…" });
  openModal("Swirl Cloud Control Plane Self-Diagnostic", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/control-plane/self-check");
    const rt = res.runtime || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("SQLite Integrity", String(rt.sqliteIntegrity || "ok"), `${rt.sqliteSizeKiB ?? 0} KiB · Python ${rt.pythonVersion || "?"}`),
      kpiCard("API & MCP Surface", `${rt.openapiPaths || 0} OpenAPI`, `${rt.liveMcpTools || 0} read-only live MCP tools`),
      kpiCard("Durable State", `${rt.auditEventsRows || 0} audit rows`, `${rt.activeApiKeys || 0} active API key(s)`),
    ));
    slot.appendChild(buildTable(["Integration", "Configured"], [
      ["Kubernetes In-Cluster API", el("span", { class: `pill ${rt.k8sInCluster ? "pill-ok" : "pill-muted"}`, text: rt.k8sInCluster ? "Connected" : "Offline" })],
      ["Prometheus TSDB", el("span", { class: `pill ${rt.prometheusConfigured ? "pill-ok" : "pill-muted"}`, text: rt.prometheusConfigured ? "Connected" : "Offline" })],
      ["Alertmanager v2", el("span", { class: `pill ${rt.alertmanagerConfigured ? "pill-ok" : "pill-muted"}`, text: rt.alertmanagerConfigured ? "Connected" : "Offline" })],
      ["GitLab API", el("span", { class: `pill ${rt.gitlabConfigured ? "pill-ok" : "pill-muted"}`, text: rt.gitlabConfigured ? "Connected" : "Offline" })],
      ["HashiCorp Vault", el("span", { class: `pill ${rt.vaultConfigured ? "pill-ok" : "pill-muted"}`, text: rt.vaultConfigured ? "Connected" : "Offline" })],
      ["Keycloak Admin API", el("span", { class: `pill ${rt.keycloakConfigured ? "pill-ok" : "pill-muted"}`, text: rt.keycloakConfigured ? "Connected" : "Offline" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openIamRealmPolicyModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Keycloak OIDC discovery crypto policy and live MFA posture…" });
  openModal("Keycloak Realm OIDC Crypto & MFA Policy Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/iam/realm-policy");
    if (!res.available) {
      slot.textContent = "";
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "Keycloak not configured." }));
      return;
    }
    const o = res.oidc || {};
    const p = res.posture || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("MFA Coverage", `${p.mfaCoveragePct ?? 0}%`, `${p.mfaEnrolled || 0} / ${p.enabledUsers || 0} enabled users`),
      kpiCard("Admin MFA", `${p.adminsWithMfa || 0} / ${p.adminUsers || 0}`, `${p.disabledUsers || 0} disabled account(s)`),
      kpiCard("PKCE S256 / JWKS", o.pkceS256Supported ? "Enforced" : "Missing", `${o.jwksKeysCount || 0} signing key(s)`),
    ));
    slot.appendChild(buildTable(["OIDC Control", "Live Value"], [
      ["Issuer", el("span", { class: "mono", style: "font-size:12px", text: o.issuer || "—" })],
      ["ID Token Signing Algs", el("span", { class: "mono", style: "font-size:11px", text: (o.signingAlgs || []).join(", ") || "—" })],
      ["Grant Types", el("span", { class: "mono", style: "font-size:11px", text: (o.grantTypes || []).join(", ") || "—" })],
    ]));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openQuotaHeadroomModal() {
  const slot = el("div", { class: "card-sub", text: "Computing remaining ResourceQuota CPU/RAM/Pod headroom and schedulable capacity…" });
  openModal("ResourceQuota Headroom & Schedulable Capacity Simulator", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/quotas/headroom");
    const sm = res.summary || {};
    const rows = res.quotas || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Quotas / LimitRanges", `${sm.quotasCount || 0} / ${sm.limitRangesCount || 0}`, "Readable namespaces"), kpiCard("Tightest Namespace", sm.tightestQuota || "—", sm.minMediumPodsFit != null ? `Fits ~${sm.minMediumPodsFit} medium pods` : "Unlimited")], ["Namespace / Quota", "CPU Rem / Hard", "RAM Rem / Hard", "Pods Rem / Hard", "Est. 500m/512Mi Fit"], rows, (q) => [
      el("strong", { class: "mono", style: "font-size:12px", text: `${q.namespace}/${q.quota}` }),
      `${q.cpuRemainingCores}c / ${q.cpuHardCores}c`,
      `${q.memRemainingGiB} / ${q.memHardGiB} GiB`,
      `${q.podsRemaining} / ${q.podsHard}`,
      q.estMediumPodsFit != null ? el("span", { class: `pill ${q.estMediumPodsFit <= 2 ? "pill-err" : (q.estMediumPodsFit <= 5 ? "pill-warn" : "pill-ok")} mono`, text: `~${q.estMediumPodsFit} pods` }) : "—",
    ], "No ResourceQuotas found.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openLinuxCapsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing CIS Kubernetes 5.2.x container capabilities, seccompProfile, and readOnlyRootFilesystem…" });
  openModal("CIS 5.2 Linux Capabilities & Seccomp Hardening Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/capabilities");
    const sm = res.summary || {};
    const rows = res.containers || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg CIS 5.2 Score", `${sm.avgCisScore ?? 0}/100`, `${sm.containersEvaluated || 0} running containers`),
      kpiCard("Drop ALL / Seccomp", `${sm.dropAllPct ?? 0}% / ${sm.seccompPct ?? 0}%`, `${sm.containersWithAddedCaps || 0} with added caps`),
      kpiCard("RO RootFS / Non-Root", `${sm.readOnlyRootFsPct ?? 0}% / ${sm.runAsNonRootPct ?? 0}%`, "Pod Security Restricted"),
    ));
    slot.appendChild(buildTable(["Namespace / Pod / Container", "Drop ALL", "Added Caps", "Seccomp", "RO Root", "Non-Root", "Score"], rows.slice(0, 50).map((c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.pod}:${c.container}` }),
      c.dropAll ? "Yes" : "No",
      el("span", { class: "mono", style: "font-size:11px", text: (c.addedCaps || []).join(",") || "none" }),
      c.seccompProfile,
      c.readOnlyRootFs ? "Yes" : "No",
      c.runAsNonRoot ? "Yes" : "No",
      el("span", { class: `pill ${c.cisScore === 100 ? "pill-ok" : (c.cisScore >= 50 ? "pill-warn" : "pill-err")} mono`, text: String(c.cisScore) }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openBackupFootprintModal() {
  const slot = el("div", { class: "card-sub", text: "Ranking off-site Longhorn BackupVolumes by stored GiB and retention span…" });
  openModal("Longhorn Off-Site Backup Footprint & Retention Span", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/backups/footprint");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Off-Site Stored", `${sm.totalStoredGiB ?? 0} GiB`, `${sm.backupVolumesTotal || 0} volumes · ${sm.completedBackupsTotal || 0} backups`), kpiCard("Largest Backup Vol", sm.largestVolume || "—", `${sm.largestVolumeGiB ?? 0} GiB`)], ["Volume", "Stored GiB", "Completed Backups", "Span (days)", "Last Backup"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      String(v.storedGiB),
      String(v.completedBackups),
      `${v.retentionSpanDays}d`,
      formatDate(v.lastBackupAt),
    ], "No BackupVolumes found.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromTargetsHealthModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Prometheus /api/v1/targets for DOWN or slow (>2s) scrape endpoints…" });
  openModal("Prometheus Down & Slow Scrape Targets Triage", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/targets/health");
    const sm = res.summary || {};
    const rows = res.issues || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Targets UP", `${sm.upCount || 0} / ${sm.activeTargetsTotal || 0}`, `${sm.healthPct ?? 100}% healthy`), kpiCard("DOWN / Slow (>2s)", `${sm.downCount || 0} / ${sm.slowTargetsOver2s || 0}`, "Monitoring-of-monitoring")], ["Job", "Instance", "Health", "Duration ms", "Error"], rows, (t) => [
      el("strong", { class: "mono", style: "font-size:11px", text: t.job }),
      el("span", { class: "mono", style: "font-size:11px", text: t.instance }),
      el("span", { class: `pill ${t.health === "up" ? "pill-warn" : "pill-err"}`, text: t.health }),
      String(t.scrapeDurationMs),
      el("span", { style: "font-size:11px", text: t.lastError || "slow scrape" }),
    ], `100% Healthy! All ${sm.activeTargetsTotal || 0} Prometheus scrape targets are UP and under 2000 ms.`, "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openInventoryExportModal() {
  const slot = el("div", { class: "card-sub", text: "Generating SHA-256 ISO 27001 Infrastructure Asset Register (CMDB)…" });
  let cachedMd = "";
  openModal("Live ISO 27001 Infrastructure Asset Register (CMDB)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Asset Register Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "ISO 27001 Asset Register"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/inventory/export");
    cachedMd = res.markdown || "";
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Cluster Assets", `${sm.nodes || 0} node · ${sm.namespaces || 0} ns`, `${sm.podsRunning || 0} running pods · ${sm.allocatedStorageGiB ?? 0} GiB`),
      kpiCard("GitOps & Repos", `${sm.argocdApps || 0} Argo CD · ${sm.gitlabProjects || 0} GitLab`, `SHA-256: ${String(res.integritySha256 || "").slice(0, 14)}…`),
    ));
    slot.appendChild(buildTable(["Namespace", "Running Pods", "Deployments", "StatefulSets", "Services", "Ingresses", "NetPols"], (res.namespaces || []).map((n) => [
      cellMono(n.namespace, true),
      String(n.podsRunning || 0),
      String(n.deployments || 0),
      String(n.statefulSets || 0),
      String(n.services || 0),
      String(n.ingresses || 0),
      String(n.networkPolicies || 0),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWorkloadsSaModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Deployment/StatefulSet/DaemonSet ServiceAccount binding and CIS 5.1.5 automount…" });
  openModal("CIS 5.1.5 Workload ServiceAccount & Automount Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/workloads-sa");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("CIS 5.1.5 Compliance", `${sm.cis515CompliancePct ?? 100}%`, `${sm.workloadsTotal || 0} workloads · ${sm.defaultAutomountRisk || 0} default+automount`),
      kpiCard("Hardened / Dedicated", `${sm.hardenedNoMount || 0} / ${sm.dedicatedSa || 0}`, `${sm.sharedServiceAccountsCount || 0} shared SA(s)`),
    ));
    slot.appendChild(buildTable(["Namespace / Workload", "ServiceAccount", "Automount", "Status"], rows.slice(0, 50).map((w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      cellMono(w.serviceAccount),
      w.automountToken ? "true" : "false",
      el("span", { class: `pill ${w.status === "risk" ? "pill-err" : (w.status === "hardened" ? "pill-ok" : "pill-muted")}`, text: w.status }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromTsdbModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Prometheus TSDB head series, storage blocks, WAL corruptions, and top cardinality…" });
  openModal("Prometheus TSDB Storage & Cardinality Health", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/tsdb");
    const sm = res.summary || {};
    const rows = res.topMetrics || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Head Series / Chunks", `${sm.headSeries || 0}`, `${sm.headChunks || 0} chunks`),
      kpiCard("TSDB Blocks / Health", sm.storageBlocksGiB != null ? `${sm.storageBlocksGiB} GiB` : "—", `WAL corrupt: ${sm.walCorruptions || 0} · Compaction fail: ${sm.compactionsFailed || 0}`),
    ));
    if (rows.length) {
      slot.appendChild(buildTable(["Metric Name", "Active Series"], rows.map((m) => [
        el("strong", { class: "mono", style: "font-size:12px", text: m.metric }),
        String(m.series),
      ])));
    }
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openNetTopTalkersModal() {
  const slot = el("div", { class: "card-sub", text: "Ranking Top 25 live Pod network bandwidth talkers (5m RX/TX KiB/s)…" });
  openModal("Live Pod Network Bandwidth Top Talkers", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/network/top-talkers");
    const sm = res.summary || {};
    const rows = res.pods || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Cluster Pod I/O (5m)", `${sm.totalClusterMiBs ?? 0} MiB/s`, `${sm.podsObserved || 0} active pods`),
      kpiCard("Top Talker", sm.topTalker || "—", `${sm.totalClusterKiBs ?? 0} KiB/s total`),
    ));
    slot.appendChild(buildTable(["Namespace / Pod", "RX KiB/s", "TX KiB/s", "Total KiB/s", "Share %"], rows.map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      String(p.rxKiBs),
      String(p.txKiBs),
      cellMono(String(p.totalKiBs), true),
      `${p.sharePct}%`,
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWeeklyOpsModal() {
  const slot = el("div", { class: "card-sub", text: "Compiling SHA-256 Weekly SRE & CTO Operations Brief…" });
  let cachedMd = "";
  openModal("Weekly SRE & CTO Operations Brief (SHA-256)", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Weekly Brief Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "Weekly Operations Brief"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/reports/weekly-ops");
    cachedMd = res.markdown || "";
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("7d Deploy Velocity", `${m.argocdDeploys7d || 0} deploys`, `${m.argocdActiveApps7d || 0} active Argo CD apps`),
      kpiCard("Pod Readiness / NetPol", `${m.podReadinessPct ?? 100}%`, `NetPol ${m.netpolIngressPct ?? 100}% · Img ${m.imagePolicyScore ?? 100}`),
      kpiCard("Storage / Backups", `${m.longhornActualGiB ?? 0} GiB`, `Thin ${m.longhornThinUsagePct ?? 0}% · Backup ${m.backupPolicyCoveragePct ?? 0}%`),
    ));
    slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:12px;background:var(--bg-elev);border-radius:8px;overflow:auto;max-height:280px", text: cachedMd }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openEventsTimelineModal() {
  let evType = "";
  const holder = el("div", { class: "card-sub", text: "Loading chronological Kubernetes events…" });
  const bar = el("div", { class: "filter-pills", style: "margin-bottom:10px" });
  async function loadEv() {
    bar.textContent = "";
    for (const [val, lbl] of [["", "All"], ["Warning", "Warnings Only"], ["Normal", "Normal Only"]]) {
      bar.appendChild(el("button", {
        class: `filter-pill${evType === val ? " active" : ""}`,
        type: "button",
        text: lbl,
        onclick: () => { evType = val; loadEv(); },
      }));
    }
    holder.textContent = "Querying live Kubernetes events…";
    try {
      const qs = evType ? `?type=${encodeURIComponent(evType)}&limit=80` : "?limit=80";
      const res = await apiGet(`/v1/live/events/timeline${qs}`);
      const sm = res.summary || {};
      const rows = res.events || [];
      holder.textContent = "";
      holder.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
        kpiCard("Matched Events", String(sm.totalMatched || 0), `${sm.warningCount || 0} Warning · ${sm.normalCount || 0} Normal`),
      ));
      holder.appendChild(rows.length ? buildTable(["Time", "Type", "Namespace / Object", "Reason (×)", "Message"], rows.slice(0, 60).map((e) => [
        formatDate(e.timestamp),
        el("span", { class: `pill ${e.type === "Warning" ? "pill-warn" : "pill-muted"}`, text: e.type }),
        el("strong", { class: "mono", style: "font-size:11px", text: `${e.namespace}/${e.kind}/${e.object}` }),
        `${e.reason} (×${e.count})`,
        el("span", { style: "font-size:11px", text: e.message }),
      ])) : el("div", { class: "callout ok", text: "No matching Kubernetes events." }));
    } catch (e) {
      holder.textContent = "";
      holder.appendChild(renderActionableError(e));
    }
  }
  openModal("Live Kubernetes Events Timeline", el("div", {}, bar, holder), [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  loadEv();
}

async function openImageAgesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing container imagePullPolicy vs @sha256 digest pinning and pod age…" });
  openModal("Container Image PullPolicy & Freshness Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/image-ages");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Containers Scanned", String(sm.containersScanned || 0), `${sm.stalePodsOver30d || 0} pod(s) >30d old`),
      kpiCard("PullPolicy Findings", String(sm.findingsCount || 0), `Pinned+Always: ${sm.pinnedWithAlways || 0} · Mutable+IfNot: ${sm.mutableWithIfNotPresent || 0}`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "Image", "PullPolicy", "Age", "Issue"], rows.slice(0, 50).map((f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: f.image }),
      f.pullPolicy,
      `${f.ageDays}d`,
      el("span", { style: "font-size:11px", text: f.issue }),
    ])) : el("div", { class: "callout ok", text: "Optimal imagePullPolicy across every running container." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromIngestionModal() {
  const slot = el("div", { class: "card-sub", text: "Querying Prometheus ingestion rate, query load, and scrape drop counters…" });
  openModal("Prometheus Ingestion & Query Engine Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/ingestion");
    const m = res.metrics || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Ingestion Rate", m.samplesPerSec != null ? `${m.samplesPerSec} /s` : "—", `Active appenders: ${m.activeAppenders || 0}`),
      kpiCard("Query Load", m.queriesPerSec != null ? `${m.queriesPerSec} q/s` : "—", `Concurrent: ${m.concurrentQueries || 0}`),
      kpiCard("1h Drops / Out-of-Order", `${m.sampleLimitDrops1h || 0} / ${m.outOfOrderSamples1h || 0}`, `Status: ${res.status || "healthy"}`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openServiceExposureModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Services for unintended NodePort, LoadBalancer, or externalIPs bypasses…" });
  openModal("Zero-Trust Service Exposure & NodePort Bypass Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/service-ports");
    const sm = res.summary || {};
    const exp = res.exposedServices || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Services Audited", String(sm.servicesTotal || 0), `ClusterIP: ${sm.clusterIpCount || 0}`),
      kpiCard("Edge Bypass Exposure", String(sm.exposedCount || 0), sm.zeroExternalBypass ? "Zero NodePort/LB bypasses" : "Review exposed services"),
    ));
    slot.appendChild(exp.length ? buildTable(["Namespace / Service", "Type", "Ports", "NodePorts / ExternalIPs"], exp.map((s) => [
      el("strong", { class: "mono", text: `${s.namespace}/${s.service}` }),
      cellPill(s.type, "warn"),
      (s.ports || []).join(", "),
      [...(s.nodePorts || []).map(String), ...(s.externalIPs || [])].join(", ") || "—",
    ])) : el("div", { class: "callout ok", text: `100% Edge-Enforced! All ${sm.servicesTotal || 0} Services across readable namespaces use ClusterIP with zero NodePort/LoadBalancer bypasses.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openBackendLatencyModal() {
  const slot = el("div", { class: "card-sub", text: "Benchmarking live RTT across all 6 Control Plane integrations…" });
  openModal("6-Backend Real-Time Control Plane Latency Benchmark", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/status/latency");
    const sm = res.summary || {};
    const rows = res.backends || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Healthy Backends", `${sm.backendsHealthy || 0} / ${sm.backendsConfigured || 0}`, `Avg RTT: ${sm.avgRttMs ?? "—"} ms`),
      kpiCard("Max Backend RTT", sm.maxRttMs != null ? `${sm.maxRttMs} ms` : "—", formatDate(res.checkedAt)),
    ));
    slot.appendChild(buildTable(["Backend", "State", "Live RTT", "Speed Tier"], rows.map((b) => [
      cellMono(b.backend, true),
      el("span", { class: `pill ${b.healthy ? "pill-ok" : (b.configured ? "pill-err" : "pill-muted")}`, text: b.healthy ? "UP" : (b.configured ? "DOWN" : "Off") }),
      b.rttMs != null ? `${b.rttMs} ms` : "—",
      el("span", { class: `pill ${b.tier === "fast" ? "pill-ok" : (b.tier === "normal" ? "pill-muted" : "pill-warn")}`, text: b.tier }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openDnsAuditModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Pod dnsPolicy/ndots settings and CoreDNS cache efficiency…" });
  openModal("Pod DNS Policy & CoreDNS Resolution Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/network/dns-audit");
    const sm = res.summary || {};
    const cd = res.coredns || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("CoreDNS QPS / Cache", cd.qps5m != null ? `${cd.qps5m} q/s` : "—", `Cache hit: ${cd.cacheHitPct ?? "—"}%`),
      kpiCard("SERVFAIL / NXDOMAIN", `${cd.servfailRps ?? 0}/s`, `NXDOMAIN: ${cd.nxdomainRps ?? 0}/s`),
      kpiCard("Pods Audited", String(sm.podsAudited || 0), `${sm.customNdotsCount || 0} custom ndots`),
    ));
    slot.appendChild(buildTable(["DNS Policy", "Pods Count"], (res.byPolicy || []).map((p) => [
      cellMono(p.policy, true),
      String(p.count),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openConfigMapUsageModal() {
  const slot = el("div", { class: "card-sub", text: "Cross-referencing application ConfigMaps against running Pods…" });
  openModal("Application ConfigMap Usage & Orphan Detector", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/configmaps/usage");
    const sm = res.summary || {};
    const unused = res.unusedConfigMaps || [];
    const active = res.activeConfigMaps || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("App ConfigMaps", String(sm.appConfigMapsTotal || 0), `${sm.utilizationPct ?? 100}% referenced`),
      kpiCard("Active / Unused", `${sm.activeCount || 0} / ${sm.unusedCount || 0}`, unused.length ? "Review orphan candidates" : "Zero orphan ConfigMaps"),
    ));
    const rows = unused.length ? unused : active.slice(0, 30);
    slot.appendChild(el("div", { class: "card-sub", style: "font-weight:600;margin-bottom:6px", text: unused.length ? `Unreferenced Application ConfigMaps (${unused.length})` : `Active Referenced ConfigMaps (${active.length})` }));
    slot.appendChild(buildTable(["Namespace / ConfigMap", "Keys", "Referencing Pods"], rows.map((c) => [
      el("strong", { class: "mono", style: "font-size:12px", text: `${c.namespace}/${c.configMap}` }),
      String(c.keysCount),
      c.referencingPods ? `${c.referencingPods} (${(c.samplePods || []).join(", ")})` : "0 (unused)",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostMemBreakdownModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal Linux RAM, page cache, buffers, slab, and swap breakdown…" });
  openModal("Bare-Metal Linux RAM & Page-Cache Breakdown", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/memory-breakdown");
    const m = res.memory || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Workload Used / Total", `${m.usedGiB ?? 0} / ${m.totalGiB ?? 0} GiB`, `${m.usedPct ?? 0}% used · ${m.availableGiB ?? 0} GiB available`),
      kpiCard("Page Cache + Buffers", `${m.pageCacheGiB ?? 0} + ${m.buffersGiB ?? 0} GiB`, `Reclaimable Slab: ${m.slabReclaimableGiB ?? 0} GiB`),
      kpiCard("Swap / Dirty Writeback", `${m.swapUsedGiB ?? 0} / ${m.swapTotalGiB ?? 0} GiB`, `Dirty: ${m.dirtyWritebackGiB ?? 0} GiB`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openArgoGovModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Argo CD Application sync policies (automated, prune, selfHeal, ServerSideApply)…" });
  openModal("Argo CD GitOps Governance Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/argocd/governance");
    const sm = res.summary || {};
    const rows = res.applications || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg Governance Score", `${sm.avgGovernanceScore ?? 0}/100`, `${sm.applicationsTotal || 0} Argo CD apps`),
      kpiCard("Auto / Prune / SelfHeal", `${sm.automatedCount || 0} / ${sm.pruneEnabledCount || 0} / ${sm.selfHealEnabledCount || 0}`, `${sm.floatingHeadCount || 0} floating HEAD`),
    ));
    slot.appendChild(buildTable(["Application", "Target Rev", "Auto", "Prune", "SelfHeal", "SSA", "Score"], rows.map((a) => [
      cellMono(a.application, true),
      cellMono(a.targetRevision),
      a.automated ? "Yes" : "No",
      a.prune ? "Yes" : "No",
      a.selfHeal ? "Yes" : "No",
      a.serverSideApply ? "Yes" : "No",
      el("span", { class: `pill ${a.governanceScore >= 90 ? "pill-ok" : "pill-warn"} mono`, text: String(a.governanceScore) }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openCapabilitiesDirModal() {
  const slot = el("div", { class: "card-sub", text: "Indexing all Swirl Cloud Control Plane OpenAPI 3.1 endpoints by domain…" });
  openModal("Platform Capabilities Directory (OpenAPI 3.1 & MCP)", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/catalog/capabilities");
    const sm = res.summary || {};
    const rows = res.domains || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("OpenAPI 3.1 Paths", String(sm.openapiPathsTotal || 0), `${sm.domainsCount || 0} operational domains`),
      kpiCard("Read-Only / Mutating Ops", `${sm.readOnlyOperations || 0} / ${sm.mutatingOperations || 0}`, `${sm.liveMcpToolsTotal || 0} read-only live MCP tools`),
    ));
    slot.appendChild(buildTable(["Operational Domain", "Endpoints", "Read-Only (GET)", "Mutating (POST/PATCH/DEL)"], rows.map((d) => [
      el("strong", { text: d.domain }),
      String(d.endpoints),
      String(d.readOnlyOps),
      String(d.mutatingOps),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPssLabelsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Namespace Pod Security Standards (PSS) enforce/audit/warn labels…" });
  openModal("Kubernetes Namespace Pod Security Standards (PSS) Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/pss-labels");
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("App Namespaces Restricted", `${sm.appNamespacesRestrictedPct ?? 100}%`, `${sm.restrictedCount || 0} restricted · ${sm.baselineCount || 0} baseline · ${sm.privilegedCount || 0} privileged`),
      kpiCard("Unlabeled Namespaces", String(sm.unlabeledCount || 0), `${sm.namespacesTotal || 0} total namespaces`),
    ));
    slot.appendChild(buildTable(["Namespace", "Enforce", "Audit", "Warn", "Scope"], rows.map((n) => [
      cellMono(n.namespace, true),
      el("span", { class: `pill ${n.enforce === "restricted" ? "pill-ok" : (n.enforce === "unlabeled" ? "pill-warn" : "pill-muted")}`, text: n.enforce }),
      n.audit,
      n.warn,
      n.isAppNamespace ? "App" : "Platform",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openSilencesAuditModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Alertmanager silences for forgotten long-term (>30d) rules and 24h expirations…" });
  openModal("Alertmanager Silence Hygiene & Expiry Radar", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/silences-audit");
    const sm = res.summary || {};
    const rows = res.silences || [];
    slot.textContent = "";
    if (!res.available) {
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "Alertmanager not configured." }));
      return;
    }
    renderAuditKpiTable(slot, [kpiCard("Active Silences", String(sm.activeCount || 0), `${sm.expiringWithin24h || 0} expiring <24h`), kpiCard("Long-Term (>30d) Risk", String(sm.longTermOver30d || 0), `${sm.expiredHistoryCount || 0} expired in history`)], ["ID", "Author", "Matchers", "Duration", "Remaining", "Comment"], rows, (s) => [
      cellMono(s.id),
      s.createdBy || "—",
      el("span", { class: "mono", style: "font-size:11px", text: (s.matchers || []).join(", ") }),
      el("span", { class: `pill ${s.longTermRisk ? "pill-warn" : "pill-muted"}`, text: `${s.durationDays}d` }),
      `${s.remainingHours}h`,
      el("span", { style: "font-size:11px", text: s.comment }),
    ], "Zero active Alertmanager silences — all alerts route unmuted.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openDeployStrategiesModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Deployment rollout strategies, maxUnavailable, and revisionHistoryLimit…" });
  openModal("Deployment Rollout Strategy & Zero-Downtime Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/strategies");
    const sm = res.summary || {};
    const rows = res.deployments || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("RollingUpdate / Recreate", `${sm.rollingUpdateCount || 0} / ${sm.recreateCount || 0}`, `${sm.deploymentsTotal || 0} Deployments`),
      kpiCard("Zero-Downtime Safe", String(sm.zeroDowntimeCount || 0), `${sm.highRevisionLimitCount || 0} with revHistory > 10`),
    ));
    slot.appendChild(buildTable(["Namespace / Deployment", "Replicas", "Strategy", "maxUnavail / Surge", "RevLimit", "Zero-DT"], rows.slice(0, 60).map((d) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${d.namespace}/${d.deployment}` }),
      String(d.replicas),
      d.strategy,
      `${d.maxUnavailable} / ${d.maxSurge}`,
      String(d.revisionHistoryLimit),
      el("span", { class: `pill ${d.zeroDowntimeSafe ? "pill-ok" : "pill-warn"}`, text: d.zeroDowntimeSafe ? "Safe" : "Risk" }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openCronJobDurationsModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling CronJob execution durations and activeDeadlineSeconds guards…" });
  openModal("CronJob Execution Duration & Deadline Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cronjobs/durations");
    const sm = res.summary || {};
    const rows = res.cronjobs || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("CronJobs / Max Duration", `${sm.cronjobsTotal || 0}`, `Slowest: ${sm.maxDurationSeconds ?? 0}s (${sm.slowOver300sCount || 0} >5m)`),
      kpiCard("Missing Deadline Guard", String(sm.missingDeadlineCount || 0), "activeDeadlineSeconds"),
    ));
    slot.appendChild(buildTable(["Namespace / CronJob", "Schedule", "Last Status", "Duration", "Deadline"], rows.map((c) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${c.namespace}/${c.cronjob}` }),
      el("span", { class: "mono", style: "font-size:11px", text: c.schedule }),
      el("span", { class: `pill ${c.lastJobStatus === "succeeded" ? "pill-ok" : (c.lastJobStatus === "failed" ? "pill-err" : "pill-muted")}`, text: c.lastJobStatus }),
      c.lastDurationSeconds != null ? `${c.lastDurationSeconds}s` : "—",
      c.activeDeadlineSeconds != null ? `${c.activeDeadlineSeconds}s` : "unset",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openSloSummaryModal() {
  const slot = el("div", { class: "card-sub", text: "Computing live SLA attainment and 99.9% monthly error budget…" });
  openModal("Executive SLA & 99.9% Monthly Error-Budget Dashboard", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/slo/summary");
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("24h Edge Availability SLI", `${sm.edgeAvailability24hPct ?? 100}%`, `Target: ${res.sloTargetPct || 99.9}%`),
      kpiCard("6h Synthetic Probes", `${sm.syntheticProbe6hPct ?? 100}%`, `K3s API SLI: ${sm.k3sApiErrorFreePct ?? 100}%`),
      kpiCard("Remaining Monthly Budget", `${sm.remainingMonthlyBudgetMin ?? 43.2} min`, `of ${res.monthlyBudgetMinutes || 43.2} min/mo`),
    ));
    slot.appendChild(el("div", { class: `callout ${sm.meetingSlo ? "ok" : "warn"}`, text: sm.meetingSlo ? "All live SLIs are meeting or exceeding the 99.9% monthly SLO target." : "One or more SLIs are below target — inspect Traefik errors and synthetic probes." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWorkloadStabilityModal() {
  const slot = el("div", { class: "card-sub", text: "Computing live stability scores (0-100) across Deployments, StatefulSets, and DaemonSets…" });
  openModal("Workload Uptime Stability Leaderboard", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/stability");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg Stability Score", `${sm.avgStabilityScore ?? 100}/100`, `${sm.perfect100Count || 0} / ${sm.workloadsTotal || 0} at 100/100`),
      kpiCard("Volatile (<80)", String(sm.volatileUnder80Count || 0), sm.volatileUnder80Count ? "Inspect restarts" : "Zero volatile workloads"),
    ));
    slot.appendChild(buildTable(["Namespace / Workload", "Ready", "Restarts", "Stability"], rows.slice(0, 50).map((w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      w.ready,
      String(w.restarts),
      el("span", { class: `pill ${w.stabilityScore === 100 ? "pill-ok" : (w.stabilityScore >= 80 ? "pill-warn" : "pill-err")} mono`, text: String(w.stabilityScore) }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostFilesystemsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing bare-metal Linux block filesystems for disk space % and inode exhaustion %…" });
  openModal("Bare-Metal Filesystems Space & Inode Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/filesystems");
    const sm = res.summary || {};
    const rows = res.filesystems || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Peak Disk Space", `${sm.maxSpaceUsedPct ?? 0}%`, `${sm.mountsCount || 0} mounted block filesystems`), kpiCard("Peak Inode Usage", `${sm.maxInodeUsedPct ?? 0}%`, `${sm.criticalCount || 0} critical (>=85%)`)], ["Mountpoint", "FS", "Used / Size GiB", "Space %", "Inodes %", "Status"], rows, (f) => [
      cellMono(f.mountpoint, true),
      f.fstype,
      `${f.usedGiB} / ${f.sizeGiB}`,
      `${f.spaceUsedPct}%`,
      `${f.inodeUsedPct}%`,
      el("span", { class: `pill ${f.status === "healthy" ? "pill-ok" : (f.status === "watch" ? "pill-warn" : "pill-err")}`, text: f.status }),
    ], "No block filesystem metrics reported.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openCertIssuersModal() {
  const slot = el("div", { class: "card-sub", text: "Grouping cert-manager Certificates by ClusterIssuer/Issuer…" });
  openModal("Cert-Manager Certificate Issuers & Renewal Runway", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/certificates/issuers");
    const sm = res.summary || {};
    const rows = res.issuers || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Certificates Ready", `${sm.readyCount || 0} / ${sm.certificatesTotal || 0}`, `${sm.issuersCount || 0} issuer(s)`), kpiCard("Min Expiry Runway", sm.minDaysRemaining != null ? `${sm.minDaysRemaining}d` : "—", `${sm.notReadyCount || 0} not ready`)], ["Issuer", "Certificates", "Ready", "Min Days Left"], rows, (i) => [
      cellMono(i.issuer, true),
      String(i.certificatesCount),
      String(i.readyCount),
      i.minDaysRemaining != null ? `${i.minDaysRemaining}d` : "—",
    ], "No cert-manager Certificates found.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertCoverageModal() {
  const slot = el("div", { class: "card-sub", text: "Categorizing Prometheus alerting rules by operational domain and severity…" });
  openModal("Prometheus Alerting Rule Coverage by Domain", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/coverage");
    const sm = res.summary || {};
    const rows = res.domains || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Total Alert Rules", String(sm.alertRulesTotal || 0), `${sm.domainsCovered || 0} domains covered`),
      kpiCard("Severity Split", `${sm.criticalRules || 0} crit / ${sm.warningRules || 0} warn`, `${sm.infoRules || 0} info`),
    ));
    slot.appendChild(buildTable(["Operational Domain", "Total Rules", "Critical", "Warning", "Info"], rows.map((d) => [
      el("strong", { text: d.domain }),
      String(d.rulesCount),
      String(d.critical),
      String(d.warning),
      String(d.info),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openObsCoverageModal() {
  const slot = el("div", { class: "card-sub", text: "Checking end-to-end Observability Pipeline health across Metrics, Logs, Alerts, and Probes…" });
  openModal("End-to-End Observability Pipeline Health Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/observability/coverage");
    const sm = res.summary || {};
    const rows = res.pillars || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Observability Coverage", `${sm.coveragePct ?? 0}%`, `${sm.pillarsHealthy || 0} / ${sm.pillarsTotal || 0} pillars healthy`),
      kpiCard("Pipeline Status", String(sm.status || "unknown").toUpperCase(), formatDate(res.checkedAt)),
    ));
    slot.appendChild(buildTable(["Observability Pillar", "State", "Live Telemetry"], rows.map((p) => [
      el("strong", { text: p.pillar }),
      el("span", { class: `pill ${p.healthy ? "pill-ok" : "pill-err"}`, text: p.healthy ? "Healthy" : "Degraded" }),
      el("span", { class: "mono", style: "font-size:12px", text: p.detail }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openInitContainersModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling Pod initContainer execution durations and exit codes…" });
  openModal("Pod InitContainer Startup Bottleneck Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/init-containers");
    const sm = res.summary || {};
    const rows = res.initContainers || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("InitContainers", String(sm.initContainersTotal || 0), `${sm.nonZeroExits || 0} non-zero exit(s)`),
      kpiCard("Avg / Max Duration", `${sm.avgDurationSeconds ?? 0}s`, `Slowest: ${sm.maxDurationSeconds ?? 0}s`),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Pod", "InitContainer", "Duration", "Exit Code", "Restarts"], rows.slice(0, 50).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}` }),
      cellMono(r.initContainer),
      r.durationSeconds != null ? `${r.durationSeconds}s` : "—",
      el("span", { class: `pill ${r.exitCode === 0 ? "pill-ok" : "pill-warn"} mono`, text: r.exitCode != null ? String(r.exitCode) : "—" }),
      String(r.restarts),
    ])) : el("div", { class: "callout info", text: "No initContainers found across running pods." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostNicsModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal physical/bond/wireguard NIC link speeds and 5m Mbps throughput…" });
  openModal("Bare-Metal Host NIC Throughput & Drops Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/nics");
    const sm = res.summary || {};
    const rows = res.interfaces || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Host Interfaces UP", `${sm.upCount || 0} / ${sm.interfacesCount || 0}`, `24h Drops: ${sm.totalDrops24h || 0}`),
      kpiCard("Total Throughput (5m)", `${sm.totalThroughputMbps ?? 0} Mbps`, "Physical + Tunnel NICs"),
    ));
    slot.appendChild(buildTable(["Interface", "State", "Link Speed", "RX Mbps", "TX Mbps", "24h Drops"], rows.map((n) => [
      cellMono(n.device, true),
      el("span", { class: `pill ${n.up ? "pill-ok" : "pill-muted"}`, text: n.up ? "UP" : "DOWN" }),
      n.speedMbps ? `${n.speedMbps} Mbps` : "virtual",
      String(n.rxMbps),
      String(n.txMbps),
      String(n.drops24h),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openArgoUnmanagedModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning workloads for missing Argo CD tracking annotations (Shadow-IT detector)…" });
  openModal("Argo CD GitOps Coverage & Shadow-IT Detector", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/argocd/unmanaged");
    const sm = res.summary || {};
    const rows = res.unmanaged || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("GitOps Coverage", `${sm.gitopsCoveragePct ?? 100}%`, `${sm.gitopsManaged || 0} / ${sm.workloadsTotal || 0} workloads tracked`), kpiCard("Unmanaged Workloads", String(sm.unmanagedCount || 0), sm.unmanagedCount ? "Review below" : "100% GitOps-managed")], ["Namespace / Workload", "Managed-By Label", "Created"], rows, (u) => [
      el("strong", { class: "mono", style: "font-size:12px", text: `${u.namespace}/${u.kind}/${u.name}` }),
      u.managedBy,
      formatDate(u.createdAt),
    ], "100% GitOps-Managed! Every Deployment, StatefulSet, and DaemonSet carries GitOps tracking.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openVaultMountsModal() {
  const slot = el("div", { class: "card-sub", text: "Querying HashiCorp Vault live engine telemetry (leases, tokens, goroutines, audit failures)…" });
  openModal("HashiCorp Vault Engine & Lease Telemetry", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/vault/mounts");
    const tlm = res.telemetry || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Vault Seal / Active", tlm.unsealed ? "Unsealed" : "Check", tlm.active ? "Active leader" : "Standby / unknown"),
      kpiCard("Active Leases / Tokens", String(tlm.activeLeases ?? "—"), `Tokens: ${tlm.tokenCount ?? "—"}`),
      kpiCard("Audit Failures / Goroutines", String(tlm.auditFailures ?? 0), `Goroutines: ${tlm.goroutines ?? "—"} · Encryptions: ${tlm.barrierEncryptions ?? "—"}`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openSidecarOverheadModal() {
  const slot = el("div", { class: "card-sub", text: "Analyzing multi-container Pod sidecar CPU & RAM request overhead…" });
  openModal("Multi-Container Pod Sidecar Overhead Analyzer", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/sidecars");
    const sm = res.summary || {};
    const rows = res.multiContainerPods || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Multi-Container Pods", String(sm.multiContainerPods || 0), `${sm.totalSidecars || 0} sidecar container(s)`), kpiCard("Sidecar CPU / RAM Req", `${sm.totalSidecarCpuReqCores ?? 0}c`, `${sm.totalSidecarMemReqGiB ?? 0} GiB RAM`)], ["Namespace / Pod", "Primary", "Sidecars", "CPU Req", "RAM Req"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      el("span", { class: "mono", style: "font-size:11px", text: p.primaryContainer }),
      el("span", { class: "mono", style: "font-size:11px", text: (p.sidecars || []).join(", ") }),
      `${p.sidecarCpuReqCores}c`,
      `${p.sidecarMemReqGiB} GiB`,
    ], "No multi-container sidecar Pods detected.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openScrapeAnnotationsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning running Pods and Services for prometheus.io/scrape annotations…" });
  openModal("Prometheus Auto-Discovery Scrape Annotations", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/scrape-annotations");
    const sm = res.summary || {};
    const rows = res.targets || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Annotated Targets", String(sm.annotatedTargetsTotal || 0), `${sm.annotatedPods || 0} pods · ${sm.annotatedServices || 0} services`),
    ));
    slot.appendChild(rows.length ? buildTable(["Kind", "Namespace / Name", "Port", "Path"], rows.slice(0, 60).map((r) => [
      r.kind,
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.name}` }),
      cellMono(r.port),
      cellMono(r.path),
    ])) : el("div", { class: "callout info", text: "No prometheus.io/scrape annotations found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openOvercommitModal() {
  const slot = el("div", { class: "card-sub", text: "Computing cluster CPU and RAM request/limit overcommit ratios against allocatable node capacity…" });
  openModal("Cluster CPU & Memory Overcommit Ratio Auditor", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cluster/overcommit");
    const o = res.overcommit || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("CPU Requests / Limits", `${o.cpuRequestPct ?? 0}% / ${o.cpuLimitOvercommitPct ?? 0}%`, `${o.requestedCpuCores ?? 0}c req · ${o.limitedCpuCores ?? 0}c lim / ${o.allocatableCpuCores ?? 0}c`),
      kpiCard("RAM Requests / Limits", `${o.memRequestPct ?? 0}% / ${o.memLimitOvercommitPct ?? 0}%`, `${o.requestedMemGiB ?? 0} req · ${o.limitedMemGiB ?? 0} lim / ${o.allocatableMemGiB ?? 0} GiB`),
    ));
    slot.appendChild(el("div", { class: `callout ${res.status === "healthy" ? "ok" : "warn"}`, text: `Evaluated ${o.podsCounted || 0} active pods — overall cluster overcommit status: ${String(res.status || "healthy").toUpperCase()}.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openShutdownSafetyModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Deployments & StatefulSets for terminationGracePeriodSeconds and preStop hooks…" });
  openModal("Workload Graceful Shutdown & PreStop Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/shutdown-safety");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("PreStop Hook Coverage", `${sm.preStopCoveragePct ?? 0}%`, `${sm.withPreStopCount || 0} / ${sm.workloadsTotal || 0} workloads`),
      kpiCard("Short Grace (<15s)", String(sm.shortGraceUnder15s || 0), "terminationGracePeriodSeconds"),
    ));
    slot.appendChild(buildTable(["Namespace / Workload", "Grace Period", "PreStop Hook"], rows.slice(0, 60).map((w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      `${w.terminationGracePeriodSeconds}s`,
      el("span", { class: `pill ${w.hasPreStopHook ? "pill-ok" : "pill-muted"}`, text: w.hasPreStopHook ? "Configured" : "None" }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openGitLabHygieneModal() {
  const slot = el("div", { class: "card-sub", text: "Checking GitLab repository visibility and zero-public-leak compliance…" });
  openModal("GitLab Repository Visibility & Privacy Hygiene", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/gitlab/hygiene");
    if (!res.available) {
      slot.textContent = "";
      slot.appendChild(el("div", { class: "callout warn", text: res.reason || "GitLab API not configured." }));
      return;
    }
    const sm = res.summary || {};
    const rows = res.projects || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Projects Audited", String(sm.projectsTotal || 0), `${sm.archivedCount || 0} archived`),
      kpiCard("Public Exposure Leaks", String(sm.publicExposureCount || 0), sm.privateOnlyCompliant ? "100% Private/Internal" : "Review public repos!"),
    ));
    slot.appendChild(buildTable(["Project", "Visibility", "Default Branch", "Last Activity"], rows.map((p) => [
      cellMono(p.project, true),
      el("span", { class: `pill ${p.visibility === "public" ? "pill-err" : "pill-ok"}`, text: p.visibility }),
      cellMono(p.defaultBranch),
      formatDate(p.lastActivityAt),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPlatformCertModal() {
  const slot = el("div", { class: "card-sub", text: "Issuing SHA-256 Sovereign Cloud Platform Readiness Certificate…" });
  let cachedMd = "";
  openModal("Swirl Sovereign Cloud — Platform Readiness Certificate", slot, [
    el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Copy Certificate Markdown", onclick: () => { if (cachedMd) copyText(cachedMd, "Platform Readiness Certificate"); } }),
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/platform/certificate");
    cachedMd = res.markdown || "";
    const sf = res.surface || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Control Plane Surface", `${sf.openapiPaths || 404} OpenAPI`, `${sf.liveMcpTools || 214} read-only live MCP tools`),
      kpiCard("SHA-256 Digest", String(res.integritySha256 || "").slice(0, 14) + "…", formatDate(res.checkedAt)),
    ));
    slot.appendChild(el("pre", { class: "mono", style: "font-size:11px;padding:12px;background:var(--bg-elev);border-radius:8px;overflow:auto;max-height:280px", text: cachedMd }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openNodesDetailModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Kubernetes Node conditions, taints, kernel, runtime, and allocatable capacity…" });
  openModal("Deep Kubernetes Node Conditions & Hardware Inspector", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cluster/nodes/detail");
    const sm = res.summary || {};
    const rows = res.nodes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Nodes Ready", `${sm.nodesReady || 0} / ${sm.nodesTotal || 0}`, `${sm.nodesWithPressure || 0} with pressure`),
      kpiCard("Tainted Nodes", String(sm.taintedNodes || 0), "Scheduling governance"),
    ));
    slot.appendChild(buildTable(["Node", "Kubelet / Kernel", "Runtime / OS", "Alloc / Cap CPU", "Alloc / Cap RAM", "Max Pods", "Taints"], rows.map((n) => [
      cellMono(n.name, true),
      el("span", { class: "mono", style: "font-size:11px", text: `${n.kubeletVersion} · ${n.kernelVersion}` }),
      el("span", { style: "font-size:11px", text: `${n.containerRuntime} · ${n.osImage}` }),
      `${n.allocatableCpu} / ${n.capacityCpu}c`,
      `${n.allocatableMemGiB} / ${n.capacityMemGiB} GiB`,
      String(n.maxPods),
      (n.taints || []).join(", ") || "none",
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openImageTagsModal() {
  const slot = el("div", { class: "card-sub", text: "Classifying running container image tags for immutability…" });
  openModal("Container Image Tag Immutability & Floating Tag Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/image-tags");
    const sm = res.summary || {};
    const rows = res.images || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Digest-Pinned Immutable", `${sm.immutablePct ?? 100}%`, `${sm.digestPinnedCount || 0} / ${sm.uniqueImagesTotal || 0} images`),
      kpiCard("Floating Risk Tags", String(sm.floatingRiskCount || 0), `${sm.semverUnpinnedCount || 0} semver unpinned`),
    ));
    slot.appendChild(buildTable(["Image", "Tag", "Classification", "Containers"], rows.slice(0, 60).map((i) => [
      el("span", { class: "mono", style: "font-size:11px", text: i.image }),
      cellMono(i.tag),
      el("span", { class: `pill ${i.classification === "digest-pinned" ? "pill-ok" : (i.classification === "floating" ? "pill-err" : "pill-warn")}`, text: i.classification }),
      String(i.containers),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertsDeliveryModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling 24h Alertmanager notification delivery and failure rates…" });
  openModal("Alertmanager 24h Notification Delivery Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/delivery");
    const sm = res.summary || {};
    const rows = res.integrations || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("24h Delivery Success", `${sm.deliverySuccessPct ?? 100}%`, `${sm.totalSent24h || 0} sent · ${sm.totalFailed24h || 0} failed`), kpiCard("Active Channels", String(sm.integrationsCount || 0), "Alertmanager integrations")], ["Integration", "Sent 24h", "Failed 24h", "Success %"], rows, (r) => [
      cellMono(r.integration, true),
      String(r.sent24h),
      String(r.failed24h),
      el("span", { class: `pill ${r.failed24h === 0 ? "pill-ok" : "pill-err"}`, text: `${r.successRatePct}%` }),
    ], "No notification deliveries recorded in the last 24h.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHaPostureModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Deployment & StatefulSet High-Availability posture…" });
  openModal("Workload High-Availability (HA) & Anti-Affinity Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/ha-posture");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Avg HA Score", `${sm.avgHaScore ?? 0}/100`, `${sm.multiReplicaCount || 0} / ${sm.workloadsTotal || 0} multi-replica`),
      kpiCard("Readiness / Spread", `${sm.withReadinessProbe || 0} probe`, `${sm.withSpreadOrAntiAffinity || 0} spread/anti-affinity`),
    ));
    slot.appendChild(buildTable(["Namespace / Workload", "Replicas", "ReadinessProbe", "Spread/AntiAff", "HA Score"], rows.slice(0, 60).map((w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      String(w.replicas),
      w.hasReadinessProbe ? "Yes" : "No",
      w.hasAntiAffinityOrSpread ? "Yes" : "No",
      el("span", { class: `pill ${w.haScore >= 70 ? "pill-ok" : "pill-muted"} mono`, text: String(w.haScore) }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openEmptyDirAuditModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Pod emptyDir volumes for missing sizeLimit and RAM tmpfs usage…" });
  openModal("Pod EmptyDir SizeLimit & Tmpfs Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/emptydir-audit");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("EmptyDir Bounded %", `${sm.boundedPct ?? 100}%`, `${sm.boundedCount || 0} bounded · ${sm.unboundedCount || 0} unbounded`),
      kpiCard("Memory Tmpfs Volumes", String(sm.memoryTmpfsCount || 0), `${sm.emptyDirTotal || 0} total emptyDir`),
    ));
    slot.appendChild(buildTable(["Namespace / Pod", "Volume", "Medium", "SizeLimit"], rows.slice(0, 60).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${v.namespace}/${v.pod}` }),
      cellMono(v.volume),
      v.medium,
      el("span", { class: `pill ${v.bounded ? "pill-ok" : "pill-warn"} mono`, text: v.sizeLimit }),
    ])));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRateLimitsRadarModal() {
  const slot = el("div", { class: "card-sub", text: "Querying 24h Traefik 401/403 auth-denial and 429 rate-limit hotspots…" });
  openModal("24h Traefik 401/403 & 429 Rate-Limit Radar", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/rate-limits");
    const sm = res.summary || {};
    const rows = res.services || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("24h 429 Rate-Limits", String(sm.total429_24h || 0), `${sm.servicesAffected || 0} service(s)`), kpiCard("24h 401 / 403 Denials", `${sm.total401_24h || 0} / ${sm.total403_24h || 0}`, "Edge auth & WAF")], ["Traefik Service", "401", "403", "429", "Total"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: r.service }),
      String(r.code401), String(r.code403),
      el("span", { class: `pill ${r.code429 > 0 ? "pill-warn" : "pill-ok"} mono`, text: String(r.code429) }),
      String(r.total),
    ], "Zero 401/403/429 responses recorded in the last 24h.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openEnvHygieneModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Deployment/StatefulSet env specs for secret-like literal keys (zero values read)…" });
  openModal("Zero-Secret Env Hygiene & Secret-in-Literal Scanner", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/env-complexity");
    const sm = res.summary || {};
    const sus = res.suspiciousLiterals || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Env Keys Scanned", String(sm.totalEnvKeys || 0), `${sm.workloadsScanned || 0} workloads · ${sm.secretKeyRefs || 0} secretKeyRef`),
      kpiCard("Secret-Like Literals", String(sm.suspiciousLiteralCount || 0), sm.cleanBill ? "100% Clean Bill" : "Migrate to Vault/ESO!"),
    ));
    slot.appendChild(sus.length ? buildTable(["Namespace / Workload", "Container", "Key Name", "Finding"], sus.map((s) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${s.namespace}/${s.workload}` }),
      cellMono(s.container),
      el("span", { class: "pill pill-err mono", text: s.keyName }),
      el("span", { style: "font-size:11px", text: s.issue }),
    ])) : el("div", { class: "callout ok", text: `Zero hardcoded secret-like env keys found across all ${sm.totalEnvKeys || 0} environment keys!` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromChurnModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling Prometheus TSDB 1h series creation/removal churn and symbol table…" });
  openModal("Prometheus TSDB 1h Series Churn Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/churn");
    const c = res.churn || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("1h Created / Removed", `${c.seriesCreated1h || 0} / ${c.seriesRemoved1h || 0}`, `Net delta: ${c.netDelta1h >= 0 ? "+" : ""}${c.netDelta1h || 0}`),
      kpiCard("Symbol Table / 24h GC", c.symbolTableMiB != null ? `${c.symbolTableMiB} MiB` : "—", `${c.headGcRuns24h || 0} head GC run(s)`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostTimeSyncModal() {
  const slot = el("div", { class: "card-sub", text: "Verifying bare-metal NTP/Chrony clock sync offset and host uptime…" });
  openModal("Bare-Metal NTP Clock Sync & Uptime Verification", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/time-sync");
    const c = res.clock || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("NTP Sync Status", c.ntpSynced ? "Synchronized" : "Check NTP", `Status: ${res.status || "unknown"}`),
      kpiCard("Clock Offset / Uptime", c.offsetMs != null ? `${c.offsetMs} ms` : "—", c.uptimeDays != null ? `Host uptime: ${c.uptimeDays}d` : "—"),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openExecPulseModal() {
  openLiveAuditModal("Swirl Cloud Executive Platform Pulse", "Reading live Executive Platform Pulse…", "/v1/live/executive/pulse", "exec-pulse", (slot, res) => {
    const p = res.pulse || {};
    const sf = res.surface || {};
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Overall Pulse", String(res.status || "green").toUpperCase(), `${sf.openapiPaths || 455} OpenAPI · ${sf.liveMcpTools || 265} MCP`),
      kpiCard("Nodes & Pods", `${p.nodesReady || "—"} nodes`, `${p.podReadinessPct ?? 100}% ready (${p.unreadyPods || 0} unready)`),
      kpiCard("Security & Routing", `${p.secretInEnvLeaks || 0} env leaks`, `${p.brokenIngressRoutes || 0} broken routes`),
    ));
  });
}

async function openContainerPortsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning running Pods for exposed container ports and hostPort bindings…" });
  openModal("Container Ports & HostPort Bypass Inventory", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/container-ports");
    const sm = res.summary || {};
    const hps = res.hostPorts || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Container Ports", String(sm.portsTotal || 0), "Active pod specs"),
      kpiCard("HostPort Bindings", String(sm.hostPortCount || 0), sm.zeroHostPortBypass ? "Zero hostPort bypass" : "Review hostPort bindings"),
    ));
    slot.appendChild(hps.length ? buildTable(["Namespace / Pod", "Container", "ContainerPort", "HostPort"], hps.map((p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.pod}` }),
      cellMono(p.container),
      `${p.containerPort}/${p.protocol}`,
      el("span", { class: "pill pill-warn mono", text: String(p.hostPort) }),
    ])) : el("div", { class: "callout ok", text: `Zero hostPort bindings across all ${sm.portsTotal || 0} running container ports.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openWorkloadLabelsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing workload app/part-of ownership labels…" });
  openModal("Workload Standard Label & Ownership Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/labels-audit");
    const sm = res.summary || {};
    const rows = res.missingLabels || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("App Labeled %", `${sm.appLabeledPct ?? 100}%`, `${sm.workloadsTotal || 0} workloads`), kpiCard("Part-Of / Instance %", `${sm.partOfLabeledPct ?? 100}%`, `${sm.incompleteCount || 0} incomplete`)], ["Namespace / Workload", "App Label", "Part-Of / Instance"], rows, (w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      w.hasAppLabel ? "Yes" : "Missing",
      w.hasPartOfOrInstance ? "Yes" : "Missing",
    ], "100% of workloads carry standard app and ownership labels.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostCpuBreakdownModal() {
  const slot = el("div", { class: "card-sub", text: "Querying 5m Linux CPU mode breakdown (user, system, iowait, steal, idle)…" });
  openModal("Bare-Metal Linux CPU Mode Breakdown", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/cpu-breakdown");
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Total Busy / Idle", `${sm.busyPct ?? 0}% / ${sm.idlePct ?? 0}%`, "5m cluster average"),
      kpiCard("User / System", `${sm.userPct ?? 0}% / ${sm.systemPct ?? 0}%`, `IOWait: ${sm.iowaitPct ?? 0}% · Steal: ${sm.stealPct ?? 0}%`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openBurstRatiosModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning running containers for extreme (>=4x) limit-to-request burst ratios…" });
  openModal("Container Limit-to-Request Burst Ratio Audit (>=4x)", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/burst-ratios");
    const sm = res.summary || {};
    const rows = res.highBurst || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("High-Burst (>=4x)", String(sm.highBurstOver4xCount || 0), `of ${sm.containersScanned || 0} containers`), kpiCard("Peak Burst Ratio", `${sm.maxBurstRatio ?? 1}x`, "Limit / Request")], ["Namespace / Pod / Container", "CPU Burst", "RAM Burst", "Max"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}:${r.container}` }),
      r.cpuBurstRatio != null ? `${r.cpuBurstRatio}x` : "—",
      r.memBurstRatio != null ? `${r.memBurstRatio}x` : "—",
      el("span", { class: `pill ${r.maxRatio >= 10 ? "pill-err" : "pill-warn"} mono`, text: `${r.maxRatio}x` }),
    ], "All containers have well-proportioned (<4x) CPU and Memory burst ratios.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAuditVelocityModal() {
  const slot = el("div", { class: "card-sub", text: "Computing durable SQLite audit_events velocity (24h/7d/30d)…" });
  openModal("Platform Audit Ledger Velocity & Top Actions", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/audit/velocity");
    const sm = res.summary || {};
    const rows = res.topActions || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("24h / 7d / 30d Events", `${sm.events24h || 0} / ${sm.events7d || 0} / ${sm.events30d || 0}`, `Total ledger: ${sm.totalEvents || 0}`), kpiCard("Denied Actions (30d)", String(sm.denied30d || 0), "Append-only RBAC enforcement")], ["Action", "Total Count"], rows, (a) => [
      cellMono(a.action, true),
      String(a.count),
    ], "No audit events recorded yet.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPdbSafetyModal() {
  const slot = el("div", { class: "card-sub", text: "Simulating node drain safety across all PodDisruptionBudgets…" });
  openModal("PodDisruptionBudget (PDB) Drain Safety Simulator", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/pdb-safety");
    const sm = res.summary || {};
    const rows = res.pdbs || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Total PDBs", String(sm.pdbsTotal || 0), sm.drainSafe ? "Node drain safe" : "Drain blockers detected"), kpiCard("Drain Blockers (Allowed=0)", String(sm.drainBlockersCount || 0), "Disruptions allowed == 0")], ["Namespace / PDB", "Healthy / Desired", "Allowed", "Status"], rows, (p) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${p.namespace}/${p.name}` }),
      `${p.currentHealthy} / ${p.desiredHealthy} (exp ${p.expectedPods})`,
      String(p.disruptionsAllowed),
      el("span", { class: `pill ${p.drainBlocker ? "pill-warn" : "pill-ok"}`, text: p.drainBlocker ? "Blocker" : "Safe" }),
    ], "No PodDisruptionBudgets configured; node drains are unblocked.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openStorageAttachmentsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Longhorn volume attachment states, robustness, and backup freshness…" });
  openModal("Longhorn Volume Attachments & Backup Freshness", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/attachments");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Attached / Detached", `${sm.attachedCount || 0} / ${sm.detachedCount || 0}`, `of ${sm.volumesTotal || 0} volumes`),
      kpiCard("Degraded / No Backup", `${sm.degradedCount || 0} / ${sm.withoutBackupCount || 0}`, "Replica & backup posture"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / PVC", "State / Robustness", "Actual / Size", "Last Backup"], rows.slice(0, 40).map((v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${v.namespace || "-"}/${v.pvc || v.name}` }),
      el("span", { class: `pill ${v.robustness === "healthy" ? "pill-ok" : "pill-warn"}`, text: `${v.state} · ${v.robustness}` }),
      `${v.actualGiB} / ${v.sizeGiB} GiB`,
      el("span", { class: "mono", style: "font-size:11px", text: v.lastBackupAt || "never" }),
    ])) : el("div", { class: "callout info", text: "No Longhorn volumes reported." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromRuleLatencyModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling Prometheus recording & alerting rule group evaluation latencies…" });
  openModal("Prometheus Rule Group Evaluation Latency", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/rule-latency");
    const sm = res.summary || {};
    const rows = res.groups || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Slowest Rule Group", `${sm.maxDurationMs ?? 0} ms`, `${sm.groupsSampled || 0} groups sampled`), kpiCard("Overruns / Eval Failures", `${sm.intervalOverruns || 0} / ${sm.evalFailuresTotal || 0}`, "Interval health")], ["Rule Group", "Last Eval Duration"], rows, (g) => [
      el("strong", { class: "mono", style: "font-size:11px", text: g.ruleGroup }),
      el("span", { class: "mono", text: `${g.durationMs} ms` }),
    ], "No rule group latency metrics available.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openTlsPostureModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Ingress TLS termination and Traefik security middlewares…" });
  openModal("Ingress TLS & Traefik Security Middleware Posture", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/tls-posture");
    const sm = res.summary || {};
    const rows = res.ingresses || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("TLS Coverage", `${sm.tlsCoveragePct ?? 100}%`, `${sm.tlsProtectedCount || 0} / ${sm.ingressesTotal || 0} Ingresses`),
      kpiCard("With Middlewares", String(sm.withMiddlewaresCount || 0), "Auth / HSTS / Rate-limit"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Ingress", "Hosts", "TLS", "Middlewares"], rows.slice(0, 50).map((i) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${i.namespace}/${i.name}` }),
      el("span", { class: "mono", style: "font-size:11px", text: (i.hosts || []).join(", ") }),
      el("span", { class: `pill ${i.hasTls ? "pill-ok" : "pill-warn"}`, text: i.hasTls ? "HTTPS" : "HTTP" }),
      el("span", { class: "mono", style: "font-size:11px", text: (i.middlewares || []).join(", ") || "—" }),
    ])) : el("div", { class: "callout info", text: "No Ingresses found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openRestartVelocityModal() {
  const slot = el("div", { class: "card-sub", text: "Checking 1h and 24h container restart velocity across all namespaces…" });
  openModal("Container Restart & Crash-Loop Velocity Watchdog", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/restart-velocity");
    const sm = res.summary || {};
    const rows = res.containers || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Restarts (1h / 24h)", `${sm.totalRestarts1h || 0} / ${sm.totalRestarts24h || 0}`, sm.activeCrashVelocity ? "Active restarts in 1h" : "Zero restarts in last hour"), kpiCard("Containers Restarted (24h)", String(sm.restartingContainers24h || 0), "Across all namespaces")], ["Namespace / Pod / Container", "1h Restarts", "24h Restarts"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}:${r.container}` }),
      el("span", { class: `pill ${r.restarts1h > 0 ? "pill-err" : "pill-ok"} mono`, text: String(r.restarts1h) }),
      cellMono(String(r.restarts24h)),
    ], "Zero container restarts detected across the entire cluster in the last 24 hours.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openCoreDnsHealthModal() {
  const slot = el("div", { class: "card-sub", text: "Querying live CoreDNS QPS, response rcodes, and p99 resolution latency…" });
  openModal("CoreDNS Live Health & Latency", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/network/coredns-health");
    const sm = res.summary || {};
    const rcs = Object.entries(res.rcodes || {}).sort((a, b) => b[1] - a[1]);
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("DNS QPS / p99", `${sm.qps ?? 0} q/s`, sm.p99LatencyMs != null ? `p99: ${sm.p99LatencyMs} ms` : "p99: —"),
      kpiCard("SERVFAIL / NXDOMAIN", `${sm.servfailPerSec ?? 0} / ${sm.nxdomainPerSec ?? 0} /s`, sm.healthy ? "DNS healthy" : "Check SERVFAIL spike"),
    ));
    slot.appendChild(rcs.length ? buildTable(["Response Code", "Rate (req/s)"], rcs.map(([k, v]) => [
      cellMono(k, true),
      el("span", { class: "mono", text: `${v}/s` }),
    ])) : el("div", { class: "callout info", text: "No CoreDNS response metrics reported yet." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openCronJobCollisionsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning cluster CronJobs for schedule collisions and concurrencyPolicy hygiene…" });
  openModal("CronJob Schedule Collisions & Concurrency Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cronjobs/collisions");
    const sm = res.summary || {};
    const cols = res.collisions || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Active / Suspended", `${sm.activeCount || 0} / ${sm.suspendedCount || 0}`, `${sm.cronJobsTotal || 0} total CronJobs`),
      kpiCard("Collision Buckets / Allow-No-Deadline", `${sm.collisionBuckets || 0} / ${sm.allowWithoutDeadlineCount || 0}`, "Thundering-herd & overlap risk"),
    ));
    slot.appendChild(cols.length ? buildTable(["Cron Schedule", "Overlapping Jobs"], cols.map((c) => [
      cellMono(c.schedule, true),
      el("span", { class: "mono", style: "font-size:11px", text: `${c.count}: ${(c.jobs || []).join(", ")}` }),
    ])) : el("div", { class: "callout ok", text: "Zero overlapping CronJob schedules detected." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openReadOnlyRootfsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing running containers for readOnlyRootFilesystem, non-root, and seccomp posture…" });
  openModal("Container ReadOnlyRootFS & Hardening Matrix", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/security/readonly-rootfs");
    const sm = res.summary || {};
    const byNs = res.byNamespace || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("ReadOnlyRootFS / Non-Root", `${sm.readOnlyRootfsPct ?? 0}% / ${sm.runAsNonRootPct ?? 0}%`, `${sm.containersScanned || 0} containers`),
      kpiCard("NoPrivEsc / Seccomp", `${sm.noPrivEscalationPct ?? 0}% / ${sm.seccompPct ?? 0}%`, `${sm.writableRootfsCount || 0} writable rootfs`),
    ));
    slot.appendChild(byNs.length ? buildTable(["Namespace", "Containers", "ReadOnlyRootFS", "Non-Root", "NoPrivEsc"], byNs.map((n) => [
      cellMono(n.namespace, true),
      String(n.containers),
      `${n.readOnlyRootfs}/${n.containers}`,
      `${n.nonRoot}/${n.containers}`,
      `${n.noPrivEsc}/${n.containers}`,
    ])) : el("div", { class: "callout info", text: "No running containers scanned." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostDiskIoModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal block device read/write MiB/s, utilization %, and queue depth…" });
  openModal("Bare-Metal Disk I/O & Queue Depth Profiler", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/disk-io");
    const sm = res.summary || {};
    const devs = res.devices || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Total Read / Write", `${sm.totalReadMiBPerSec ?? 0} / ${sm.totalWriteMiBPerSec ?? 0} MiB/s`, `${sm.devicesCount || 0} block devices`),
      kpiCard("Peak I/O Util / Queue", `${sm.peakIoUtilPct ?? 0}% / q=${sm.peakQueueDepth ?? 0}`, "5m rolling average"),
    ));
    slot.appendChild(devs.length ? buildTable(["Device", "Read MiB/s", "Write MiB/s", "Util %", "Queue"], devs.map((d) => [
      cellMono(d.device, true),
      String(d.readMiBPerSec),
      String(d.writeMiBPerSec),
      el("span", { class: `pill ${d.ioUtilPct >= 80 ? "pill-err" : d.ioUtilPct >= 50 ? "pill-warn" : "pill-ok"} mono`, text: `${d.ioUtilPct}%` }),
      String(d.queueDepth),
    ])) : el("div", { class: "callout info", text: "No block device I/O metrics reported." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openStartupProbesModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning Deployments & StatefulSets for startupProbe coverage and aggressive liveness windows…" });
  openModal("Workload StartupProbe & Liveness Grace Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/startup-probes");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("StartupProbe Coverage", `${sm.startupProbePct ?? 0}%`, `${sm.withStartupProbeCount || 0} / ${sm.containersScanned || 0} containers`), kpiCard("Aggressive Liveness (<45s)", String(sm.aggressiveLivenessCount || 0), "Without startupProbe guard")], ["Namespace / Workload", "Container", "Grace (s)", "Recommendation"], rows, (f) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${f.namespace}/${f.kind}/${f.workload}` }),
      cellMono(f.container),
      el("span", { class: "pill pill-warn mono", text: `${f.livenessGraceSeconds}s` }),
      f.recommendation,
    ], "Zero containers with aggressive (<45s) unguarded livenessProbes.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openTopologySpreadModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning multi-replica workloads for topologySpreadConstraints and podAntiAffinity…" });
  openModal("Multi-Replica Topology Spread & Anti-Affinity Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/topology-spread");
    const sm = res.summary || {};
    const rows = res.workloads || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Multi-Replica Workloads", String(sm.multiReplicaWorkloads || 0), `${sm.spreadProtectedCount || 0} spread-protected`), kpiCard("Spread Coverage", `${sm.spreadCoveragePct ?? 100}%`, "Ready for multi-node scale-out")], ["Namespace / Workload", "Replicas", "TopologySpread", "AntiAffinity"], rows, (w) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${w.namespace}/${w.kind}/${w.name}` }),
      String(w.replicas),
      el("span", { class: `pill ${w.hasTopologySpread ? "pill-ok" : "pill-info"}`, text: w.hasTopologySpread ? "Yes" : "No" }),
      el("span", { class: `pill ${w.hasPodAntiAffinity ? "pill-ok" : "pill-info"}`, text: w.hasPodAntiAffinity ? "Yes" : "No" }),
    ], "No multi-replica workloads found.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertMuteIntervalsModal() {
  const slot = el("div", { class: "card-sub", text: "Inspecting Alertmanager mute_time_intervals, inhibit_rules, and throttling timers…" });
  openModal("Alertmanager Mute Intervals & Inhibit Rules", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/mute-intervals");
    const sm = res.summary || {};
    const rows = res.intervals || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Mute Intervals / Inhibit Rules", `${sm.muteIntervalsCount || 0} / ${sm.inhibitRulesCount || 0}`, "Active routing guards"), kpiCard("Group / Repeat Timers", `${sm.groupWait || "-"} / ${sm.repeatInterval || "-"}`, `Interval: ${sm.groupInterval || "-"}`)], ["Interval Name", "Section"], rows, (r) => [
      cellMono(r.name, true),
      r.section,
    ], "No custom mute_time_intervals defined (24/7 routing active).");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openNamespacesHealthModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing cluster namespaces for Terminating hangs, PSS labels, and pod density…" });
  openModal("Cluster Namespace Lifecycle & PSS Health", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/cluster/namespaces-health");
    const sm = res.summary || {};
    const rows = res.namespaces || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Active Namespaces", String(sm.namespacesTotal || 0), sm.allActive ? "Zero Terminating hangs" : `${sm.terminatingCount} Terminating!`), kpiCard("Empty Namespaces", String(sm.emptyNamespacesCount || 0), "Zero pods scheduled")], ["Namespace", "Phase", "Pods", "PSS Enforce"], rows, (n) => [
      cellMono(n.namespace, true),
      el("span", { class: `pill ${n.phase === "Active" ? "pill-ok" : "pill-err"}`, text: n.phase }),
      String(n.podCount),
      cellMono(n.pssEnforce),
    ], "No namespaces returned.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostTcpStatesModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal Linux TCP socket states and 5m retransmit rate…" });
  openModal("Bare-Metal Linux TCP Socket States", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/tcp-states");
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Established / TIME_WAIT", `${sm.established ?? 0} / ${sm.timeWait ?? 0}`, `Allocated: ${sm.allocated ?? 0} · Orphan: ${sm.orphan ?? 0}`),
      kpiCard("TCP Retransmits (5m)", `${sm.retransmitsPerSec ?? 0}/s`, sm.healthy ? "Clean bare-metal TCP stack" : "Investigate retransmits/orphans"),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

function openPlatformScorecardModal() {
  openLiveAuditModal("Swirl Cloud 8-Domain Executive Scorecard", "Computing 8-domain Swirl Cloud Platform Executive Scorecard…", "/v1/live/platform/domains-scorecard", "domains-scorecard", (slot, res) => {
    const sm = res.summary || {};
    const doms = res.domains || [];
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Overall Grade", `${sm.grade || "A"} (${sm.overallScore ?? 0}/100)`, `Across ${sm.domainsCount || 8} live domains`),
      kpiCard("Control Plane Surface", `${sm.openapiPaths || 455} OpenAPI`, `${sm.liveMcpTools || 265} read-only live MCP tools`),
    ));
    slot.appendChild(doms.length ? buildTable(["Domain", "Score", "Live Evidence"], doms.map((d) => [
      el("strong", { text: d.domain }),
      el("span", { class: `pill ${d.score >= 90 ? "pill-ok" : d.score >= 75 ? "pill-warn" : "pill-err"} mono`, text: `${d.score}/100` }),
      el("span", { style: "font-size:12px", text: d.detail }),
    ])) : el("div", { class: "callout info", text: "No domain scores available." }));
  });
}

async function openUnboundedContainersModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning running Pods for containers missing CPU/RAM requests or memory limits…" });
  openModal("Unbounded Containers & Missing Resource Limits Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/unbounded");
    const sm = res.summary || {};
    const rows = res.findings || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Fully Bounded", `${sm.fullyBoundedPct ?? 100}%`, `of ${sm.containersScanned || 0} containers`), kpiCard("Missing CPU / MemReq / MemLim", `${sm.missingCpuReqCount || 0} / ${sm.missingMemReqCount || 0} / ${sm.missingMemLimCount || 0}`, "OOM & scheduler hygiene")], ["Namespace / Pod / Container", "Missing Fields"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.pod}:${r.container}` }),
      el("span", { class: "pill pill-warn mono", text: (r.missing || []).join(", ") }),
    ], "100% of running containers define CPU/RAM requests and memory limits.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openStorageSnapshotsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing Longhorn snapshot tree depth and disk overhead across volumes…" });
  openModal("Longhorn Snapshot Tree Depth & Disk Overhead", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/storage/snapshots-audit");
    const sm = res.summary || {};
    const rows = res.volumes || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Total Snapshots / Size", `${sm.snapshotsTotal || 0} (${sm.totalSnapshotGiB ?? 0} GiB)`, `Across ${sm.volumesWithSnapshots || 0} volumes`), kpiCard("Deep Chains (>=10)", String(sm.deepChainVolumesCount || 0), "Purge candidate volumes")], ["Volume", "Snapshots", "User-Created", "Overhead GiB"], rows, (v) => [
      el("strong", { class: "mono", style: "font-size:11px", text: v.volume }),
      el("span", { class: `pill ${v.deepChain ? "pill-warn" : "pill-ok"} mono`, text: String(v.snapshotCount) }),
      String(v.userCreatedCount),
      `${v.sizeGiB} GiB`,
    ], "No Longhorn snapshot bloat detected.", "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openIngressConflictsModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning cluster Ingresses for duplicate (host, path) collisions…" });
  openModal("Ingress Route Conflicts & IngressClass Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/ingress-conflicts");
    const sm = res.summary || {};
    const rows = res.conflicts || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Route Collisions", String(sm.conflictsCount || 0), sm.conflictFree ? "Zero duplicate (host, path)" : "Resolve colliding routes"), kpiCard("Ingresses / Missing Class", `${sm.ingressesScanned || 0} / ${sm.missingClassCount || 0}`, `${sm.routeBindingsTotal || 0} route bindings`)], ["Host", "Path", "Colliding Ingresses"], rows, (c) => [
      cellMono(c.host, true),
      cellMono(c.path),
      el("span", { class: "mono", style: "font-size:11px", text: (c.ingresses || []).join(", ") }),
    ], `Zero duplicate (host, path) route collisions across ${sm.routeBindingsTotal || 0} Ingress bindings.`, "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openPromScrapeLatencyModal() {
  const slot = el("div", { class: "card-sub", text: "Profiling slowest Prometheus scrape exporters and sample counts…" });
  openModal("Prometheus Slow Exporters & Scrape Latency", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/prometheus/scrape-latency");
    const sm = res.summary || {};
    const rows = res.targets || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Slowest Exporter", `${sm.maxScrapeMs ?? 0} ms`, `${sm.targetsSampled || 0} targets sampled`), kpiCard("Slow Targets (>=2s)", String(sm.slowOver2sCount || 0), "Scrape timeout risk")], ["Job", "Instance", "Duration", "Samples"], rows, (tRow) => [
      el("strong", { class: "mono", style: "font-size:11px", text: tRow.job }),
      el("span", { class: "mono", style: "font-size:11px", text: tRow.instance }),
      el("span", { class: `pill ${tRow.durationMs >= 2000 ? "pill-warn" : "pill-ok"} mono`, text: `${tRow.durationMs} ms` }),
      String(tRow.samplesScraped),
    ], "No scrape duration metrics available.");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostMemoryPressureModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal dirty-page writeback, swap usage, page faults, and PSI memory stalls…" });
  openModal("Bare-Metal Memory Pressure & Dirty Writeback", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/memory-pressure");
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Dirty / Writeback", `${sm.dirtyMiB ?? 0} / ${sm.writebackMiB ?? 0} MiB`, `Swap used: ${sm.swapUsedMiB ?? 0} MiB`),
      kpiCard("PSI Mem Wait / MajFaults", `${sm.psiMemoryWaitingPct ?? 0}% / ${sm.majorPageFaultsPerSec ?? 0}/s`, sm.healthy ? "Zero memory thrashing" : "Memory pressure detected"),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openReplicaSetDebtModal() {
  const slot = el("div", { class: "card-sub", text: "Scanning ReplicaSets for historical zero-replica etcd revision bloat…" });
  openModal("Stale ReplicaSets & Revision History Debt", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/replicaset-debt");
    const sm = res.summary || {};
    const rows = res.owners || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Active / Stale ReplicaSets", `${sm.activeReplicaSets || 0} / ${sm.staleZeroReplicaSets || 0}`, `${sm.replicaSetsTotal || 0} total`),
      kpiCard("Bloated Owners (>=8 stale)", String(sm.bloatedOwnersOver8 || 0), "Tune revisionHistoryLimit"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Owner", "Active RS", "Stale (0-rep) RS", "Total"], rows.slice(0, 40).map((r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.owner}` }),
      String(r.activeRs),
      el("span", { class: `pill ${r.staleRs >= 8 ? "pill-warn" : "pill-ok"} mono`, text: String(r.staleRs) }),
      String(r.totalRs),
    ])) : el("div", { class: "callout info", text: "No ReplicaSets found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openJobHygieneModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing batch/v1 Jobs for failures, active runs, and missing ttlSecondsAfterFinished…" });
  openModal("Kubernetes Job Failures & TTL Cleanup Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/workloads/job-hygiene");
    const sm = res.summary || {};
    const rows = res.jobs || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Succeeded / Failed / Active", `${sm.succeededCount || 0} / ${sm.failedCount || 0} / ${sm.activeCount || 0}`, `${sm.jobsTotal || 0} jobs total`),
      kpiCard("Missing TTL Cleanup", String(sm.missingTtlCount || 0), "No ttlSecondsAfterFinished"),
    ));
    slot.appendChild(rows.length ? buildTable(["Namespace / Job", "State", "Failed Pods", "TTL (s)"], rows.slice(0, 40).map((j) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${j.namespace}/${j.name}` }),
      el("span", { class: `pill ${j.state === "failed" ? "pill-err" : j.state === "active" ? "pill-info" : "pill-ok"}`, text: j.state }),
      String(j.failedPods),
      j.ttlSecondsAfterFinished != null ? `${j.ttlSecondsAfterFinished}s` : "none",
    ])) : el("div", { class: "callout ok", text: "No lingering batch Jobs found." }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openServiceSelectorsModal() {
  const slot = el("div", { class: "card-sub", text: "Auditing cluster Services for headless configs, zero-ready backends, and notReady endpoints…" });
  openModal("Service Endpoints & NotReady Backends Audit", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/routing/service-selectors");
    const sm = res.summary || {};
    const rows = res.issues || [];
    slot.textContent = "";
    renderAuditKpiTable(slot, [kpiCard("Services / Headless", `${sm.servicesTotal || 0} / ${sm.headlessCount || 0}`, "Cluster-wide services"), kpiCard("Zero-Ready / NotReady", `${sm.zeroReadyCount || 0} / ${sm.notReadyBackendsCount || 0}`, "Endpoint readiness issues")], ["Namespace / Service", "Type", "Ready / NotReady", "Finding"], rows, (r) => [
      el("strong", { class: "mono", style: "font-size:11px", text: `${r.namespace}/${r.service}` }),
      r.type,
      `${r.readyEndpoints} / ${r.notReadyEndpoints}`,
      cellPill(r.issue, "warn"),
    ], `All ${sm.servicesTotal || 0} cluster Services have healthy ready endpoints.`, "ok");
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openAlertmanagerHealthModal() {
  const slot = el("div", { class: "card-sub", text: "Checking Alertmanager config-reload status, active/suppressed alerts, and invalid counts…" });
  openModal("Alertmanager Engine & Config-Reload Health", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/alerts/engine-health");
    const sm = res.summary || {};
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Config Reload / Health", sm.configReloadOk ? "Reload OK" : "Reload Failed", sm.healthy ? "Alertmanager healthy" : "Inspect Alertmanager"),
      kpiCard("Active / Suppressed / Invalid", `${sm.activeAlerts || 0} / ${sm.suppressedAlerts || 0} / ${sm.invalidAlertsTotal || 0}`, `Active silences: ${sm.activeSilences || 0}`),
    ));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

async function openHostSystemdModal() {
  const slot = el("div", { class: "card-sub", text: "Querying bare-metal failed systemd units, active unit count, and per-core load average…" });
  openModal("Bare-Metal Systemd Health & Per-Core Load", slot, [
    el("button", { class: "btn", type: "button", text: t("close"), onclick: closeModal }),
  ]);
  try {
    const res = await apiGet("/v1/live/host/systemd-health");
    const sm = res.summary || {};
    const failed = res.failedUnits || [];
    slot.textContent = "";
    slot.appendChild(el("div", { class: "kpi-grid", style: "margin-bottom:12px" },
      kpiCard("Failed / Active Units", `${sm.failedUnitsCount || 0} / ${sm.activeUnitsCount || 0}`, sm.healthy ? "All systemd units healthy" : "Investigate failed units"),
      kpiCard("Load (1m/5m/15m)", `${sm.load1 ?? 0} / ${sm.load5 ?? 0} / ${sm.load15 ?? 0}`, `${sm.load5PerCore ?? 0}/core (${sm.cpuCores || 0} cores)`),
    ));
    slot.appendChild(failed.length ? buildTable(["Failed Systemd Unit"], failed.map((u) => [
      el("span", { class: "pill pill-err mono", text: u }),
    ])) : el("div", { class: "callout ok", text: `Zero failed systemd units across ${sm.activeUnitsCount || 0} active bare-metal services.` }));
  } catch (e) {
    slot.textContent = "";
    slot.appendChild(renderActionableError(e));
  }
}

