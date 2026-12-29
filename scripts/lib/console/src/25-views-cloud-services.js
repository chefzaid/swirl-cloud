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
            cellPill(e.ready ? "SecretSynced" : "Error", e.ready ? "ok" : "err"),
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
              cellPill(a.role, "muted"),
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
          cellPill(a.role || "—", "muted"),
          cellMono(a.action || "—"),
          cellMono(a.resource_id || "—"),
          cellPill(a.result || "—", a.result === "allowed" ? "ok" : "err"),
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
        cellPill(r.secnumcloud_qualified ? "SecNumCloud Partner" : "EU Sovereign", r.secnumcloud_qualified ? "ok" : "info"),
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
                return cellPill(st.healthy ? "LIVE ON CLUSTER" : "DEPLOYED (DEGRADED)", st.healthy ? "ok" : "warn");
              }
              return cellPill(m.valuesToggle ? "Opt-In Helm" : "Core", m.valuesToggle ? "info" : "muted");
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
            cellPill(a.hostedMultiTenant ? "Multi-Tenant Ready" : "Single-Company Only", a.hostedMultiTenant ? "ok" : "muted"),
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
            cellPill(p.phase || "Active", p.phase === "Active" ? "ok" : "warn"),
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
      return cellPill("Not Measured", "muted");
    };

    slot.appendChild(el("div", { class: "card", style: "padding:12px 16px;margin-bottom:14px" },
      el("div", { class: "toolbar", style: "margin-bottom:0" },
        el("div", { class: "check-row" },
          cellPill(liveOk ? "Live Cluster Proof Active (Prometheus)" : "Static Control Catalogue (Prometheus offline)", liveOk ? "ok" : "muted"),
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
            ? cellPill("Manual / Duty", "muted")
            : toolOnly
              ? cellPill("Tool Proof Only", "warn")
              : cellPill("Control Verified", "ok");
          return {
            raw: c,
            cells: [
              el("div", null, el("strong", { text: c.title }), el("div", { class: "mono", style: "color:var(--muted)", text: c.id })),
              liveOk ? liveStatusPill(liveCtrls[c.id]) : cellPill("Static", "muted"),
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
                  liveOk ? liveStatusPill(liveChks[`${c.id}:${chk.id}`]) : cellPill("—", "muted"),
                  cellPill(chk.proves, chk.proves === "tool" ? "warn" : "ok"),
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

