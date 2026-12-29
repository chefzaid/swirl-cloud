/* ---------- Navigation & Data Bootstrap ---------- */
function renderView() {
  renderSidebar();
  renderScopeSelectors();
  renderTopbarMeta();
  const content = document.getElementById("content");
  content.textContent = "";
  const views = {
    overview: renderOverview,
    "live-cluster": renderLiveCluster,
    "live-iam": renderLiveIam,
    directory: renderDirectory,
    resources: renderResources,
    topology: renderTopology,
    firewalls: renderFirewalls,
    vpn: renderVpn,
    "storage-drains": renderStorageDrains,
    vmware: renderVmwareMigration,
    "org-exit": renderOrgExit,
    snapshots: renderSnapshots,
    peerings: renderPeerings,
    hosts: renderHosts,
    apps: renderAppsMarketplace,
    "config-webhooks": renderConfigWebhooks,
    "dev-studio": renderDevStudio,
    "ai-hub": renderAiHub,
    finops: renderFinops,
    approvals: renderApprovals,
    keys: renderKeys,
    compliance: renderCompliance,
    "security-trust": renderSecurityTrust,
    partner: renderPartnerStudio,
    audit: renderAudit,
    transparency: renderTransparency,
    regions: renderRegions,
    docs: renderDocs,
    recycle: renderRecycleBin,
  };
  (views[state.view] || renderOverview)(content);
}

function syncUrlHash() {
  try {
    if (typeof window === "undefined" || !window.location) return;
    const desired = state.view === "live-cluster" ? `#live-cluster/${state.liveTab || "apps360"}` : `#${state.view}`;
    if (window.location.hash !== desired && window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", desired);
    }
  } catch (_) { /* ignore non-browser test harness */ }
}

function applyUrlHash() {
  try {
    if (typeof window === "undefined" || !window.location || !window.location.hash) return false;
    const raw = String(window.location.hash).replace(/^#\/?/, "").trim();
    if (!raw) return false;
    const parts = raw.split("/");
    const v = parts[0];
    if (!/^[a-z0-9-]+$/.test(v)) return false;
    state.view = v;
    if (v === "live-cluster" && parts[1] && /^[a-z0-9-]+$/.test(parts[1])) {
      state.liveTab = parts[1];
    }
    return true;
  } catch (_) {
    return false;
  }
}

function navigate(viewId) {
  state.view = viewId;
  document.getElementById("app-shell").classList.remove("mobile-nav-open");
  syncUrlHash();
  renderView();
}

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = state.theme;
  safeStorageSet("swirl_console_theme", state.theme);
  renderTopbarMeta();
}

async function refreshCoreData() {
  const [dir, resAll, quota, appr, freeze] = await Promise.all([
    apiGet("/directory").catch(() => ({ organizations: [] })),
    apiGet(`${scopeBase()}/resources?include_deleted=true`).catch(() => ({ items: [] })),
    apiGet(`${scopeBase()}/quotas`).catch(() => null),
    apiGet(`${scopeBase()}/approvals`).catch(() => ({ items: [] })),
    apiGet(`${scopeBase()}/freeze?env=prod`).catch(() => null),
  ]);
  state.directory = dir.organizations || [];
  const all = resAll.items || [];
  state.resources = all.filter((r) => !r.deleted_at);
  state.deletedResources = all.filter((r) => Boolean(r.deleted_at));
  state.quota = quota;
  state.approvals = appr.items || [];
  state.freeze = freeze;
}

function applyRuntimeBrandingToDom(b) {
  const root = document.documentElement;
  const brandTitle = document.querySelector(".brand-title");
  if (b && b.active) {
    if (root && root.style && typeof root.style.setProperty === "function") {
      if (b.primaryColor) root.style.setProperty("--primary", b.primaryColor);
      if (b.accentColor) root.style.setProperty("--accent", b.accentColor);
    }
    if (b.brandName && brandTitle) brandTitle.textContent = b.brandName;
  } else if (root && root.style && typeof root.style.removeProperty === "function") {
    root.style.removeProperty("--primary");
    root.style.removeProperty("--accent");
  }
}

async function boot() {
  document.documentElement.dataset.theme = state.theme;
  document.documentElement.lang = state.lang;
  if (window.location.pathname.includes("/console/docs")) {
    state.view = "docs";
    const sub = window.location.pathname.split("/console/docs/")[1] || "";
    if (sub && sub.includes("/")) state.docsActiveId = sub.replace(/\/+$/, "");
  } else {
    applyUrlHash();
  }
  const [sz, rg, im, me, docsMeta, sshMeta, brandMeta, capsMeta] = await Promise.all([
    apiGet("/sizes").catch(() => ({ sizes: {} })),
    apiGet("/regions").catch(() => ({ regions: {} })),
    apiGet("/images").catch(() => ({ images: {} })),
    apiGet("/me").catch(() => null),
    apiGet("/docs").catch(() => ({ sections: [], articles: [] })),
    apiGet("/me/ssh-keys").catch(() => ({ items: [] })),
    apiGet("/branding").catch(() => ({ active: false })),
    apiGet("/driver/capabilities").catch(() => ({ kinds: {} })),
  ]);
  applyRuntimeBrandingToDom(brandMeta);
  state.sizes = sz.sizes || {};
  state.currency = sz.currency || "EUR";
  state.driverCaps = (capsMeta && capsMeta.kinds) || {};
  state.regions = rg.regions || {};
  state.images = im.images || {};
  state.me = me;
  state.docsSections = docsMeta.sections || [];
  state.docsArticles = docsMeta.articles || [];
  state.sshKeys = sshMeta.items || [];
  await refreshCoreData();
  connectProjectStream();
  if (state.view === "docs" && state.docsActiveId) {
    await openDocArticle(state.docsActiveId);
    return;
  }
  renderView();
}

/* ---------- Wire Global Chrome Controls ---------- */
document.getElementById("sidebar-toggle").addEventListener("click", () => {
  const shell = document.getElementById("app-shell");
  if (window.innerWidth <= 900) shell.classList.toggle("mobile-nav-open");
  else shell.classList.toggle("sidebar-collapsed");
});
document.getElementById("org-select").addEventListener("change", async (e) => {
  try {
    state.org = e.target.value;
    const found = state.directory.find((o) => o.org_id === state.org);
    if (found && found.projects.length && !found.projects.some((p) => p.project_id === state.project)) {
      state.project = found.projects[0].project_id;
    }
    safeStorageSet("swirl_console_org", state.org);
    safeStorageSet("swirl_console_project", state.project);
    await refreshCoreData();
    connectProjectStream();
    renderView();
  } catch (err) {
    toast(err?.message || "Failed to switch organization", "err");
  }
});
document.getElementById("project-select").addEventListener("change", async (e) => {
  try {
    state.project = e.target.value;
    safeStorageSet("swirl_console_project", state.project);
    await refreshCoreData();
    connectProjectStream();
    renderView();
  } catch (err) {
    toast(err?.message || "Failed to switch project", "err");
  }
});
document.getElementById("btn-new-proj").addEventListener("click", openNewProjectModal);
document.getElementById("cmd-trigger").addEventListener("click", openCommandPalette);
document.getElementById("mode-pill").addEventListener("click", () => { openConsoleStatusModal(); });
document.getElementById("theme-toggle").addEventListener("click", toggleTheme);
document.getElementById("help-toggle").addEventListener("click", () => openHelpDrawer(state.view));
if (typeof window !== "undefined") {
  window.SwirlConsoleI18n = { registerLocale, t };
  window.addEventListener("hashchange", () => { if (applyUrlHash()) renderView(); });
}
window.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openCommandPalette();
  } else if (e.key === "Escape") {
    closeModal();
    document.getElementById("drawer-root").textContent = "";
  } else if (!e.metaKey && !e.ctrlKey && !e.altKey && !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement && document.activeElement.tagName) || "")) {
    const k = e.key.toLowerCase();
    const now = Date.now();
    if (e.key === "?") {
      e.preventDefault();
      openHelpDrawer(state.view);
    } else if (e.shiftKey && e.key === "D") {
      e.preventDefault();
      openDiagnosticsHubModal();
    } else if (e.shiftKey && e.key === "K") {
      e.preventDefault();
      openKeyboardShortcutsModal();
    } else if (k === "r" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditReload) {
      if (window._swirlActiveAuditReload()) {
        e.preventDefault();
        toast("Refreshed live audit (R)", "ok");
      }
    } else if (k === "j" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditToggleRaw) {
      if (window._swirlActiveAuditToggleRaw()) e.preventDefault();
    } else if (k === "c" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditCopyMd) {
      if (window._swirlActiveAuditCopyMd()) e.preventDefault();
    } else if (k === "e" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditExportJson) {
      if (window._swirlActiveAuditExportJson()) e.preventDefault();
    } else if (k === "v" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditExportCsv) {
      if (window._swirlActiveAuditExportCsv()) e.preventDefault();
    } else if (e.key === "/" && !e.shiftKey && typeof window !== "undefined") {
      if ((window._swirlActiveAuditFocusFilter && window._swirlActiveAuditFocusFilter()) || (window._swirlHubFocusSearch && window._swirlHubFocusSearch())) {
        e.preventDefault();
      }
    } else if (/^[1-9]$/.test(e.key) && !e.shiftKey && typeof window !== "undefined" && window._swirlHubSelectCatByIndex) {
      if (window._swirlHubSelectCatByIndex(parseInt(e.key, 10) - 1)) e.preventDefault();
    } else if (k === "h" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditBackHub) {
      if (window._swirlActiveAuditBackHub()) e.preventDefault();
    } else if (k === "a" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditToggleAuto) {
      if (window._swirlActiveAuditToggleAuto()) e.preventDefault();
    } else if (k === "u" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditCopyCurl) {
      if (window._swirlActiveAuditCopyCurl()) e.preventDefault();
    } else if (k === "o" && !e.shiftKey && !(state.gPrefixAt && now - state.gPrefixAt < 1200) && typeof window !== "undefined" && window._swirlActiveAuditCopyJson) {
      if (window._swirlActiveAuditCopyJson()) e.preventDefault();
    } else if (k === "g") {
      state.gPrefixAt = now;
    } else if (state.gPrefixAt && now - state.gPrefixAt < 1200) {
      state.gPrefixAt = 0;
      const gMap = { o: "overview", l: "live-cluster", i: "live-iam", r: "resources", t: "topology", f: "finops", c: "compliance", d: "docs", a: "apps", s: "security-trust" };
      if (k === "e") { state.devTab = "api-explorer"; navigate("dev-studio"); }
      else if (k === "x") { openLiveIncidentTriageModal(); }
      else if (gMap[k]) navigate(gMap[k]);
    }
  }
});

boot();
