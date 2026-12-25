// The header's search field. It opens Homepage's Quick Launch, which searches
// the portal's apps and services by name and description (settings.yaml
// quicklaunch), not the web. Homepage opens Quick Launch when someone types on
// the page; this field does the same on a click or tap, and "/" or Ctrl+K
// (Cmd+K) open it from the keyboard. Beside it, a link to the Swirl Cloud help
// center on the Swirl website. Styled in custom.css. It also shows the gate's
// notices and each tile's running version.
(() => {
  // "fr" or "de" for portalLanguage fr|de (templates/resources.yaml, scripts/render-identity.py).
  const language = "en";
  const label = language === "fr"
    ? "Rechercher une application ou un service"
    : language === "de"
      ? "Apps und Dienste suchen"
      : "Search apps and services";
  // The help center (help/ in the repository), English only for now; portal-gate.mjs links it too.
  const docsUrl = "https://swirlit.dev/en/swirl-cloud/docs/";

  // Homepage's own handler opens Quick Launch on a space typed on the page body.
  function openQuickLaunch() {
    document.body.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
  }

  function field() {
    const wrapper = document.createElement("div");
    wrapper.id = "swirl-search";
    wrapper.className = "information-widget-search";
    const button = document.createElement("button");
    button.type = "button";
    button.className = "swirl-search-field";
    button.setAttribute("aria-haspopup", "dialog");
    button.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"' +
      ' stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>' +
      '<span class="swirl-search-label"></span><kbd aria-hidden="true">/</kbd>';
    button.querySelector(".swirl-search-label").textContent = label;
    button.addEventListener("click", openQuickLaunch);
    wrapper.append(button);
    return wrapper;
  }

  function docsLink() {
    const link = document.createElement("a");
    link.id = "swirl-docs";
    link.href = docsUrl;
    link.target = "_blank";
    link.rel = "noreferrer";
    link.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"' +
      ' stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/>' +
      '<path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></svg><span></span>';
    link.querySelector("span").textContent = language === "fr" ? "Documentation" : language === "de" ? "Dokumentation" : "Docs";
    return link;
  }

  // The header renders once Homepage has loaded its widgets, and again when they change.
  function place() {
    const right = document.getElementById("information-widgets-right");
    if (right && !document.getElementById("swirl-search")) right.prepend(field());
    const search = document.getElementById("swirl-search");
    if (search && !document.getElementById("swirl-docs")) search.after(docsLink());
    const input = document.querySelector('[role="dialog"] dialog input');
    if (input && input.placeholder !== label) input.placeholder = label;
  }

  // Each tile's running version, from the portal gate (administrators only), which
  // reads it from the tile's pods: an image update shows without a portal change.
  // Tiles are told apart by their group, as one application has a tile per environment.
  // The badge joins the tile's status tags; custom.css stacks it under the status.
  let versions = {};
  function showTileVersion(tile, known) {
    const tags = tile.querySelector(".service-tags");
    const version = known[tile.dataset.name];
    let badge = tags?.querySelector(".swirl-version");
    tile.classList.toggle("swirl-has-version", Boolean(tags && version));
    if (!tags || !version) { badge?.remove(); return; }
    if (!badge) {
      badge = document.createElement("div");
      badge.className = "shrink-0 flex items-center justify-center service-tag swirl-version";
      badge.append(document.createElement("div"));
      tags.append(badge);
    }
    if (badge.firstChild.textContent !== version) {
      badge.firstChild.textContent = version;
      badge.title = (language === "fr" ? "Version en service : " : language === "de" ? "Laufende Version: " : "Running version: ") + version;
    }
  }
  function showVersions() {
    for (const group of document.querySelectorAll(".services-group")) {
      const known = versions[group.querySelector(".service-group-name")?.textContent?.trim()] || {};
      for (const tile of group.querySelectorAll("li.service[data-name]")) showTileVersion(tile, known);
    }
  }
  function refreshVersions() {
    fetch("/gate/versions.json", { credentials: "same-origin" }).then((response) => (response.ok ? response.json() : null))
      .then((answer) => { if (answer && typeof answer === "object") { versions = answer; showVersions(); } })
      .catch(() => {});
  }

  new MutationObserver(() => { place(); showVersions(); }).observe(document.body, { childList: true, subtree: true });
  place();
  refreshVersions();
  setInterval(refreshVersions, 300000);

  // A notice's subject (the setup checklist, the whole platform or one service) and time.
  function noticeSubject(notice) {
    if (notice.kind === "setup") return language === "fr" ? "Mise en service" : language === "de" ? "Einrichtung" : "Setup";
    if (notice.service === "*") return language === "fr" ? "Plateforme" : language === "de" ? "Plattform" : "Platform";
    return notice.service;
  }
  function noticeTime(notice, when) {
    if (notice.kind === "setup") {
      const prefix = language === "fr" ? "À faire, vérifié le" : language === "de" ? "Zu erledigen, geprüft" : "To do, checked";
      return `${prefix} ${when.format(new Date(notice.starts))}`;
    }
    return `${when.format(new Date(notice.starts))} - ${when.format(new Date(notice.ends))}`;
  }

  // Notices of maintenance and incidents (./install.sh --notice), from the portal
  // gate, which answers administrators only; everyone else sees them on the gate's page.
  fetch("/gate/notices.json", { credentials: "same-origin" }).then((response) => (response.ok ? response.json() : []))
    .then((notices) => {
      if (!Array.isArray(notices) || !notices.length || document.getElementById("swirl-notices")) return;
      const list = document.createElement("div");
      list.id = "swirl-notices";
      list.setAttribute("role", "status");
      const when = new Intl.DateTimeFormat(language, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
      for (const notice of notices) {
        const item = document.createElement("p");
        item.className = "swirl-notice" + (Date.parse(notice.starts) <= Date.now() ? " now" : "");
        const service = document.createElement("strong");
        service.textContent = noticeSubject(notice);
        const time = document.createElement("time");
        time.textContent = noticeTime(notice, when);
        const text = document.createElement("span");
        text.textContent = (language === "fr" && notice.fr) || (language === "de" && notice.de) || notice.en;
        item.append(service, time, text);
        list.append(item);
      }
      (document.getElementById("inner_wrapper") || document.body).prepend(list);
    })
    .catch(() => {});

  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented || event.target.closest?.("input, textarea, select, [contenteditable]")) return;
    const slash = event.key === "/" && !(event.altKey || event.ctrlKey || event.metaKey);
    const commandK = event.key?.toLowerCase() === "k" && (event.ctrlKey || event.metaKey) && !event.altKey;
    if (slash || commandK) {
      event.preventDefault();
      openQuickLaunch();
    }
  });
})();
