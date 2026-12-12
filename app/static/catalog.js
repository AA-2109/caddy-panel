"use strict";
// Shared catalog rendering for the raw editor reference panel.
// The catalog is the single source of truth from app/catalog.py.
function flattenCatalog(catalog) {
  const flat = [];
  function walk(entries, path) {
    (entries || []).forEach((entry) => {
      const item = Object.assign({}, entry, {path: path.concat(entry.name)});
      flat.push(item);
      walk(entry.subdirectives, item.path);
    });
  }
  walk(catalog, []);
  return flat;
}
function renderCatalog(container, catalog, onInsert) {
  const flat = flattenCatalog(catalog);
  const groups = new Map();
  flat.forEach((entry) => {
    const key = (entry.scope || "") + " · " + (entry.group || "Other");
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(entry);
  });
  container.innerHTML = "";
  groups.forEach((entries, group) => {
    const details = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = group + " (" + entries.length + ")";
    details.appendChild(summary);
    entries.forEach((entry) => {
      const div = document.createElement("div");
      div.className = "entry";
      div.dataset.search = (entry.path.join(" ") + " " + entry.name + " " +
        (entry.description || "")).toLowerCase();
      const title = document.createElement("div");
      const code = document.createElement("code");
      code.textContent = entry.path.join(" › ");
      title.appendChild(code);
      const desc = document.createElement("div");
      desc.className = "desc";
      desc.textContent = entry.description || "";
      const tpl = document.createElement("div");
      tpl.className = "desc";
      const tplCode = document.createElement("code");
      tplCode.textContent = entry.template || entry.name;
      tpl.appendChild(tplCode);
      div.append(title, desc, tpl);
      div.title = "Click to insert";
      div.addEventListener("click", () => onInsert(entry));
      details.appendChild(div);
    });
    container.appendChild(details);
  });
  return flat;
}
function wireCatalogSearch(input, container) {
  if (!input) return;
  input.addEventListener("input", () => {
    const query = input.value.trim().toLowerCase();
    container.querySelectorAll("details").forEach((details) => {
      let visible = 0;
      details.querySelectorAll(".entry").forEach((entry) => {
        const show = !query || entry.dataset.search.includes(query);
        entry.style.display = show ? "" : "none";
        if (show) visible += 1;
      });
      details.style.display = visible ? "" : "none";
      if (query && visible) details.open = true;
    });
  });
}
function formatSaveResult(data) {
  const lines = [];
  if (data.caddy) lines.push("Caddy: " + data.caddy.message);
  (data.warnings || []).forEach((w) => lines.push("Warning: " + w));
  if (data.dns) {
    if (data.dns.message) lines.push("Pi-hole: " + data.dns.message);
    (data.dns.results || []).forEach((r) =>
      lines.push("  " + r.hostname + ": " + r.message));
  }
  if (data.error) lines.push(data.error);
  return lines.join("\n") || "Done.";
}
