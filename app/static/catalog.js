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
      title.className = "path";
      title.textContent = entry.path.join(" › ");
      const desc = document.createElement("div");
      desc.className = "desc";
      desc.textContent = entry.description || "";
      const tpl = document.createElement("div");
      tpl.className = "tpl";
      tpl.textContent = entry.template || entry.name;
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
  (data.warnings || []).forEach((w) =>
    lines.push("Warning: " + warningText(w)));
  if (data.dns) {
    if (data.dns.message) lines.push("Pi-hole: " + data.dns.message);
    (data.dns.results || []).forEach((r) =>
      lines.push("  " + r.hostname + ": " + r.message));
  }
  if (data.error) lines.push(data.error);
  return lines.join("\n") || "Done.";
}

// --- Argument mapping ---------------------------------------------------
// A directive's first argument is only a matcher when it actually looks
// like one in Caddyfile syntax: a named matcher (@name), a path matcher
// (/api/*), or * for "all requests". Anything else (an upstream like
// 192.168.100.52:32400, a format like gzip, a header field, ...) belongs
// to the following argument spec, even when the catalog lists an
// optional "matcher?" spec first.
function isMatcherToken(token) {
  if (!token) return false;
  return token === "*" || token.startsWith("@") || token.startsWith("/");
}

// Map a node's raw args onto catalog argument specs.
// Returns {values: [string per spec], extra: string} where repeatable
// specs collect all remaining args space-joined and surplus args (when
// no spec is repeatable) land in `extra`.
function mapArgsToSpecs(specs, args) {
  const values = specs.map(() => "");
  const list = (args || []).slice();
  let index = 0;
  specs.forEach((spec, i) => {
    if (index >= list.length) return;
    if (!spec.required && spec.name === "matcher") {
      const requiredLeft = specs.slice(i + 1)
        .filter((s) => s.required).length;
      // Not a matcher token at all -> absent. A lone /path token that
      // exactly fills the required specs is the argument itself, not
      // a matcher: `root /var/www/html`, `rewrite /api{uri}`.
      // (@name and * are unambiguously matchers.)
      if (!isMatcherToken(list[index]) ||
          (list[index].startsWith("/") &&
           list.length - index <= requiredLeft)) {
        return;
      }
    }
    if (!spec.required && spec.name !== "matcher") {
      // Optional leading argument (e.g. path_regexp's name): if only
      // enough args remain to fill the required specs, this optional
      // one is absent -- `path_regexp ^/old/(.*)$` is the pattern,
      // not the name.
      const requiredLeft = specs.slice(i + 1)
        .filter((s) => s.required).length;
      if (list.length - index <= requiredLeft) return;
    }
    if (spec.repeatable && i === specs.length - 1) {
      values[i] = list.slice(index).join(" ");
      index = list.length;
    } else {
      values[i] = list[index];
      index += 1;
    }
  });
  return {values, extra: list.slice(index).join(" ")};
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {isMatcherToken, mapArgsToSpecs, flattenCatalog,
                    applyHomelabDomain};
}

// --- Homelab domain suffix ----------------------------------------------
// Mirrors app/homelab.py apply_domain: single label -> append suffix;
// already suffixed or other dotted name -> keep; localhost/IPs -> keep.
function applyHomelabDomain(addresses, domain) {
  const suffix = (domain || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!suffix || !(addresses || "").trim()) return addresses;
  return addresses.trim().split(/([,\s]+)/).map((token) => {
    if (!token || /^[,\s]+$/.test(token)) return token;
    const match = token.match(/^([a-z][a-z0-9+.-]*:\/\/)?([^/:]+)(.*)$/i);
    if (!match) return token;
    const host = match[2].toLowerCase();
    const keep = host === "localhost" || host.includes(".") ||
      host.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    return (match[1] || "") + (keep ? match[2] : host + "." + suffix) +
      match[3];
  }).join("");
}
