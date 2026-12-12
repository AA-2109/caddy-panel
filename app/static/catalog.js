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
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "entry-copy";
      copy.textContent = "Copy";
      copy.title = "Copy template";
      copy.addEventListener("click", (event) => {
        event.stopPropagation();
        const text = entry.template || entry.name;
        const done = () => {
          copy.textContent = "Copied";
          setTimeout(() => { copy.textContent = "Copy"; }, 1400);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, done);
        } else {
          const area = document.createElement("textarea");
          area.value = text;
          document.body.appendChild(area);
          area.select();
          try { document.execCommand("copy"); } catch (e) { /* ignore */ }
          area.remove();
          done();
        }
      });
      div.append(title, desc, tpl, copy);
      div.title = "Click to add to the configuration";
      div.tabIndex = 0;
      div.setAttribute("role", "button");
      div.addEventListener("click", () => onInsert(entry, div));
      div.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onInsert(entry, div);
        }
      });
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
    if (data.dns.message) lines.push(data.dns.message);
    (data.dns.lines || []).forEach((line) =>
      lines.push("  " + line));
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

// --- Catalog click-to-insert routing ------------------------------------
// Clicking a reference entry must insert it, never dead-end in an
// informational banner. planCatalogInsert() is pure (model + flat
// catalog in, choices out) so it is unit-tested under Node; the
// structured editor executes the chosen plan.
//
// A catalog entry's scope names its parent chain: health_method has
// scope "site.reverse_proxy" (parent directive reverse_proxy in a
// site), a transport subdirective "site.reverse_proxy.transport", a
// global log option "global.log", a matcher "matcher". A model node
// can parent an entry when the scope it provides (its child scope, or
// a contains_scope like handle's "site") equals the entry scope. When
// no exact parent exists, the deepest node providing a prefix of the
// scope becomes the chain root and the missing ancestors are created
// (clicking health_method with no reverse_proxy anywhere creates
// reverse_proxy + health_method in a site). One possible destination
// applies immediately; several produce a chooser.

function catalogEntryFor(flat, scope, name) {
  return flat.find((e) => e.scope === scope && e.name === name) ||
         flat.find((e) => e.name === name && !e.scope.includes(".")) ||
         flat.find((e) => e.name === name) || null;
}

// Scopes a model node provides for its children. `scope` is the scope
// the node itself sits in; `parent` is its parent node (or null).
function nodeProvidedScopes(flat, node, scope, parent) {
  if (node.kind === "global") return ["global"];
  if (node.kind === "site" || node.kind === "snippet") return ["site"];
  if (node.kind === "matcher") {
    // A matcher definition inside reverse_proxy/intercept is a
    // response matcher; its children carry that dotted scope.
    if (parent && (parent.name === "reverse_proxy" ||
                   parent.name === "intercept")) {
      return ["site." + parent.name + ".response_matcher", "matcher"];
    }
    return ["matcher"];
  }
  if (node.kind === "directive") {
    const entry = catalogEntryFor(flat, scope, node.name);
    if (!entry) return [];
    const scopes = [entry.scope + "." + entry.name];
    if (entry.contains_scope) scopes.push(entry.contains_scope);
    return scopes;
  }
  return [];
}

function nodeLabelSegment(node) {
  if (node.kind === "global") return "Global options";
  if (node.kind === "site") return node.header || "(unnamed site)";
  if (node.kind === "snippet") return "(" + (node.name || "snippet") + ")";
  if (node.kind === "matcher") return node.name || "@matcher";
  let label = node.name || "directive";
  const args = (node.args || []).join(" ");
  if (args) {
    label += " (" + (args.length > 36 ? args.slice(0, 36) + "…" : args) + ")";
  }
  return label;
}

// Walk every non-trivia node with its provided scopes and a human
// label path ("miniflux.home.arpa › reverse_proxy (…:8080)").
function walkModelNodes(model, flat) {
  const found = [];
  function walk(node, parent, scope, labelPath) {
    if (!node || node.kind === "trivia" || node.kind === "document") {
      (node && node.children || []).forEach((child) =>
        walk(child, node, scope, labelPath));
      return;
    }
    const scopes = nodeProvidedScopes(flat, node, scope, parent);
    const label = labelPath.concat(nodeLabelSegment(node)).join(" › ");
    found.push({node, parent, scopes, label});
    const childScope = scopes[0] || scope;
    (node.children || []).forEach((child) =>
      walk(child, node, childScope, labelPath.concat(
        nodeLabelSegment(node))));
  }
  (model.children || []).forEach((child) => walk(child, model, "site", []));
  return found;
}

function existingChild(parent, entry) {
  // Singleton-ish entries (subdirectives, global options, matchers)
  // already present under the target are highlighted instead of
  // duplicated. Site directives are often legitimately repeatable
  // (handle, header, ...), so they always insert fresh.
  if (entry.scope === "site") return null;
  return (parent.children || []).find((child) =>
    child.kind !== "trivia" &&
    (child.name === entry.name ||
     (entry.name === "response_matcher" && child.kind === "matcher"))) ||
    null;
}

function planCatalogInsert(model, flat, entry) {
  const nodes = walkModelNodes(model, flat);
  const sites = nodes.filter((n) => n.node.kind === "site");
  const choice = (fields) => Object.assign({label: ""}, fields);
  const finish = (choices) => ({
    action: choices.length > 1 ? "choose" : "apply",
    choices,
  });

  // Pseudo entries describe blocks, not directives.
  if (entry.pseudo && entry.name === "global_block") {
    const global = nodes.find((n) => n.node.kind === "global");
    return finish([global
      ? choice({label: "Global options", existing: global.node,
                parentLabel: "Global options"})
      : choice({label: "Global options", special: "global-block"})]);
  }
  if (entry.pseudo && entry.name === "site_block") {
    return finish([choice({label: "New site block",
                           special: "site-block"})]);
  }
  if (entry.pseudo && entry.name === "snippet") {
    return finish([choice({label: "New snippet", special: "snippet"})]);
  }
  if (entry.pseudo && entry.name === "matcher") {
    if (!sites.length) {
      return finish([choice({label: "New site block with @matcher",
                             newSite: true, createMatcherDef: true,
                             chainFromScope: "matcher", ancestors: []})]);
    }
    const choices = sites.map((site) => choice({
      label: "New @matcher in " + site.label,
      parent: site.node, parentLabel: site.label,
      createMatcherDef: true, chainFromScope: "matcher", ancestors: [],
    }));
    if (choices.length > 1) {
      choices.push(choice({label: "New site block with @matcher",
                           newSite: true, createMatcherDef: true,
                           chainFromScope: "matcher", ancestors: []}));
    }
    return finish(choices);
  }

  // Exact parents already in the config.
  const exact = nodes.filter((n) => n.scopes.includes(entry.scope));
  if (exact.length) {
    const choices = exact.map((target) => {
      const existing = existingChild(target.node, entry);
      return choice({
        label: target.label + (existing
          ? " — already has " + entry.name : ""),
        parent: target.node, parentLabel: target.label,
        existing: existing || undefined,
      });
    });
    if (entry.scope === "site" && choices.length > 1) {
      choices.push(choice({label: "New site block", newSite: true,
                           chainFromScope: "site", ancestors: []}));
    }
    return finish(choices);
  }

  // No exact parent: create the missing ancestor chain under the
  // deepest node providing a prefix of the entry scope.
  const segments = entry.scope.split(".");
  const ancestorsAfter = (providedScope) =>
    segments.slice(providedScope.split(".").length);
  let roots = [];
  let bestDepth = -1;
  nodes.forEach((n) => {
    n.scopes.forEach((provided) => {
      if (entry.scope.startsWith(provided + ".")) {
        const depth = provided.split(".").length;
        if (depth > bestDepth) { bestDepth = depth; roots = []; }
        if (depth === bestDepth &&
            !roots.some((r) => r.node === n.node)) {
          roots.push({node: n.node, label: n.label, provided});
        }
      }
    });
  });
  // Matcher entries can also start from a site by creating the
  // @matcher definition there first.
  if (segments[0] === "matcher" && !roots.length) {
    roots = sites.map((site) => ({node: site.node, label: site.label,
                                  provided: "site", matcherDef: true}));
  }
  if (roots.length) {
    const chainNames = (provided) => ancestorsAfter(
      provided === "site" && segments[0] === "matcher"
        ? "matcher" : provided);
    const choices = roots.map((root) => {
      const ancestors = chainNames(root.provided);
      const create = ancestors.concat(entry.name).join(" › ");
      return choice({
        label: "Create " + create + " in " + root.label,
        parent: root.node, parentLabel: root.label,
        createMatcherDef: Boolean(root.matcherDef),
        chainFromScope: root.matcherDef ? "matcher" : root.provided,
        ancestors,
      });
    });
    if ((segments[0] === "site" || segments[0] === "matcher") &&
        choices.length > 1) {
      const ancestors = segments.slice(1);
      choices.push(choice({
        label: "New site block with " +
          ancestors.concat(entry.name).join(" › "),
        newSite: true,
        createMatcherDef: segments[0] === "matcher",
        chainFromScope: segments[0], ancestors,
      }));
    }
    return finish(choices);
  }

  // Nothing to build on: create the root block too.
  if (segments[0] === "global") {
    return finish([choice({
      label: "Global options", ensureGlobal: true,
      chainFromScope: "global", ancestors: segments.slice(1),
    })]);
  }
  return finish([choice({
    label: "New site block with " +
      segments.slice(1).concat(entry.name).join(" › "),
    newSite: true,
    createMatcherDef: segments[0] === "matcher",
    chainFromScope: segments[0], ancestors: segments.slice(1),
  })]);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {isMatcherToken, mapArgsToSpecs, flattenCatalog,
                    applyHomelabDomain, catalogEntryFor,
                    nodeProvidedScopes, walkModelNodes,
                    planCatalogInsert};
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
