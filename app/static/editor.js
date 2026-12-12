"use strict";
// Structured Caddyfile editor. The model mirrors app/caddyfile.py
// nodes; unchanged nodes keep their exact raw source on the server,
// so comments and unknown directives survive a structured save.
document.addEventListener("DOMContentLoaded", () => {
  const model = JSON.parse(document.getElementById("model-data").textContent);
  const catalog = JSON.parse(document.getElementById("catalog-data").textContent);
  const panel = JSON.parse(
    document.getElementById("panel-data").textContent);
  const homelabDomain = panel.homelab_domain || "";
  const treeEl = document.getElementById("tree");
  const resultEl = document.getElementById("result");
  const removedHosts = new Set();
  let uid = 0;

  const flat = flattenCatalog(catalog);
  function findEntry(scope, name) {
    return flat.find((e) => e.scope === scope && e.name === name) ||
           flat.find((e) => e.name === name && !e.scope.includes(".")) ||
           flat.find((e) => e.name === name) || null;
  }
  function entriesForScope(scope) {
    return catalog.filter((e) => e.scope === scope);
  }
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(label, className, onClick) {
    const btn = el("button", className || "secondary small", label);
    btn.type = "button";
    btn.addEventListener("click", onClick);
    return btn;
  }
  // Icon action (move/delete): move is muted, delete is visibly red
  // at rest (compact icon, not a giant pill).
  function iconButton(glyph, title, danger, onClick) {
    const btn = el("button",
      "icon-btn" + (danger ? " danger" : ""), glyph);
    btn.type = "button";
    btn.title = title;
    btn.setAttribute("aria-label", title);
    btn.addEventListener("click", onClick);
    return btn;
  }
  function nodeActions(node, parent, onDelete) {
    const siblings = parent ? parent.children : model.children;
    const index = siblings.indexOf(node);
    const wrap = el("span", "actions");
    wrap.append(
      iconButton("↑", "Move up", false, () => {
        if (index > 0) {
          siblings.splice(index, 1);
          siblings.splice(index - 1, 0, node);
          render();
        }
      }),
      iconButton("↓", "Move down", false, () => {
        if (index < siblings.length - 1) {
          siblings.splice(index, 1);
          siblings.splice(index + 1, 0, node);
          render();
        }
      }),
      iconButton("×", "Delete", true, onDelete));
    return wrap;
  }
  function newNode(kind, name, header) {
    uid += 1;
    return {id: "new-" + uid, kind, name: name || "", header: header || "",
            args: [], comment: "", block: kind !== "directive",
            opaque: false, text: "", children: []};
  }
  function nodeFromEntry(entry) {
    const node = newNode(entry.name && entry.name.startsWith("@") ? "matcher" : "directive",
                         entry.name);
    node.block = Boolean(entry.block_required);
    (entry.args || []).forEach((arg) => {
      if (arg.required && arg.placeholder &&
          !arg.placeholder.includes("<") && !arg.placeholder.includes("|")) {
        node.args.push(arg.placeholder);
      }
    });
    return node;
  }
  function hostnamesOf(node) {
    if (node.kind !== "site") return [];
    return node.header.split(/[,\s]+/).map((token) =>
      token.replace(/^[a-z]+:\/\//i, "").split("/")[0].split(":")[0].toLowerCase()
    ).filter((h) => h.includes(".") && h !== "localhost" &&
      !/^\d+\.\d+\.\d+\.\d+$/.test(h) && !h.includes("*") && !h.includes("{"));
  }
  function collectHosts(node, into) {
    hostnamesOf(node).forEach((h) => into.add(h));
    (node.children || []).forEach((c) => collectHosts(c, into));
    return into;
  }

  function addSelect(entries, label, onAdd) {
    const select = document.createElement("select");
    select.className = "add-select";
    select.setAttribute("aria-label", label);
    const placeholder = el("option", "", label);
    placeholder.value = "";
    select.appendChild(placeholder);
    const groups = new Map();
    entries.forEach((entry) => {
      const group = entry.group || "Other";
      if (!groups.has(group)) {
        const optgroup = document.createElement("optgroup");
        optgroup.label = group;
        groups.set(group, optgroup);
        select.appendChild(optgroup);
      }
      const option = el("option", "", entry.name);
      option.title = entry.description || "";
      option.value = entry.scope + "\n" + entry.name;
      groups.get(group).appendChild(option);
    });
    select.addEventListener("change", () => {
      if (!select.value) return;
      const [scope, name] = select.value.split("\n");
      const entry = flat.find((e) => e.scope === scope && e.name === name) ||
                    entries.find((e) => e.name === name);
      if (entry) onAdd(entry);
      select.value = "";
    });
    return select;
  }

  function renderArgs(node, entry, container) {
    const specs = entry && entry.args && entry.args.length ? entry.args : null;
    const wrap = el("div", "args");
    if (!specs) {
      const field = el("div", "field");
      field.appendChild(el("label", "", "Arguments"));
      const input = document.createElement("input");
      input.value = (node.args || []).join(" ");
      input.placeholder = "space-separated arguments";
      input.addEventListener("input", () => {
        node.args = input.value.trim() ? input.value.trim().split(/\s+/) : [];
      });
      field.appendChild(input);
      wrap.appendChild(field);
    } else {
      // Optional leading matcher/name specs only consume an argument
      // when it actually is one (see mapArgsToSpecs in catalog.js):
      // `reverse_proxy 192.168.100.52:32400` is an upstream, not a
      // matcher.
      const {values, extra} = mapArgsToSpecs(specs, node.args || []);
      const rebuild = () => {
        const args = [];
        wrap.querySelectorAll("input[data-arg]").forEach((input) => {
          const value = input.value.trim();
          if (!value) return;
          if (input.dataset.repeatable) args.push(...value.split(/\s+/));
          else args.push(value);
        });
        const extraInput = wrap.querySelector("input[data-extra]");
        if (extraInput && extraInput.value.trim()) {
          args.push(...extraInput.value.trim().split(/\s+/));
        }
        node.args = args;
      };
      const optionalEmpty = [];
      specs.forEach((spec, i) => {
        const field = el("div", "field");
        field.appendChild(el("label", "",
          spec.name.replace(/_/g, " ") + (spec.required ? " *" : "")));
        const input = document.createElement("input");
        input.value = values[i] || "";
        input.placeholder = spec.placeholder || "";
        input.dataset.arg = spec.name;
        if (spec.repeatable) input.dataset.repeatable = "1";
        input.addEventListener("input", rebuild);
        field.appendChild(input);
        if (spec.help) field.appendChild(el("div", "hint", spec.help));
        else if (spec.name === "matcher") {
          field.appendChild(el("div", "hint",
            "Optional: @name, /path/* or *"));
        }
        // Empty optional fields (matcher, value, ...) stay hidden
        // behind a toggle so the common case is just the real args.
        if (!spec.required && !values[i]) optionalEmpty.push(field);
        else wrap.appendChild(field);
      });
      if (optionalEmpty.length) {
        const names = optionalEmpty.map((f) =>
          f.querySelector("label").textContent.toLowerCase());
        const toggle = button("+ " + names.join(", "),
          "ghost small extra-toggle", () => {
            optionalEmpty.forEach((f) => toggle.before(f));
            toggle.remove();
            const first = optionalEmpty[0].querySelector("input");
            if (first) first.focus();
          });
        wrap.appendChild(toggle);
      }
      const extraField = el("div", "field");
      extraField.appendChild(el("label", "", "Extra arguments"));
      const extraInput = document.createElement("input");
      extraInput.value = extra;
      extraInput.dataset.extra = "1";
      extraInput.placeholder = "anything not covered above";
      extraInput.addEventListener("input", rebuild);
      extraField.appendChild(extraInput);
      if (extra) {
        wrap.appendChild(extraField);
      } else {
        const toggle = button("+ extra arguments",
          "ghost small extra-toggle",
          () => { toggle.replaceWith(extraField); extraInput.focus(); });
        wrap.appendChild(toggle);
      }
    }
    container.appendChild(wrap);
  }

  function renderNode(node, parent, scope) {
    if (node.kind === "trivia") {
      const row = el("div", "trivia");
      const text = (node.text || "").trim();
      const label = el("span", "comment-text" + (text ? "" : " blank"),
        text || "blank line");
      label.title = "Click to edit";
      label.addEventListener("click", () => {
        const input = document.createElement("input");
        input.value = text;
        input.placeholder = "# comment (blank line if empty)";
        input.addEventListener("input", () => { node.text = input.value; });
        input.addEventListener("blur", render);
        input.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === "Escape") {
            input.blur();
          }
        });
        label.replaceWith(input);
        input.focus();
        input.select();
      });
      const actions = el("span", "actions");
      actions.appendChild(iconButton("×", "Delete", true, () => {
        parent.children = parent.children.filter((c) => c !== node);
        render();
      }));
      row.append(label, actions);
      return row;
    }
    const card = el("div", "node " + node.kind);
    if (node.line) card.dataset.line = String(node.line);
    const head = el("div", "node-head");
    const entry = node.kind === "directive" || node.kind === "matcher"
      ? findEntry(scope, node.name) : null;
    if (node.kind === "global") {
      head.appendChild(el("span", "kind", "Global"));
      head.appendChild(el("span", "grow mono", "{ global options }"));
    } else if (node.kind === "site" || node.kind === "snippet") {
      head.appendChild(el("span", "kind",
        node.kind === "site" ? "Site" : "Snippet"));
      const input = document.createElement("input");
      input.className = "site-address grow";
      input.value = node.kind === "site" ? node.header : node.name;
      input.placeholder = node.kind === "site"
        ? (homelabDomain ? "plex" : "example.com, app.home.lan:8443")
        : "snippet-name";
      input.setAttribute("aria-label",
        node.kind === "site" ? "Site addresses" : "Snippet name");
      const preview = el("span", "desc");
      const updatePreview = () => {
        if (node.kind !== "site" || !homelabDomain) return;
        const applied = applyHomelabDomain(input.value, homelabDomain);
        preview.textContent = applied && applied !== input.value.trim()
          ? "→ " + applied : "";
      };
      input.addEventListener("input", () => {
        if (node.kind === "site") {
          // Saved address gets the homelab suffix; the field keeps
          // showing what was typed until blur re-renders it in full.
          node.header = applyHomelabDomain(input.value, homelabDomain);
          updatePreview();
        } else {
          node.name = input.value;
          node.header = "(" + input.value + ")";
        }
      });
      input.addEventListener("blur", () => {
        if (node.kind === "site" && homelabDomain &&
            input.value.trim() !== node.header) render();
      });
      head.appendChild(input);
      if (node.kind === "site" && homelabDomain) {
        head.appendChild(preview);
        updatePreview();
      }
    } else {
      const nameInput = document.createElement("input");
      nameInput.className = "directive-name";
      nameInput.value = node.name;
      nameInput.setAttribute("aria-label", "Directive name");
      nameInput.addEventListener("input", () => {
        node.name = nameInput.value;
      });
      head.appendChild(nameInput);
      if (entry && entry.description) {
        const desc = el("span", "desc grow", entry.description);
        desc.title = entry.description;
        head.appendChild(desc);
      } else {
        head.appendChild(el("span", "grow"));
      }
      if (node.opaque) {
        head.appendChild(el("span", "badge warn",
          "preserved verbatim"));
      }
    }
    head.appendChild(nodeActions(node, parent, () => {
      hostnamesOf(node).forEach((h) => removedHosts.add(h));
      const siblings = parent ? parent.children : model.children;
      siblings.splice(siblings.indexOf(node), 1);
      render();
    }));
    card.appendChild(head);

    if ((node.kind === "directive" || node.kind === "matcher") &&
        !node.opaque) {
      renderArgs(node, entry, card);
    }

    const childScope = node.kind === "global" ? "global"
      : node.kind === "site" || node.kind === "snippet" ? "site"
      : entry ? entry.scope + "." + entry.name : scope;
    const childrenEl = el("div", "children");
    (node.children || []).forEach((child) =>
      childrenEl.appendChild(renderNode(child, node, childScope)));
    card.appendChild(childrenEl);

    const toolbar = el("div", "toolbar");
    if (node.kind === "global") {
      toolbar.appendChild(addSelect(entriesForScope("global"),
        "+ Add global option…", (e) => {
          node.children.push(nodeFromEntry(e)); render();
        }));
    } else if (node.kind === "site" || node.kind === "snippet") {
      toolbar.appendChild(addSelect(entriesForScope("site"),
        "+ Add directive…", (e) => {
          node.children.push(nodeFromEntry(e)); render();
        }));
      toolbar.appendChild(button("+ Matcher definition", "ghost small", () => {
        const matcher = newNode("matcher", "@matcher");
        matcher.args = ["path", "/example/*"];
        node.children.push(matcher); render();
      }));
      toolbar.appendChild(button("+ Comment", "ghost small", () => {
        const trivia = newNode("trivia");
        trivia.text = "# comment";
        node.children.push(trivia); render();
      }));
    } else if (entry && (entry.subdirectives || []).length) {
      toolbar.appendChild(addSelect(entry.subdirectives,
        "+ Add subdirective…", (e) => {
          node.block = true;
          node.children.push(nodeFromEntry(e)); render();
        }));
    }
    if (entry && entry.contains_scope) {
      toolbar.appendChild(addSelect(entriesForScope(entry.contains_scope),
        "+ Add " + entry.contains_scope + " directive…", (e) => {
          node.block = true;
          node.children.push(nodeFromEntry(e)); render();
        }));
    }
    if (node.kind === "directive" || node.kind === "matcher") {
      toolbar.appendChild(button(
        node.block ? "Remove block" : "Add block { }",
        node.block ? "danger small" : "ghost small", () => {
          node.block = !node.block;
          if (!node.block) node.children = [];
          render();
        }));
    }
    if (toolbar.children.length) card.appendChild(toolbar);
    return card;
  }

  function render() {
    treeEl.innerHTML = "";
    const toolbar = el("div", "toolbar");
    if (!model.children.some((c) => c.kind === "global")) {
      toolbar.appendChild(button("+ Global options block", "secondary", () => {
        model.children.unshift(newNode("global")); render();
      }));
    }
    toolbar.appendChild(button("+ Site block", "secondary", () => {
      const site = newNode("site", "",
        homelabDomain ? "" : "app.home.lan");
      const proxy = findEntry("site", "reverse_proxy");
      if (proxy) {
        const node = nodeFromEntry(proxy);
        node.args = ["localhost:8080"];
        site.children.push(node);
      }
      model.children.push(site); render();
    }));
    toolbar.appendChild(button("+ Snippet", "secondary", () => {
      const snippet = newNode("snippet", "common", "(common)");
      model.children.push(snippet); render();
    }));
    treeEl.appendChild(toolbar);
    model.children.forEach((child) =>
      treeEl.appendChild(renderNode(child, model, "site")));
  }

  async function call(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: {"Content-Type": "application/json",
                "X-CSRF-Token": csrfToken()},
      body: JSON.stringify(payload)
    });
    let data = {};
    try { data = await response.json(); } catch (e) { /* ignore */ }
    return {ok: response.ok, data};
  }

  // Validation errors point at a line in the candidate config; map
  // it to the deepest block starting at or before that line and
  // highlight it. Banner entries are clickable to jump there.
  function nodeForLine(line) {
    let best = null;
    treeEl.querySelectorAll(".node[data-line]").forEach((card) => {
      if (Number(card.dataset.line) <= line) best = card;
    });
    return best;
  }
  function clearEditorErrors() {
    treeEl.querySelectorAll(".node-error").forEach((card) =>
      card.classList.remove("node-error"));
    treeEl.querySelectorAll(".node-warning").forEach((card) =>
      card.classList.remove("node-warning"));
  }
  // Amber lint warnings: outline the mapped block, clickable
  // banner entries jump to it. Non-blocking, never silent.
  function showEditorWarnings(head, warnings, jump) {
    clearEditorErrors();
    const jumpTo = (line) => {
      const card = nodeForLine(line);
      if (card) {
        card.scrollIntoView({block: "center", behavior: "smooth"});
      }
    };
    showWarningList(resultEl, head, warnings, jumpTo, null);
    (warnings || []).forEach((entry) => {
      if (!entry || !entry.line) return;
      const card = nodeForLine(entry.line);
      if (card) card.classList.add("node-warning");
    });
    const first = (warnings || []).find((w) => w && w.line);
    if (jump && first) jumpTo(first.line);
  }
  function showEditorErrors(data, fallback) {
    clearEditorErrors();
    const jump = (line) => {
      const card = nodeForLine(line);
      if (card) {
        card.scrollIntoView({block: "center", behavior: "smooth"});
      }
    };
    showErrorList(resultEl, data.errors, fallback, jump);
    (data.warnings || []).forEach((entry) => {
      const row = document.createElement("div");
      row.className = "warning-row";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "warning-jump";
      btn.textContent = "⚠ " + warningText(entry);
      btn.addEventListener("click", () => {
        if (entry.line) jump(entry.line);
      });
      row.appendChild(btn);
      resultEl.appendChild(row);
      if (entry.line) {
        const card = nodeForLine(entry.line);
        if (card) card.classList.add("node-warning");
      }
    });
    (data.errors || []).forEach((entry) => {
      if (!entry || !entry.line) return;
      const card = nodeForLine(entry.line);
      if (card) card.classList.add("node-error");
    });
    const first = (data.errors || []).find((e) => e && e.line);
    if (first) jump(first.line);
  }
  treeEl.addEventListener("input", () => {
    clearEditorErrors();
    if (resultEl.classList.contains("error") ||
        resultEl.classList.contains("warning")) {
      resultEl.className = "result";
      resultEl.textContent = "";
    }
  });

  document.getElementById("validate-btn").addEventListener("click", async () => {
    const {ok, data} = await call("/api/validate", {model});
    if (!(ok && data.ok !== false)) {
      showEditorErrors(data, data.error || "Invalid configuration.");
      return;
    }
    if ((data.warnings || []).length) {
      showEditorWarnings(data.message || "Valid.",
        data.warnings, false);
    } else {
      clearEditorErrors();
      showResult(resultEl, true, data.message || "Valid.", false);
    }
  });
  document.getElementById("save-btn").addEventListener("click", async () => {
    const currentHosts = collectHosts(model, new Set());
    const remove = [...removedHosts].filter((h) => !currentHosts.has(h));
    const {ok, data} = await call("/api/save/structured", {
      model,
      dns_add: document.getElementById("dns-add").checked,
      dns_remove: document.getElementById("dns-remove").checked
        ? remove : false
    });
    if (!(ok && data.ok !== false) &&
        (data.errors || []).some((e) => e && e.line)) {
      showEditorErrors(data, formatSaveResult(data));
      return;
    }
    const dnsFailed = data.dns && data.dns.ok === false;
    if (ok && data.ok !== false &&
        (data.warnings || []).length) {
      showEditorWarnings(formatSaveResult(
        Object.assign({}, data, {warnings: []})),
        data.warnings, false);
    } else {
      clearEditorErrors();
      showResult(resultEl, ok && data.ok !== false,
        formatSaveResult(data),
        dnsFailed || (data.warnings || []).length > 0);
    }
    if (ok && data.ok !== false) removedHosts.clear();
  });

  const catalogEl = document.getElementById("catalog");
  renderCatalog(catalogEl, catalog, (entry) => {
    // Clicking a catalog entry adds it in the right place.
    if (entry.scope === "global") {
      let global = model.children.find((c) => c.kind === "global");
      if (!global) {
        global = newNode("global");
        model.children.unshift(global);
      }
      global.children.push(nodeFromEntry(entry));
    } else if (entry.scope === "site" || entry.scope === "matcher") {
      let site = model.children.find((c) => c.kind === "site");
      if (!site) {
        site = newNode("site", "", homelabDomain ? "" : "app.home.lan");
        model.children.push(site);
      }
      site.children.push(nodeFromEntry(entry));
    } else {
      showResult(resultEl, true,
        entry.name + " is a subdirective of " + entry.scope +
        " — add it from that directive's “+ Add subdirective” menu. " +
        "Template: " + (entry.template || entry.name), true);
      return;
    }
    render();
  });
  wireCatalogSearch(document.getElementById("catalog-search"), catalogEl);
  render();
});
