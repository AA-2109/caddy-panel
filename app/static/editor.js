"use strict";
// Structured Caddyfile editor. The model mirrors app/caddyfile.py
// nodes; unchanged nodes keep their exact raw source on the server,
// so comments and unknown directives survive a structured save.
document.addEventListener("DOMContentLoaded", () => {
  const model = JSON.parse(document.getElementById("model-data").textContent);
  const catalog = JSON.parse(document.getElementById("catalog-data").textContent);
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
    const wrap = el("span");
    const select = document.createElement("select");
    select.style.width = "auto";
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
      const option = el("option", "", entry.name + " — " + (entry.description || ""));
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
    wrap.appendChild(select);
    return wrap;
  }

  function renderArgs(node, entry, container) {
    const specs = entry && entry.args && entry.args.length ? entry.args : null;
    const wrap = el("div", "args");
    if (!specs) {
      const field = el("div");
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
      const values = [];
      let index = 0;
      specs.forEach((spec, i) => {
        if (spec.repeatable && i === specs.length - 1) {
          values.push((node.args || []).slice(index).join(" "));
        } else {
          values.push((node.args || [])[index] || "");
          index += 1;
        }
      });
      const extra = (node.args || []).length >
        specs.filter((s) => !s.repeatable).length +
        (specs.some((s) => s.repeatable) ? 0 : 0) &&
        !specs.some((s) => s.repeatable)
        ? (node.args || []).slice(specs.length).join(" ") : "";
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
      specs.forEach((spec, i) => {
        const field = el("div");
        field.appendChild(el("label", "",
          spec.name + (spec.required ? " *" : "") +
          (spec.help ? " — " + spec.help : "")));
        const input = document.createElement("input");
        input.value = values[i] || "";
        input.placeholder = spec.placeholder || "";
        input.dataset.arg = spec.name;
        if (spec.repeatable) input.dataset.repeatable = "1";
        input.addEventListener("input", rebuild);
        field.appendChild(input);
        wrap.appendChild(field);
      });
      const extraField = el("div");
      extraField.appendChild(el("label", "", "Extra arguments"));
      const extraInput = document.createElement("input");
      extraInput.value = extra;
      extraInput.dataset.extra = "1";
      extraInput.placeholder = "anything not covered above";
      extraInput.addEventListener("input", rebuild);
      extraField.appendChild(extraInput);
      wrap.appendChild(extraField);
    }
    container.appendChild(wrap);
  }

  function renderNode(node, parent, scope) {
    if (node.kind === "trivia") {
      const row = el("div", "trivia");
      const input = document.createElement("input");
      input.value = (node.text || "").trim();
      input.placeholder = "# comment (blank line if empty)";
      input.addEventListener("input", () => { node.text = input.value; });
      row.append(input, button("Delete", "danger small", () => {
        parent.children = parent.children.filter((c) => c !== node);
        render();
      }));
      return row;
    }
    const card = el("div", "node " + node.kind);
    const head = el("div", "node-head");
    const entry = node.kind === "directive" || node.kind === "matcher"
      ? findEntry(scope, node.name) : null;
    if (node.kind === "global") {
      head.appendChild(el("span", "name", "{ global options }"));
    } else if (node.kind === "site" || node.kind === "snippet") {
      head.appendChild(el("span", "name",
        node.kind === "site" ? "site" : "snippet"));
      const input = document.createElement("input");
      input.style.width = "auto";
      input.style.flex = "1";
      input.value = node.kind === "site" ? node.header : node.name;
      input.placeholder = node.kind === "site"
        ? "example.com, app.home.lan:8443" : "snippet-name";
      input.addEventListener("input", () => {
        if (node.kind === "site") node.header = input.value;
        else { node.name = input.value; node.header = "(" + input.value + ")"; }
      });
      head.appendChild(input);
    } else {
      const nameInput = document.createElement("input");
      nameInput.style.width = "auto";
      nameInput.value = node.name;
      nameInput.addEventListener("input", () => { node.name = nameInput.value; });
      head.appendChild(nameInput);
      if (entry) head.appendChild(el("span", "desc", entry.description || ""));
      if (node.opaque) {
        head.appendChild(el("span", "badge warn",
          "preserved verbatim (heredoc/continuation)"));
      }
    }
    const siblings = parent ? parent.children : model.children;
    const index = siblings.indexOf(node);
    head.append(
      button("↑", "secondary small", () => {
        if (index > 0) {
          siblings.splice(index, 1);
          siblings.splice(index - 1, 0, node);
          render();
        }
      }),
      button("↓", "secondary small", () => {
        if (index < siblings.length - 1) {
          siblings.splice(index, 1);
          siblings.splice(index + 1, 0, node);
          render();
        }
      }),
      button("Delete", "danger small", () => {
        hostnamesOf(node).forEach((h) => removedHosts.add(h));
        siblings.splice(index, 1);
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
      toolbar.appendChild(button("+ Matcher definition", "secondary small", () => {
        const matcher = newNode("matcher", "@matcher");
        matcher.args = ["path", "/example/*"];
        node.children.push(matcher); render();
      }));
      toolbar.appendChild(button("+ Comment", "secondary small", () => {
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
        "secondary small", () => {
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
      const site = newNode("site", "", "app.home.lan");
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

  document.getElementById("validate-btn").addEventListener("click", async () => {
    const {ok, data} = await call("/api/validate", {model});
    showResult(resultEl, ok && data.ok !== false,
      data.message || data.error || "Valid.",
      (data.warnings || []).length > 0);
    if ((data.warnings || []).length) {
      resultEl.textContent += "\n" +
        data.warnings.map((w) => "Warning: " + w).join("\n");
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
    const dnsFailed = data.dns && data.dns.ok === false;
    showResult(resultEl, ok && data.ok !== false,
      formatSaveResult(data),
      dnsFailed || (data.warnings || []).length > 0);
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
        site = newNode("site", "", "app.home.lan");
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
