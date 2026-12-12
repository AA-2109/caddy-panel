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
    const up = iconButton("↑",
      index > 0 ? "Move up" : "Already first", false, () => {
        siblings.splice(index, 1);
        siblings.splice(index - 1, 0, node);
        render();
      });
    up.disabled = index <= 0;
    const down = iconButton("↓",
      index < siblings.length - 1 ? "Move down" : "Already last",
      false, () => {
        siblings.splice(index, 1);
        siblings.splice(index + 1, 0, node);
        render();
      });
    down.disabled = index >= siblings.length - 1;
    wrap.append(up, down,
      iconButton("×", "Delete " + ({
        site: "site", global: "global options block",
        snippet: "snippet", matcher: "matcher",
        directive: "directive", trivia: "line",
      }[node.kind] || "item"), true, onDelete));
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
      if (!arg.required || !arg.placeholder) return;
      if (!arg.placeholder.includes("<") &&
          !arg.placeholder.includes("|")) {
        node.args.push(arg.placeholder);
      } else if (/^[A-Za-z][A-Za-z0-9_-]*(\|[A-Za-z0-9_./-]+)+$/
          .test(arg.placeholder)) {
        // Enum-like placeholder (health_method GET|HEAD): prefill
        // the first alternative so the inserted directive is valid;
        // the field is focused+selected so typing replaces it.
        node.args.push(arg.placeholder.split("|")[0]);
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
    placeholder.disabled = true;
    placeholder.selected = true;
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
      input.placeholder = "Space-separated arguments";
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
      // Empty optional fields (matcher, value, ...) stay hidden
      // behind a toggle so the common case is just the real args.
      // Shown optional fields get a red clear x that empties and
      // hides them again, back to the toggle state.
      const hiddenOptional = [];
      let optionalToggle = null;
      const refreshOptionalToggle = () => {
        if (optionalToggle) optionalToggle.remove();
        optionalToggle = null;
        if (!hiddenOptional.length) return;
        const names = hiddenOptional.map((f) =>
          f.dataset.fieldName.toLowerCase());
        optionalToggle = button("+ " + names.join(", "),
          "ghost small extra-toggle", () => {
            const showing = hiddenOptional.splice(0);
            showing.forEach((f) => optionalToggle.before(f));
            refreshOptionalToggle();
            const first = showing[0].querySelector("input");
            if (first) first.focus();
          });
        wrap.appendChild(optionalToggle);
      };
      specs.forEach((spec, i) => {
        const field = el("div", "field");
        const labelText = spec.name.replace(/_/g, " ") +
          (spec.required ? " *" : "");
        field.dataset.fieldName = spec.name.replace(/_/g, " ");
        const input = document.createElement("input");
        input.value = values[i] || "";
        input.placeholder = spec.placeholder || "";
        input.dataset.arg = spec.name;
        if (spec.repeatable) input.dataset.repeatable = "1";
        input.addEventListener("input", rebuild);
        if (!spec.required) {
          const head = el("div", "field-head");
          head.appendChild(el("label", "", labelText));
          const clear = iconButton("×",
            "Clear " + field.dataset.fieldName.toLowerCase(), true,
            () => {
              input.value = "";
              rebuild();
              field.remove();
              hiddenOptional.push(field);
              refreshOptionalToggle();
            });
          clear.classList.add("field-clear");
          head.appendChild(clear);
          field.appendChild(head);
        } else {
          field.appendChild(el("label", "", labelText));
        }
        field.appendChild(input);
        if (spec.help) field.appendChild(el("div", "hint", spec.help));
        else if (spec.name === "matcher") {
          field.appendChild(el("div", "hint",
            "Optional: @name, /path/* or *"));
        }
        if (!spec.required && !values[i]) hiddenOptional.push(field);
        else wrap.appendChild(field);
      });
      refreshOptionalToggle();
      const extraField = el("div", "field");
      const extraHead = el("div", "field-head");
      extraHead.appendChild(el("label", "", "Extra arguments"));
      const extraInput = document.createElement("input");
      extraInput.value = extra;
      extraInput.dataset.extra = "1";
      extraInput.placeholder = "Anything else";
      extraInput.addEventListener("input", rebuild);
      const extraToggle = button("+ extra arguments",
        "ghost small extra-toggle",
        () => { extraToggle.replaceWith(extraField); extraInput.focus(); });
      const extraClear = iconButton("×", "Clear extra arguments",
        true, () => {
          extraInput.value = "";
          rebuild();
          extraField.replaceWith(extraToggle);
        });
      extraClear.classList.add("field-clear");
      extraHead.appendChild(extraClear);
      extraField.appendChild(extraHead);
      extraField.appendChild(extraInput);
      extraField.appendChild(el("div", "hint",
        "Anything not covered by the fields above."));
      if (extra) wrap.appendChild(extraField);
      else wrap.appendChild(extraToggle);
    }
    container.appendChild(wrap);
  }

  function renderNode(node, parent, scope) {
    if (node.kind === "trivia") {
      const text = (node.text || "").trim();
      const row = el("div", "trivia" + (text ? " comment" : ""));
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
    card.dataset.nodeId = node.id;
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
        desc.dataset.tip = entry.description;
        desc.tabIndex = 0;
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
    if (node.block && !(node.children || []).length &&
        (node.kind === "directive" || node.kind === "matcher")) {
      childrenEl.appendChild(el("div", "empty-block",
        "{ } Empty block — choose a subdirective below to add one."));
    }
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
      const blockButton = button(
        node.block ? "Remove block { }" : "Add block { }",
        node.block ? "danger small" : "ghost small", () => {
          if (node.block) {
            const count = (node.children || []).length;
            if (count && !confirm(
                "Remove the { } block and its " + count +
                " subdirective(s)? The directive line is kept.")) {
              return;
            }
            node.block = false;
            node.children = [];
            render();
          } else {
            node.block = true;
            render();
            const select = treeEl.querySelector(
              '[data-node-id="' + node.id + '"] .add-select');
            if (select) select.focus();
          }
        });
      blockButton.title = node.block
        ? "Remove the { } subdirective block, keep the directive line"
        : "Add a { } block for subdirectives";
      toolbar.appendChild(blockButton);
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

  // --- Catalog click-to-insert --------------------------------------
  // Clicking a reference entry inserts it (see planCatalogInsert in
  // catalog.js): one possible destination applies immediately,
  // several open a chooser anchored at the clicked entry, missing
  // parents are created. The inserted node is scrolled to,
  // highlighted, and its first field focused.
  let chooserEl = null;
  function closeChooser() {
    if (chooserEl) chooserEl.remove();
    chooserEl = null;
  }
  function revealNode(node, message) {
    render();
    const card = treeEl.querySelector(
      '[data-node-id="' + node.id + '"]');
    if (card) {
      card.classList.add("node-inserted");
      card.scrollIntoView({block: "center", behavior: "smooth"});
      const input = card.querySelector(".args input") ||
        card.querySelector(".site-address, .directive-name, input, select");
      if (input) {
        input.focus({preventScroll: true});
        if (input.select) input.select();
      }
      setTimeout(() => card.classList.remove("node-inserted"), 2600);
    }
    if (message) showResult(resultEl, true, message, false);
  }
  function entryNode(entry) {
    if (entry.name === "response_matcher") {
      const node = newNode("matcher", "@matcher");
      node.block = true;
      return node;
    }
    return nodeFromEntry(entry);
  }
  function executeInsert(entry, choice) {
    closeChooser();
    if (choice.existing) {
      revealNode(choice.existing,
        entry.name + " is already in " +
        (choice.parentLabel || "the configuration") +
        " — highlighted it instead of adding a duplicate.");
      return;
    }
    if (choice.special === "global-block") {
      const global = newNode("global");
      model.children.unshift(global);
      revealNode(global, "Added the global options block.");
      return;
    }
    if (choice.special === "site-block" || choice.special === "snippet") {
      const node = choice.special === "snippet"
        ? newNode("snippet", "common", "(common)")
        : newNode("site", "", homelabDomain ? "" : "app.home.lan");
      model.children.push(node);
      revealNode(node, choice.special === "snippet"
        ? "Added a snippet — name it, then use it via import."
        : "Added a site block — set its address.");
      return;
    }
    let parent = choice.parent || null;
    let parentLabel = choice.parentLabel || "";
    if (choice.ensureGlobal) {
      parent = model.children.find((c) => c.kind === "global");
      if (!parent) {
        parent = newNode("global");
        model.children.unshift(parent);
      }
      parentLabel = "Global options";
    } else if (choice.newSite) {
      parent = newNode("site", "", homelabDomain ? "" : "app.home.lan");
      model.children.push(parent);
      parentLabel = "the new site block";
    }
    if (choice.createMatcherDef) {
      const matcher = newNode("matcher", "@matcher");
      matcher.block = true;
      parent.children.push(matcher);
      parent = matcher;
      parentLabel += " › @matcher";
    }
    // Create any missing ancestor directives (e.g. reverse_proxy
    // for health_method, transport for its subdirectives).
    const segments = (choice.chainFromScope || entry.scope).split(".");
    (choice.ancestors || []).forEach((name, i) => {
      const scope = segments.concat(
        (choice.ancestors || []).slice(0, i)).join(".");
      const ancestorEntry = catalogEntryFor(flat, scope, name);
      const node = ancestorEntry ? nodeFromEntry(ancestorEntry)
        : newNode("directive", name);
      node.block = true;
      parent.children.push(node);
      parent = node;
      parentLabel += " › " + name;
    });
    const node = entryNode(entry);
    if (parent.kind === "directive" || parent.kind === "matcher") {
      parent.block = true;
    }
    parent.children.push(node);
    const created = (choice.ancestors || []).length ||
      choice.createMatcherDef || choice.newSite || choice.ensureGlobal;
    revealNode(node,
      "Added " + entry.name + " to " + parentLabel + "." +
      (created ? " Missing parent block(s) were created for it." : ""));
  }
  function showChooser(entry, entryEl, choices) {
    closeChooser();
    chooserEl = el("div", "catalog-chooser");
    chooserEl.appendChild(el("div", "chooser-head",
      "Add " + entry.name + " to:"));
    choices.forEach((choice) => {
      const btn = button(choice.label, "secondary small chooser-choice",
        () => executeInsert(entry, choice));
      chooserEl.appendChild(btn);
    });
    chooserEl.appendChild(button("Cancel", "ghost small", closeChooser));
    chooserEl.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeChooser();
    });
    entryEl.after(chooserEl);
    const first = chooserEl.querySelector(".chooser-choice");
    if (first) first.focus();
  }

  const catalogEl = document.getElementById("catalog");
  renderCatalog(catalogEl, catalog, (entry, entryEl) => {
    const plan = planCatalogInsert(model, flat, entry);
    if (plan.action === "choose") showChooser(entry, entryEl, plan.choices);
    else executeInsert(entry, plan.choices[0]);
  });
  wireCatalogSearch(document.getElementById("catalog-search"), catalogEl);
  render();
});
