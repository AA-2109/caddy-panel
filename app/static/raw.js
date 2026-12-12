"use strict";
document.addEventListener("DOMContentLoaded", () => {
  const catalog = JSON.parse(document.getElementById("catalog-data").textContent);
  const textarea = document.getElementById("raw-text");
  const backdrop = document.getElementById("code-backdrop");
  const gutter = document.getElementById("code-gutter");
  const result = document.getElementById("result");
  const container = document.getElementById("catalog");
  let errorLines = new Set();
  let warningLines = new Set();
  let currentWarnings = [];
  let warningHead = "";

  // --- line-number gutter + backdrop (error-line highlight) --------
  function renderCode() {
    const lines = textarea.value.split("\n");
    gutter.textContent = "";
    backdrop.textContent = "";
    lines.forEach((line, index) => {
      const number = document.createElement("span");
      number.textContent = String(index + 1);
      if (errorLines.has(index + 1)) number.className = "error-line";
      else if (warningLines.has(index + 1)) {
        number.className = "warning-line";
      }
      gutter.appendChild(number);
      const row = document.createElement("span");
      // Keep empty lines one line tall in the backdrop.
      row.textContent = line === "" ? " " : line;
      if (errorLines.has(index + 1)) row.className = "error-line";
      else if (warningLines.has(index + 1)) {
        row.className = "warning-line";
      }
      backdrop.appendChild(row);
    });
    syncScroll();
  }
  function syncScroll() {
    backdrop.scrollTop = textarea.scrollTop;
    backdrop.scrollLeft = textarea.scrollLeft;
    gutter.style.transform =
      "translateY(" + (-textarea.scrollTop) + "px)";
  }
  function lineHeightPx() {
    const style = getComputedStyle(textarea);
    const height = parseFloat(style.lineHeight);
    return Number.isFinite(height) ? height
      : parseFloat(style.fontSize) * 1.55;
  }
  function jumpToLine(line) {
    const lines = textarea.value.split("\n");
    const target = Math.max(1, Math.min(line, lines.length));
    let offset = 0;
    for (let i = 0; i < target - 1; i += 1) {
      offset += lines[i].length + 1;
    }
    textarea.focus();
    textarea.setSelectionRange(offset, offset + lines[target - 1].length);
    textarea.scrollTop = Math.max(0,
      (target - 1) * lineHeightPx() - textarea.clientHeight / 3);
    syncScroll();
    textarea.scrollIntoView({block: "center", behavior: "smooth"});
  }
  function clearErrors() {
    if (!errorLines.size && !warningLines.size &&
        !result.textContent) return;
    errorLines = new Set();
    warningLines = new Set();
    currentWarnings = [];
    result.className = "result";
    result.textContent = "";
    renderCode();
  }
  function showErrors(data, fallback) {
    const errors = (data.errors || []).filter((e) => e && e.line);
    errorLines = new Set(errors.map((e) => e.line));
    // Lint warnings ride along even when validation fails.
    currentWarnings = data.warnings || [];
    warningLines = new Set(currentWarnings
      .filter((w) => w && w.line).map((w) => w.line));
    renderCode();
    showErrorList(result, data.errors, fallback, jumpToLine);
    currentWarnings.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "warning-row";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "warning-jump";
      btn.textContent = "⚠ " + warningText(entry);
      btn.addEventListener("click", () => {
        if (entry.line) jumpToLine(entry.line);
      });
      row.appendChild(btn);
      result.appendChild(row);
    });
    if (errors.length) jumpToLine(errors[0].line);
  }
  // Amber lint warnings: highlight lines, clickable banner entries,
  // one-click fix (join detached port / replace token) in place.
  function showWarnings(head, warnings, jump) {
    currentWarnings = warnings || [];
    warningHead = head;
    warningLines = new Set(currentWarnings
      .filter((w) => w && w.line).map((w) => w.line));
    renderCode();
    showWarningList(result, head, currentWarnings,
      jumpToLine, applyFix);
    const first = currentWarnings.find((w) => w && w.line);
    if (jump && first) jumpToLine(first.line);
  }
  function applyFix(entry) {
    const fix = entry.fix;
    if (!fix || !entry.line) return;
    const lines = textarea.value.split("\n");
    const index = entry.line - 1;
    if (index < 0 || index >= lines.length) return;
    let line = lines[index];
    if (fix.action === "join") {
      const pattern = new RegExp(
        fix.host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
        "[ \\t]+" +
        fix.port.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
        "(?![0-9])");
      if (!pattern.test(line)) return;
      line = line.replace(pattern, fix.joined);
    } else if (fix.action === "replace") {
      if (!line.includes(fix.old)) return;
      line = line.replace(fix.old, fix.new);
    } else {
      return;
    }
    lines[index] = line;
    textarea.value = lines.join("\n");
    const remaining = currentWarnings.filter((w) => w !== entry);
    showWarnings(
      "Fixed in the editor — validate or save again to apply. " +
      warningHead, remaining, false);
    jumpToLine(entry.line);
  }
  textarea.addEventListener("input", () => {
    // Editing invalidates previous error/warning locations.
    errorLines = new Set();
    warningLines = new Set();
    currentWarnings = [];
    if (result.classList.contains("error") ||
        result.classList.contains("warning")) {
      result.className = "result";
      result.textContent = "";
    }
    renderCode();
  });
  textarea.addEventListener("scroll", syncScroll);
  renderCode();

  renderCatalog(container, catalog, (entry) => {
    const template = entry.example || entry.template || entry.name;
    const start = textarea.selectionStart || textarea.value.length;
    const before = textarea.value.slice(0, start);
    const after = textarea.value.slice(textarea.selectionEnd || start);
    const prefix = before && !before.endsWith("\n") ? "\n" : "";
    textarea.value = before + prefix + template + "\n" + after;
    clearErrors();
    renderCode();
    textarea.focus();
    const pos = (before + prefix + template).length;
    textarea.setSelectionRange(pos, pos);
  });
  wireCatalogSearch(document.getElementById("catalog-search"), container);

  async function call(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken()},
      body: JSON.stringify(payload)
    });
    let data = {};
    try { data = await response.json(); } catch (e) { /* ignore */ }
    return {ok: response.ok, data};
  }
  document.getElementById("validate-btn").addEventListener("click", async () => {
    const {ok, data} = await call("/api/validate", {text: textarea.value});
    if (!(ok && data.ok !== false)) {
      showErrors(data, data.error || "Invalid configuration.");
      return;
    }
    errorLines = new Set();
    if ((data.warnings || []).length) {
      showWarnings(data.message || "Valid.", data.warnings, false);
    } else {
      warningLines = new Set();
      currentWarnings = [];
      renderCode();
      showResult(result, true, data.message || "Valid.", false);
    }
  });
  document.getElementById("save-btn").addEventListener("click", async () => {
    const {ok, data} = await call("/api/save/raw", {
      text: textarea.value,
      dns_add: document.getElementById("dns-add").checked,
      dns_remove: document.getElementById("dns-remove").checked
    });
    if (!(ok && data.ok !== false) &&
        (data.errors || []).some((e) => e && e.line)) {
      showErrors(data, formatSaveResult(data));
      return;
    }
    errorLines = new Set();
    const dnsFailed = data.dns && data.dns.ok === false;
    if (ok && data.ok !== false &&
        (data.warnings || []).length) {
      // Saved, but never silently: warnings stay visible with
      // line highlights and fix buttons.
      showWarnings(formatSaveResult(
        Object.assign({}, data, {warnings: []})),
        data.warnings, false);
    } else {
      warningLines = new Set();
      currentWarnings = [];
      renderCode();
      showResult(result, ok && data.ok !== false,
        formatSaveResult(data),
        dnsFailed || (data.warnings || []).length > 0);
    }
  });
});
