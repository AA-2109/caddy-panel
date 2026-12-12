"use strict";
document.addEventListener("DOMContentLoaded", () => {
  const catalog = JSON.parse(document.getElementById("catalog-data").textContent);
  const textarea = document.getElementById("raw-text");
  const result = document.getElementById("result");
  const container = document.getElementById("catalog");
  renderCatalog(container, catalog, (entry) => {
    const template = entry.example || entry.template || entry.name;
    const start = textarea.selectionStart || textarea.value.length;
    const before = textarea.value.slice(0, start);
    const after = textarea.value.slice(textarea.selectionEnd || start);
    const prefix = before && !before.endsWith("\n") ? "\n" : "";
    textarea.value = before + prefix + template + "\n" + after;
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
    showResult(result, ok && data.ok !== false,
      data.message || data.error || "Valid.",
      (data.warnings || []).length > 0);
    if ((data.warnings || []).length) {
      result.textContent += "\n" + data.warnings.map((w) => "Warning: " + w).join("\n");
    }
  });
  document.getElementById("save-btn").addEventListener("click", async () => {
    const {ok, data} = await call("/api/save/raw", {
      text: textarea.value,
      dns_add: document.getElementById("dns-add").checked,
      dns_remove: document.getElementById("dns-remove").checked
    });
    const dnsFailed = data.dns && data.dns.ok === false;
    showResult(result, ok && data.ok !== false, formatSaveResult(data),
      dnsFailed || (data.warnings || []).length > 0);
  });
});
