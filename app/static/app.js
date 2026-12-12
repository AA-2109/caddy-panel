"use strict";
function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta) return meta.content;
  const field = document.querySelector('input[name="csrf_token"]');
  return field ? field.value : "";
}
async function postJSON(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken()},
    body: JSON.stringify(payload || {})
  });
  let data = {};
  try { data = await response.json(); } catch (e) { /* keep empty */ }
  if (!response.ok && !data.message && !data.error) {
    data.error = "Request failed (HTTP " + response.status + ")";
  }
  return {ok: response.ok, status: response.status, data};
}
function showResult(el, ok, text, warning) {
  if (!el) return;
  el.className = "result " + (ok ? (warning ? "warning" : "ok") : "error");
  el.textContent = text;
}
// Validation errors with locations: banner lists "Line N: message"
// entries, each clickable to jump to/highlight that line or block.
function showErrorList(el, errors, fallback, onJump) {
  if (!el) return false;
  const list = (errors || []).filter((e) => e && (e.line || e.message));
  if (!list.length) {
    showResult(el, false, fallback);
    return false;
  }
  el.className = "result error";
  el.textContent = "";
  const head = document.createElement("div");
  head.textContent = list.length === 1
    ? "Validation error — click to jump to the line:"
    : list.length + " validation errors — click one to jump to its line:";
  el.appendChild(head);
  list.forEach((entry) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "error-jump";
    btn.textContent = (entry.line
      ? "Line " + entry.line +
        (entry.column ? ":" + entry.column : "") + ": "
      : "") + entry.message;
    btn.addEventListener("click", () => {
      if (onJump && entry.line) onJump(entry.line);
    });
    el.appendChild(btn);
  });
  return true;
}
function warningText(entry) {
  if (typeof entry === "string") return entry;
  if (!entry) return "";
  return (entry.line ? "Line " + entry.line +
    (entry.column ? ":" + entry.column : "") + ": " : "") +
    (entry.message || "");
}
// Non-blocking lint warnings: amber banner, each entry clickable to
// jump to its line/block, optional one-click fix button per entry.
// `head` is the main result text (e.g. "valid with 1 warning").
function showWarningList(el, head, warnings, onJump, onFix) {
  if (!el) return false;
  const list = (warnings || []).filter((w) => w);
  el.className = "result warning";
  el.textContent = "";
  const headEl = document.createElement("div");
  headEl.textContent = head;
  el.appendChild(headEl);
  list.forEach((entry) => {
    const row = document.createElement("div");
    row.className = "warning-row";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "warning-jump";
    btn.textContent = "⚠ " + warningText(entry);
    btn.addEventListener("click", () => {
      if (onJump && entry && entry.line) onJump(entry.line);
    });
    row.appendChild(btn);
    if (onFix && entry && entry.fix) {
      const fixBtn = document.createElement("button");
      fixBtn.type = "button";
      fixBtn.className = "secondary small warning-fix";
      fixBtn.textContent = entry.fix.action === "join"
        ? "Fix: join to " + entry.fix.joined
        : "Fix: use " + entry.fix.new;
      fixBtn.addEventListener("click", () => onFix(entry));
      row.appendChild(fixBtn);
    }
    el.appendChild(row);
  });
  return true;
}
function resultElement() {
  return document.getElementById("result") || document.getElementById("dns-result");
}
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".dns-fix").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      const {ok, data} = await postJSON("/api/pihole/fix", {hostname: button.dataset.hostname});
      showResult(resultElement(), ok && data.ok !== false,
        data.message || data.error || (ok ? "Done." : "Failed."));
      if (ok && data.ok !== false) setTimeout(() => location.reload(), 700);
      button.disabled = false;
    });
  });
  document.querySelectorAll(".dns-delete").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!confirm("Delete Pi-hole record " + button.dataset.hostname + "?")) return;
      button.disabled = true;
      const {ok, data} = await postJSON("/api/pihole/records/delete", {
        hostname: button.dataset.hostname, ip: button.dataset.ip,
        kind: button.dataset.kind, target: button.dataset.target
      });
      showResult(resultElement(), ok && data.ok !== false,
        data.message || data.error || (ok ? "Deleted." : "Failed."));
      if (ok && data.ok !== false) setTimeout(() => location.reload(), 700);
      button.disabled = false;
    });
  });
  const addForm = document.getElementById("add-record-form");
  if (addForm) {
    addForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = new FormData(addForm);
      const {ok, data} = await postJSON("/api/pihole/records", {
        hostname: form.get("hostname"), ip: form.get("ip")
      });
      showResult(resultElement(), ok && data.ok !== false,
        data.message || data.error || (ok ? "Record added." : "Failed."));
      if (ok && data.ok !== false) setTimeout(() => location.reload(), 700);
    });
  }
  const testBtn = document.getElementById("test-btn");
  if (testBtn) {
    testBtn.addEventListener("click", async () => {
      testBtn.disabled = true;
      // On the settings page, test the values currently in the form
      // (without saving them); elsewhere test the saved config.
      const payload = {};
      const urlField = document.getElementById("pihole_url");
      if (urlField) {
        payload.pihole_url = urlField.value;
        payload.pihole_password = document.getElementById("pihole_password").value;
        payload.pihole_record_ip = document.getElementById("pihole_record_ip").value;
      }
      const {ok, data} = await postJSON("/api/pihole/test", payload);
      showResult(resultElement(), ok && data.ok !== false,
        data.message || data.error || (ok ? "Connection OK." : "Connection failed."));
      testBtn.disabled = false;
    });
  }
});

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const text = button.dataset.copy;
      const original = button.textContent;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
      } catch (e) {
        button.textContent = "Copy failed";
      }
      setTimeout(() => { button.textContent = original; }, 1600);
    });
  });
});

// --- Tooltips --------------------------------------------------------
// Styled hover/focus tooltips for [data-tip] elements. The tooltip
// node lives on <body> with fixed positioning so scrollable table
// containers cannot clip it; it flips below the element near the
// top of the viewport and clamps horizontally inside the window.
(function () {
  let tip = null;
  function hide() {
    if (tip) tip.classList.remove("visible");
  }
  function show(el) {
    if (!tip) {
      tip = document.createElement("div");
      tip.className = "tooltip";
      tip.setAttribute("role", "tooltip");
      document.body.appendChild(tip);
    }
    tip.textContent = el.dataset.tip;
    tip.classList.add("visible");
    const rect = el.getBoundingClientRect();
    const width = tip.offsetWidth;
    const height = tip.offsetHeight;
    let left = rect.left + rect.width / 2 - width / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - width - 8));
    let top = rect.top - height - 8;
    if (top < 8) top = rect.bottom + 8;
    tip.style.left = left + "px";
    tip.style.top = top + "px";
  }
  // Delegation: structured-editor content renders dynamically.
  document.addEventListener("mouseover", (event) => {
    const el = event.target.closest("[data-tip]");
    if (el) show(el);
  });
  document.addEventListener("mouseout", (event) => {
    if (event.target.closest("[data-tip]")) hide();
  });
  document.addEventListener("focusin", (event) => {
    const el = event.target.closest("[data-tip]");
    if (el) show(el);
  });
  document.addEventListener("focusout", hide);
  window.addEventListener("scroll", hide, true);
  window.addEventListener("resize", hide);
})();
