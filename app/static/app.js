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
  // Preserve marker classes (e.g. pihole-test-result) so scoped
  // result elements stay findable after the first message.
  const keep = Array.from(el.classList).filter(
    (c) => !["result", "ok", "error", "warning"].includes(c));
  el.className = ["result", ok ? (warning ? "warning" : "ok") : "error",
    ...keep].join(" ");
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
      const payload = {
        hostname: button.dataset.hostname, ip: button.dataset.ip,
        kind: button.dataset.kind, target: button.dataset.target
      };
      if (button.dataset.piholeIndex !== undefined) {
        payload.pihole_index = Number(button.dataset.piholeIndex);
      }
      const {ok, data} = await postJSON("/api/pihole/records/delete", payload);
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
    // Pi-hole page: test every configured Pi-hole.
    testBtn.addEventListener("click", async () => {
      testBtn.disabled = true;
      const {ok, data} = await postJSON("/api/pihole/test", {});
      showResult(resultElement(), ok && data.ok !== false,
        data.message || data.error || (ok ? "Connection OK." : "Connection failed."));
      testBtn.disabled = false;
    });
  }
  // Settings page: repeatable Pi-hole rows. Test uses the row's
  // current (unsaved) values; a blank password falls back to the
  // stored one for that URL on the server.
  const rowsBox = document.getElementById("pihole-rows");
  function renumberPiholeRows() {
    if (!rowsBox) return;
    rowsBox.querySelectorAll(".pihole-row").forEach((row, index) => {
      row.querySelector("legend").textContent = "Pi-hole " + (index + 1);
      const clear = row.querySelector('input[name="clear_password"]');
      if (clear) clear.value = String(index);
    });
  }
  function clearRowResult(row) {
    const el = row.querySelector(".pihole-test-result");
    if (el) { el.className = "result pihole-test-result"; el.textContent = ""; }
  }
  function wirePiholeRow(row) {
    const test = row.querySelector(".pihole-test-btn");
    if (test) {
      test.addEventListener("click", async () => {
        test.disabled = true;
        const payload = {
          pihole_name: row.querySelector('input[name="pihole_name"]').value,
          pihole_url: row.querySelector('input[name="pihole_url"]').value,
          pihole_password: row.querySelector('input[name="pihole_password"]').value
        };
        const {ok, data} = await postJSON("/api/pihole/test", payload);
        // Result belongs to this Pi-hole row, not the section:
        // render it inside the row's fieldset, under its buttons.
        showResult(row.querySelector(".pihole-test-result"),
          ok && data.ok !== false,
          data.message || data.error || (ok ? "Connection OK." : "Connection failed."));
        test.disabled = false;
      });
    }
    const remove = row.querySelector(".pihole-remove-btn");
    if (remove) {
      remove.addEventListener("click", () => {
        if (rowsBox.querySelectorAll(".pihole-row").length <= 1) {
          // Keep one (blank) row so the form shape stays obvious;
          // blank URL = not configured.
          row.querySelectorAll("input").forEach((input) => {
            if (input.type === "checkbox") input.checked = false;
            else input.value = "";
          });
          clearRowResult(row);
          return;
        }
        row.remove();
        renumberPiholeRows();
      });
    }
  }
  if (rowsBox) {
    rowsBox.querySelectorAll(".pihole-row").forEach(wirePiholeRow);
    const addBtn = document.getElementById("pihole-add-btn");
    if (addBtn) {
      addBtn.addEventListener("click", () => {
        const rows = rowsBox.querySelectorAll(".pihole-row");
        const clone = rows[rows.length - 1].cloneNode(true);
        clone.querySelectorAll("input").forEach((input) => {
          if (input.type === "checkbox") input.checked = false;
          else input.value = "";
          if (input.name === "pihole_password") {
            input.placeholder = "Not set";
          }
        });
        clearRowResult(clone);
        rowsBox.appendChild(clone);
        wirePiholeRow(clone);
        renumberPiholeRows();
        clone.querySelector('input[name="pihole_url"]').focus();
      });
    }
  }
  // Settings page: Caddy admin API / caddy-admin-guard card.
  // Test uses the card's current (unsaved) values; a blank token
  // falls back to the effective one on the server. The result
  // renders inside the card, under its buttons.
  const adminForm = document.getElementById("admin-api-form");
  const adminTestBtn = document.getElementById("admin-api-test-btn");
  if (adminForm && adminTestBtn) {
    adminTestBtn.addEventListener("click", async () => {
      adminTestBtn.disabled = true;
      const clear = adminForm.querySelector(
        'input[name="clear_admin_token"]');
      const payload = {
        admin_api_url: adminForm.querySelector(
          'input[name="admin_api_url"]').value,
        admin_api_token: adminForm.querySelector(
          'input[name="admin_api_token"]').value,
        clear_admin_token: !!(clear && clear.checked),
        admin_api_fingerprint: adminForm.querySelector(
          'input[name="admin_api_fingerprint"]').value,
        fingerprint_provided: true,
        admin_api_insecure_tls: adminForm.querySelector(
          'input[name="admin_api_insecure_tls"]').checked
      };
      const {ok, data} = await postJSON("/api/admin-api/test", payload);
      showResult(adminForm.querySelector(".admin-api-test-result"),
        ok && data.ok !== false,
        data.message || data.error ||
          (ok ? "Connection OK." : "Connection failed."));
      adminTestBtn.disabled = false;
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
