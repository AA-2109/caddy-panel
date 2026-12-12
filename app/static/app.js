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
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
      } catch (e) {
        button.textContent = "Copy failed";
      }
      setTimeout(() => { button.textContent = "Copy"; }, 1600);
    });
  });
});
