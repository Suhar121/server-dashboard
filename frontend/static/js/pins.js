// Pinned apps: systemd services pinned to the Overview and the top of the
// Services page, with start/stop, a schedule and restart after a crash.
// The schedule and restarts run on the server; this only edits them.

const pinState = {
  pins: [],
  serverTime: "",
  utcOffset: "",
  loaded: false,
  error: "",
  busy: new Map(), // pin id -> "Starting" | "Stopping"
  editing: null,   // pin id open in the automation editor
};

const PIN_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const PIN_ICON = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 17v5"/><path d="M9 3h6l-1 7 4 4v3H6v-3l4-4z"/></svg>';

function findPin(unit, scope) {
  return pinState.pins.find((p) => p.unit === unit && p.scope === scope);
}

function pinDaysText(days) {
  if (days === 127) return "daily";
  if (days === 31) return "Mon–Fri";
  if (days === 96) return "Sat–Sun";
  return PIN_DAYS.filter((_, i) => days & (1 << i)).join(", ");
}

function pinAutomationText(p) {
  const parts = [];
  if (p.start_time && p.stop_time) parts.push(`${p.start_time}–${p.stop_time} ${pinDaysText(p.days)}`);
  else if (p.start_time) parts.push(`Starts ${p.start_time} ${pinDaysText(p.days)}`);
  else if (p.stop_time) parts.push(`Stops ${p.stop_time} ${pinDaysText(p.days)}`);
  if (p.auto_restart) parts.push("Restarts on crash");
  return parts.join(" · ");
}

function pinStatus(p) {
  const busy = pinState.busy.get(p.id);
  if (busy) return { text: busy, cls: "" };
  if (p.error) return { text: "Unavailable", cls: "is-idle" };
  if (p.load === "not-found") return { text: "Not installed", cls: "is-failed" };
  return unitStatus(p);
}

function pinRow(p, full) {
  const st = pinStatus(p);
  const auto = pinAutomationText(p);
  const on = ["active", "activating", "reloading"].includes(p.active);
  const name = p.unit.replace(/\.service$/, "");
  const desc = p.error || p.description || "";
  const event = p.last_event
    ? `<span class="pa-event ${p.gave_up ? "is-error" : ""}" title="${esc(p.last_event)}">${esc(p.last_event)} · ${esc(formatAgo(p.last_event_at))}</span>`
    : "";
  const blocked = pinState.busy.has(p.id) || p.error || p.load === "not-found" ? "disabled" : "";
  const actions = hasRole("admin")
    ? `<button class="ov-btn-quiet" data-pin-act="${on ? "stop" : "start"}" ${blocked} aria-label="${on ? "Stop" : "Start"} ${esc(name)}">${on ? "Stop" : "Start"}</button>${full
        ? `<button class="ov-btn-quiet" data-pin-act="edit" aria-expanded="${pinState.editing === p.id}" aria-label="Automation for ${esc(name)}">Automation</button>
           <button class="pa-pin is-on" data-pin-act="unpin" title="Unpin ${esc(name)}" aria-label="Unpin ${esc(name)}">${PIN_ICON}</button>`
        : ""}`
    : "";
  return `<li class="pa-row" data-pin="${p.id}">
    <div class="pa-main">
      <button class="pa-name" data-pin-act="open" title="Open ${esc(p.unit)}">${esc(name)}</button>
      ${p.scope === "user" ? '<span class="pa-scope">User</span>' : ""}
      <span class="pa-desc" title="${esc(desc)}">${esc(desc)}</span>
    </div>
    <span class="sv-status ${st.cls}">${esc(st.text)}</span>
    <div class="pa-auto"><span>${auto ? esc(auto) : '<span class="pa-none">No automation</span>'}</span>${event}</div>
    <div class="pa-actions">${actions}</div>
  </li>`;
}

// Only touch the page when something changed, so a refresh never steals
// keyboard focus from a button.
function setPinHtml(el, html) {
  if (!el || el._pinHtml === html) return;
  el._pinHtml = html;
  el.innerHTML = html;
}

function renderPins() {
  const { pins, error, loaded } = pinState;
  const list = (full) => {
    if (error && !pins.length) return `<li class="st-empty">Could not load pinned apps. ${esc(error)}</li>`;
    if (!loaded) return '<li class="st-empty">Loading</li>';
    if (pins.length) return pins.map((p) => pinRow(p, full)).join("");
    if (!hasRole("admin")) return '<li class="st-empty">No pinned apps</li>';
    return full
      ? '<li class="st-empty">Pin a service below to start, stop and automate it from here</li>'
      : '<li class="st-empty">No pinned apps. <button class="ud-link" data-pin-act="browse">Choose services to pin</button></li>';
  };
  setPinHtml(document.getElementById("pinnedAppsOverview"), list(false));
  setPinHtml(document.getElementById("pinnedAppsServices"), list(true));

  const running = pins.filter((p) => p.active === "active").length;
  const meta = document.getElementById("pinnedAppsMeta");
  if (meta) meta.textContent = pins.length ? `${running} of ${pins.length} running` : "";
  const clock = document.getElementById("pinClock");
  if (clock) clock.textContent = `Server time, now ${pinState.serverTime} (UTC${pinState.utcOffset})`;
  renderPinMarks();
}

// The pin toggles in the service list and on the detail page.
function renderPinMarks() {
  document.querySelectorAll("#unitsList [data-pin-toggle]").forEach((b) => {
    markPinToggle(b, !!findPin(b.dataset.pinToggle, unitsState.scope));
  });
  const btn = document.getElementById("udPin");
  if (!btn) return;
  const can = hasRole("admin") && unitDetail.name.endsWith(".service");
  btn.style.display = can ? "" : "none";
  const on = !!findPin(unitDetail.name, unitDetail.scope);
  btn.setAttribute("aria-pressed", String(on));
  document.getElementById("udPinLabel").textContent = on ? "Pinned" : "Pin";
}

function markPinToggle(btn, on) {
  const text = `${on ? "Unpin" : "Pin"} ${btn.dataset.pinToggle}`;
  btn.classList.toggle("is-on", on);
  btn.setAttribute("aria-pressed", String(on));
  btn.setAttribute("aria-label", text);
  btn.title = text;
}

async function loadPins(silent) {
  try {
    const res = await apiFetch("/services/pins", {}, { silent: !!silent });
    const data = await res.json();
    pinState.pins = data.pins || [];
    pinState.serverTime = data.server_time || "";
    pinState.utcOffset = data.utc_offset || "";
    pinState.loaded = true;
    pinState.error = "";
  } catch (e) {
    pinState.error = e.message || "";
  }
  if (pinState.editing !== null && !pinState.pins.some((p) => p.id === pinState.editing)) closePinEditor();
  renderPins();
}

// Called by the app-wide refresh; only the pages that show pins need it.
async function refreshPins() {
  if (!document.hidden && ["dashboard", "services"].includes(currentPage)) await loadPins(true);
}

function setPinMsg(text) {
  document.querySelectorAll("[data-pin-msg]").forEach((el) => {
    el.textContent = text || "";
    el.classList.toggle("is-error", !!text);
  });
}

async function togglePin(unit, scope) {
  const pin = findPin(unit, scope);
  if (pin && pinAutomationText(pin) && !confirm(`Unpin ${unit}? Its schedule and crash restart will be removed. The app itself is not stopped.`)) return;
  setPinMsg("");
  try {
    await apiFetch(pin ? `/services/pins/${pin.id}` : "/services/pins", pin
      ? { method: "DELETE" }
      : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: unit, scope }) });
  } catch (e) {
    setPinMsg(e.message);
  }
  await loadPins();
}

async function runPinAction(pin, action) {
  if (action === "stop" && !confirm(`Stop ${pin.unit}?`)) return;
  setPinMsg("");
  pinState.busy.set(pin.id, action === "start" ? "Starting" : "Stopping");
  renderPins();
  try {
    const res = await apiFetch("/services/unit/action", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: pin.unit, scope: pin.scope, action }),
    });
    const data = await res.json();
    if (data.available === false) setPinMsg(data.reason);
  } catch (e) {
    setPinMsg(e.message);
  } finally {
    pinState.busy.delete(pin.id);
    await loadPins();
  }
}

function openPin(pin) {
  goToPage("services");
  if (unitsState.scope !== pin.scope) setUnitsScope(pin.scope);
  openUnitDetail(pin.unit);
}

// ---- Automation editor -----------------------------------------------------

function openPinEditor(pin) {
  if (pinState.editing === pin.id) {
    closePinEditor();
    return;
  }
  pinState.editing = pin.id;
  document.getElementById("pinEditorTitle").textContent = `Automation for ${pin.unit.replace(/\.service$/, "")}`;
  document.getElementById("pinStart").value = pin.start_time || "";
  document.getElementById("pinStop").value = pin.stop_time || "";
  document.getElementById("pinRestart").checked = pin.auto_restart;
  document.querySelectorAll("#pinDays input").forEach((c) => { c.checked = !!(pin.days & Number(c.value)); });
  document.getElementById("pinEditorMsg").textContent = "";
  document.getElementById("pinEditor").style.display = "";
  renderPins();
  document.getElementById("pinStart").focus();
}

function closePinEditor() {
  pinState.editing = null;
  document.getElementById("pinEditor").style.display = "none";
  renderPins();
}

async function savePinEditor(e) {
  e.preventDefault();
  const msg = document.getElementById("pinEditorMsg");
  const btn = document.getElementById("pinSave");
  let days = 0;
  document.querySelectorAll("#pinDays input:checked").forEach((c) => { days |= Number(c.value); });
  msg.textContent = "";
  btn.disabled = true;
  try {
    await apiFetch(`/services/pins/${pinState.editing}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        auto_restart: document.getElementById("pinRestart").checked,
        start_time: document.getElementById("pinStart").value || null,
        stop_time: document.getElementById("pinStop").value || null,
        days,
      }),
    });
    closePinEditor();
    await loadPins();
  } catch (err) {
    msg.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

(function initPins() {
  const onClick = (e) => {
    const btn = e.target.closest("[data-pin-act]");
    if (!btn) return;
    if (btn.dataset.pinAct === "browse") {
      goToPage("services");
      return;
    }
    const id = Number(btn.closest("[data-pin]").dataset.pin);
    const pin = pinState.pins.find((p) => p.id === id);
    if (!pin) return;
    switch (btn.dataset.pinAct) {
      case "open": openPin(pin); break;
      case "edit": openPinEditor(pin); break;
      case "unpin": togglePin(pin.unit, pin.scope); break;
      default: runPinAction(pin, btn.dataset.pinAct);
    }
  };
  document.getElementById("pinnedAppsOverview")?.addEventListener("click", onClick);
  document.getElementById("pinnedAppsServices")?.addEventListener("click", onClick);
  document.getElementById("pinEditor")?.addEventListener("submit", savePinEditor);
  document.getElementById("pinEditor")?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closePinEditor();
  });
})();
