// Services page: systemd units with type tabs, system/user scope and filters.

const unitsState = {
  type: "service",
  scope: "system",
  units: [],
  query: "",
  active: "all",
  file: "all",
  loading: 0,
};

function unitStatus(u) {
  if (u.active === "active") {
    switch (u.sub) {
      case "running": return { text: "Running", cls: "is-running" };
      case "listening": return { text: "Listening", cls: "is-running" };
      case "waiting": return { text: "Waiting", cls: "is-running" };
      case "exited": return { text: "Active", cls: "is-running" };
      default: return { text: "Active", cls: "is-running" };
    }
  }
  if (u.active === "failed") return { text: "Failed", cls: "is-failed" };
  if (u.active === "activating") return { text: "Starting", cls: "" };
  if (u.active === "deactivating") return { text: "Stopping", cls: "" };
  return { text: "Not running", cls: "is-idle" };
}

function unitFileState(state) {
  if (!state) return "";
  const label = state.charAt(0).toUpperCase() + state.slice(1).replace(/-/g, " ");
  if (state === "enabled" || state === "enabled-runtime") return `<span class="sv-badge">${esc(label)}</span>`;
  return `<span class="sv-file ${state === "masked" ? "is-masked" : ""}">${esc(label)}</span>`;
}

function visibleUnits() {
  const q = unitsState.query.trim().toLowerCase();
  return unitsState.units.filter((u) => {
    if (q && !u.name.toLowerCase().includes(q) && !(u.description || "").toLowerCase().includes(q)) return false;
    if (unitsState.active === "active" && u.active !== "active") return false;
    if (unitsState.active === "inactive" && u.active !== "inactive") return false;
    if (unitsState.active === "failed" && u.active !== "failed") return false;
    if (unitsState.file !== "all") {
      const f = u.file_state || "";
      if (unitsState.file === "other") {
        if (["enabled", "disabled", "static", "masked"].includes(f)) return false;
      } else if (f !== unitsState.file) {
        return false;
      }
    }
    return true;
  });
}

function pinToggle(u) {
  if (!u.unit.endsWith(".service") || !hasRole("admin")) return "";
  return `<button class="pa-pin" data-pin-toggle="${esc(u.unit)}">${PIN_ICON}</button>`;
}

function renderUnits() {
  const list = document.getElementById("unitsList");
  const status = document.getElementById("unitsStatus");
  const shown = visibleUnits();

  if (!unitsState.units.length) return; // message already set by the loader

  list.innerHTML = shown.length
    ? shown.map((u) => {
        const st = unitStatus(u);
        return `<li class="sv-row" tabindex="0" role="button" data-unit="${esc(u.unit)}" title="Open ${esc(u.unit)}">
          <span class="sv-name">${pinToggle(u)}${esc(u.name)}</span>
          <span class="sv-desc">${esc(u.description || "")}</span>
          <span class="sv-status ${st.cls}">${st.text}</span>
          <span class="sv-state">${unitFileState(u.file_state)}</span>
        </li>`;
      }).join("")
    : '<li class="st-empty">No units match these filters</li>';

  renderPinMarks();

  const failed = unitsState.units.filter((u) => u.active === "failed").length;
  const running = unitsState.units.filter((u) => u.active === "active").length;
  const parts = [`${running} active`, `${unitsState.units.length} total`];
  if (failed) parts.unshift(`${failed} failed`);
  status.textContent = shown.length === unitsState.units.length
    ? parts.join(" · ")
    : `${shown.length} of ${unitsState.units.length} shown · ${parts.join(" · ")}`;
}

async function loadUnits() {
  const list = document.getElementById("unitsList");
  const status = document.getElementById("unitsStatus");
  const ticket = ++unitsState.loading;
  unitsState.units = [];
  list.innerHTML = '<li class="st-empty">Loading</li>';
  status.textContent = "";

  try {
    const res = await apiFetch(`/services/units?type=${encodeURIComponent(unitsState.type)}&scope=${encodeURIComponent(unitsState.scope)}`);
    const data = await res.json();
    if (ticket !== unitsState.loading) return; // a newer tab was picked meanwhile
    if (!data.available) {
      list.innerHTML = `<li class="st-empty">Units unavailable: ${esc(data.reason || "unknown reason")}</li>`;
      return;
    }
    unitsState.units = data.units || [];
    if (!unitsState.units.length) {
      list.innerHTML = `<li class="st-empty">No ${esc(unitsState.type)} units</li>`;
      return;
    }
    renderUnits();
  } catch (e) {
    if (ticket === unitsState.loading) {
      list.innerHTML = `<li class="st-empty">Could not load units. ${esc(e.message || "")}</li>`;
    }
  }
}

function setUnitsTab(type) {
  unitsState.type = type;
  document.querySelectorAll("#unitsTabs [data-type]").forEach((b) => {
    const on = b.dataset.type === type;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  });
  loadUnits();
}

function setUnitsScope(scope) {
  unitsState.scope = scope;
  document.querySelectorAll("#unitsScope [data-scope]").forEach((b) => {
    const on = b.dataset.scope === scope;
    b.classList.toggle("active", on);
    b.setAttribute("aria-pressed", String(on));
  });
  loadUnits();
}

(function initUnitsPage() {
  const list = document.getElementById("unitsList");
  list?.addEventListener("click", (e) => {
    const pin = e.target.closest("[data-pin-toggle]");
    if (pin) {
      togglePin(pin.dataset.pinToggle, unitsState.scope);
      return;
    }
    const row = e.target.closest("[data-unit]");
    if (row) openUnitDetail(row.dataset.unit);
  });
  list?.addEventListener("keydown", (e) => {
    if (e.target.closest("[data-pin-toggle]")) return; // the button handles its own keys
    const row = e.target.closest("[data-unit]");
    if (row && e.key === "Enter") openUnitDetail(row.dataset.unit);
  });
  const filter = document.getElementById("unitsFilter");
  filter?.addEventListener("input", () => { unitsState.query = filter.value; renderUnits(); });
  filter?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { filter.value = ""; unitsState.query = ""; renderUnits(); }
  });
  document.getElementById("unitsActiveFilter")?.addEventListener("change", (e) => { unitsState.active = e.target.value; renderUnits(); });
  document.getElementById("unitsFileFilter")?.addEventListener("change", (e) => { unitsState.file = e.target.value; renderUnits(); });
})();

function loadServicesPage() {
  if (unitDetail.name) {
    loadUnitDetail();
    return;
  }
  loadUnits();
  loadPins();
}

// ---------------------------------------------------------------------------
// Unit detail
// ---------------------------------------------------------------------------

const unitDetail = {
  name: "",
  scope: "system",
  data: null,
  entries: [],     // log entries, oldest first
  lines: 200,      // how far back the initial load goes
  live: true,
  timer: null,
  busy: false,
};

const UNIT_RELATIONS = [
  ["Requires", "Requires"], ["Requisite", "Requisite"], ["Wants", "Wants"], ["BindsTo", "Binds to"],
  ["PartOf", "Part of"], ["RequiredBy", "Required by"], ["WantedBy", "Wanted by"],
  ["ConsistsOf", "Consists of"], ["Conflicts", "Conflicts"], ["Before", "Before"], ["After", "After"],
  ["Triggers", "Triggers"], ["TriggeredBy", "Triggered by"],
];

function formatWhen(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  const sameYear = d.getFullYear() === new Date().getFullYear();
  const date = d.toLocaleDateString(undefined, { month: "short", day: "numeric", ...(sameYear ? {} : { year: "numeric" }) });
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  return `${date}, ${time}`;
}

function formatAgo(ms) {
  if (!ms) return "";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

function formatBytes(n) {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}

function setUnitMsg(text, isError) {
  const el = document.getElementById("udMsg");
  el.textContent = text || "";
  el.classList.toggle("is-error", !!isError);
}

function openUnitDetail(name) {
  unitDetail.name = name;
  unitDetail.scope = unitsState.scope;
  unitDetail.data = null;
  unitDetail.entries = [];
  unitDetail.lines = 200;
  document.getElementById("unitsListView").style.display = "none";
  document.getElementById("unitDetailView").style.display = "";
  document.getElementById("udCrumb").textContent = name;
  document.getElementById("udTitle").textContent = name;
  document.getElementById("udInfo").innerHTML = "";
  document.getElementById("udRelations").innerHTML = "";
  document.getElementById("udLogs").innerHTML = "";
  setUnitMsg("");
  renderPinMarks();
  loadUnitDetail();
  startUnitLogs();
  document.getElementById("appMain")?.scrollTo(0, 0);
}

function closeUnitDetail() {
  stopUnitLive();
  unitDetail.name = "";
  document.getElementById("unitDetailView").style.display = "none";
  document.getElementById("unitsListView").style.display = "";
  loadUnits();
}

async function loadUnitDetail() {
  const name = unitDetail.name;
  try {
    const res = await apiFetch(`/services/unit?name=${encodeURIComponent(name)}&scope=${encodeURIComponent(unitDetail.scope)}`);
    const data = await res.json();
    if (name !== unitDetail.name) return;
    if (!data.available) {
      setUnitMsg(data.reason || "Unit details unavailable", true);
      return;
    }
    unitDetail.data = data.unit;
    renderUnitDetail();
  } catch (e) {
    if (name === unitDetail.name) setUnitMsg(e.message, true);
  }
}

function unitLink(name) {
  return `<button class="ud-link" data-unit="${esc(name)}">${esc(name)}</button>`;
}

function renderUnitDetail() {
  const u = unitDetail.data;
  if (!u) return;
  const isAdmin = hasRole("admin");
  document.getElementById("udTitle").textContent = u.Description || u.Id || unitDetail.name;

  // Status line: same wording as the list, plus since when.
  const st = unitStatus({ active: u.ActiveState, sub: u.SubState });
  const since = u.ActiveState === "active" || u.ActiveState === "reloading"
    ? u.ActiveEnterTimestamp
    : u.InactiveEnterTimestamp || u.StateChangeTimestamp;
  const subNote = u.SubState && u.SubState !== "running" && u.SubState !== "dead" ? ` (${esc(u.SubState)})` : "";
  const sinceText = since ? ` <span class="ud-muted">since ${esc(formatWhen(since))} · ${esc(formatAgo(since))}</span>` : "";

  const fileState = u.UnitFileState || "";
  const bootText = {
    enabled: "Starts at boot",
    "enabled-runtime": "Starts at boot (until reboot)",
    disabled: "Does not start at boot",
    static: "Static: started by other units, can't be enabled",
    masked: "Masked: can't be started",
    indirect: "Indirect: enabled through another unit",
    generated: "Generated at boot",
    alias: "Alias of another unit",
  }[fileState] || (fileState ? fileState : "");

  const proc = [];
  if (u.MainPID) proc.push(`PID ${u.MainPID}`);
  if (u.MemoryCurrent != null) proc.push(`${formatBytes(u.MemoryCurrent)} memory`);
  if (u.CPUUsageNSec != null) proc.push(`${(u.CPUUsageNSec / 1e9).toFixed(1)}s CPU`);
  if (u.TasksCurrent != null) proc.push(`${u.TasksCurrent} task${u.TasksCurrent === 1 ? "" : "s"}`);

  const rows = [
    ["Status", `<span class="sv-status ${st.cls}">${st.text}${subNote}</span>${sinceText}`],
    bootText ? ["At boot", esc(bootText)] : null,
    proc.length ? ["Process", esc(proc.join(" · "))] : null,
    u.FragmentPath ? ["Path", `<code>${esc(u.FragmentPath)}</code>`] : null,
    u.Documentation && u.Documentation.length
      ? ["Docs", u.Documentation.map((d) => esc(d)).join(", ")]
      : null,
  ].filter(Boolean);
  document.getElementById("udInfo").innerHTML = rows
    .map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");

  const rel = UNIT_RELATIONS
    .filter(([key]) => Array.isArray(u[key]) && u[key].length)
    .map(([key, label]) => `<dt>${label}</dt><dd>${u[key].map(unitLink).join(", ")}</dd>`)
    .join("");
  document.getElementById("udRelations").innerHTML = rel || '<dd class="ud-muted">No relationships</dd>';

  // Enable switch: only meaningful for units that can be enabled.
  const sw = document.getElementById("udEnable");
  const enabled = fileState === "enabled" || fileState === "enabled-runtime";
  const switchable = ["enabled", "disabled", "enabled-runtime"].includes(fileState);
  sw.setAttribute("aria-checked", String(enabled));
  sw.disabled = !isAdmin || !switchable || unitDetail.busy;
  sw.style.display = fileState ? "" : "none";
  sw.title = !isAdmin ? "Admin role required" : switchable ? (enabled ? "Disable: don't start at boot" : "Enable: start at boot") : bootText;
  document.getElementById("udEnableLabel").textContent = fileState ? (enabled ? "Enabled" : fileState.charAt(0).toUpperCase() + fileState.slice(1)) : "";

  // Actions menu
  const menu = document.getElementById("udMenu");
  const list = document.getElementById("udMenuList");
  menu.style.display = isAdmin ? "" : "none";
  const running = u.ActiveState === "active" || u.ActiveState === "activating" || u.ActiveState === "reloading";
  const masked = fileState === "masked";
  const items = [];
  if (!masked && !running) items.push(["start", "Start"]);
  if (running && u.CanReload) items.push(["reload", "Reload"]);
  if (!masked) items.push(["restart", "Restart"]);
  if (running) items.push(["stop", "Stop"]);
  items.push(null);
  items.push(masked ? ["unmask", "Allow running (unmask)"] : ["mask", "Disallow running (mask)"]);
  list.innerHTML = items.map((it) => it
    ? `<button role="menuitem" data-action="${it[0]}" class="${it[0] === "stop" || it[0] === "mask" ? "is-danger" : ""}">${it[1]}</button>`
    : '<div class="ud-menu-sep" role="separator"></div>').join("");
}

async function runUnitAction(action) {
  const confirmText = {
    stop: `Stop ${unitDetail.name}?`,
    mask: `Mask ${unitDetail.name}? It can't be started at all, by you or by other units, until it is unmasked.`,
  }[action];
  if (confirmText && !confirm(confirmText)) return;

  unitDetail.busy = true;
  renderUnitDetail();
  const verb = { start: "Starting", stop: "Stopping", restart: "Restarting", reload: "Reloading", enable: "Enabling", disable: "Disabling", mask: "Masking", unmask: "Unmasking" }[action];
  setUnitMsg(`${verb} ${unitDetail.name}…`);
  try {
    await apiFetch("/services/unit/action", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: unitDetail.name, scope: unitDetail.scope, action }),
    });
    setUnitMsg("");
  } catch (e) {
    setUnitMsg(e.message, true);
  } finally {
    unitDetail.busy = false;
    await loadUnitDetail();
    pollUnitLogs();
  }
}

function toggleUnitEnabled() {
  const fileState = unitDetail.data?.UnitFileState;
  runUnitAction(fileState === "enabled" || fileState === "enabled-runtime" ? "disable" : "enable");
}

// ---- Logs ------------------------------------------------------------------

function unitLogLine(e) {
  const d = new Date(e.time);
  const stamp = `${d.toLocaleDateString(undefined, { month: "short", day: "2-digit" })} ${d.toLocaleTimeString([], { hour12: false })}`;
  const level = e.priority <= 3 ? "is-error" : e.priority === 4 ? "is-warning" : e.priority >= 7 ? "is-debug" : "";
  const src = e.source ? `${e.source}${e.pid ? `[${e.pid}]` : ""}` : "";
  return `<div class="ud-line ${level}" data-p="${e.priority}"><span class="ud-ts">${esc(stamp)}</span><span class="ud-src">${esc(src)}</span><span class="ud-text">${esc(e.message)}</span></div>`;
}

function applyUnitLogLevel() {
  const max = Number(document.getElementById("udLogsLevel").value);
  document.getElementById("udLogs").classList.toggle("hide-info", max <= 4);
  document.getElementById("udLogs").classList.toggle("hide-warn", max <= 3);
}

function renderUnitLogs() {
  const box = document.getElementById("udLogs");
  box.innerHTML = unitDetail.entries.length
    ? unitDetail.entries.map(unitLogLine).join("")
    : '<div class="ud-term-empty">No log entries for this unit</div>';
  box.scrollTop = box.scrollHeight;
  updateUnitLogCount();
}

function updateUnitLogCount() {
  const n = unitDetail.entries.length;
  document.getElementById("udLogsCount").textContent = n ? `${n} line${n === 1 ? "" : "s"}` : "";
  document.getElementById("udLogsMore").style.display = n >= unitDetail.lines ? "" : "none";
}

async function startUnitLogs() {
  const name = unitDetail.name;
  const box = document.getElementById("udLogs");
  const panel = document.getElementById("udLogsPanel");
  if (!hasRole("operator")) {
    panel.style.display = "none";
    return;
  }
  panel.style.display = "";
  box.innerHTML = '<div class="ud-term-empty">Loading logs</div>';
  try {
    const res = await apiFetch(`/services/unit/logs?name=${encodeURIComponent(name)}&scope=${encodeURIComponent(unitDetail.scope)}&lines=${unitDetail.lines}`);
    const data = await res.json();
    if (name !== unitDetail.name) return;
    if (!data.available) {
      box.innerHTML = `<div class="ud-term-empty">Logs unavailable: ${esc(data.reason || "unknown reason")}</div>`;
      stopUnitLive();
      return;
    }
    unitDetail.entries = data.entries || [];
    renderUnitLogs();
    if (unitDetail.live) startUnitLive();
  } catch (e) {
    if (name === unitDetail.name) box.innerHTML = `<div class="ud-term-empty">Could not load logs. ${esc(e.message)}</div>`;
  }
}

// Follow mode: ask only for entries after the newest one we have.
async function pollUnitLogs() {
  if (!unitDetail.name || currentPage !== "services") {
    stopUnitLive();
    return;
  }
  const last = unitDetail.entries[unitDetail.entries.length - 1];
  if (!last) {
    startUnitLogs();
    return;
  }
  const name = unitDetail.name;
  try {
    const res = await apiFetch(`/services/unit/logs?name=${encodeURIComponent(name)}&scope=${encodeURIComponent(unitDetail.scope)}&after=${encodeURIComponent(last.cursor)}`, {}, { silent: true });
    const data = await res.json();
    if (name !== unitDetail.name || !data.available || !data.entries?.length) return;
    const box = document.getElementById("udLogs");
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
    unitDetail.entries.push(...data.entries);
    box.insertAdjacentHTML("beforeend", data.entries.map(unitLogLine).join(""));
    if (atBottom) box.scrollTop = box.scrollHeight; // don't yank the view while reading older lines
    updateUnitLogCount();
  } catch (_) {}
}

function startUnitLive() {
  stopUnitLive();
  unitDetail.timer = setInterval(pollUnitLogs, 2000);
}

function stopUnitLive() {
  if (unitDetail.timer) clearInterval(unitDetail.timer);
  unitDetail.timer = null;
}

function toggleUnitLive() {
  unitDetail.live = !unitDetail.live;
  const btn = document.getElementById("udLive");
  btn.setAttribute("aria-pressed", String(unitDetail.live));
  if (unitDetail.live) {
    pollUnitLogs();
    startUnitLive();
  } else {
    stopUnitLive();
  }
}

function loadOlderUnitLogs() {
  unitDetail.lines = Math.min(5000, unitDetail.lines * 4);
  startUnitLogs();
}

(function initUnitDetail() {
  document.getElementById("udMenuList")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-action]");
    if (!btn) return;
    document.getElementById("udMenu").open = false;
    runUnitAction(btn.dataset.action);
  });
  document.getElementById("udRelations")?.addEventListener("click", (e) => {
    const link = e.target.closest("[data-unit]");
    if (link) openUnitDetail(link.dataset.unit);
  });
  document.getElementById("udLogsLevel")?.addEventListener("change", applyUnitLogLevel);
})();

window.loadServicesPage = loadServicesPage;
window.openUnitDetail = openUnitDetail;
window.closeUnitDetail = closeUnitDetail;
window.toggleUnitEnabled = toggleUnitEnabled;
window.toggleUnitLive = toggleUnitLive;
window.loadOlderUnitLogs = loadOlderUnitLogs;
window.setUnitsTab = setUnitsTab;
window.setUnitsScope = setUnitsScope;
