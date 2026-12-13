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

function renderUnits() {
  const list = document.getElementById("unitsList");
  const status = document.getElementById("unitsStatus");
  const shown = visibleUnits();

  if (!unitsState.units.length) return; // message already set by the loader

  list.innerHTML = shown.length
    ? shown.map((u) => {
        const st = unitStatus(u);
        return `<li class="sv-row" title="${esc(u.unit)}">
          <span class="sv-name">${esc(u.name)}</span>
          <span class="sv-desc">${esc(u.description || "")}</span>
          <span class="sv-status ${st.cls}">${st.text}</span>
          <span class="sv-state">${unitFileState(u.file_state)}</span>
        </li>`;
      }).join("")
    : '<li class="st-empty">No units match these filters</li>';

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
  const filter = document.getElementById("unitsFilter");
  filter?.addEventListener("input", () => { unitsState.query = filter.value; renderUnits(); });
  filter?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { filter.value = ""; unitsState.query = ""; renderUnits(); }
  });
  document.getElementById("unitsActiveFilter")?.addEventListener("change", (e) => { unitsState.active = e.target.value; renderUnits(); });
  document.getElementById("unitsFileFilter")?.addEventListener("change", (e) => { unitsState.file = e.target.value; renderUnits(); });
})();

function loadServicesPage() {
  loadUnits();
}

window.loadServicesPage = loadServicesPage;
window.setUnitsTab = setUnitsTab;
window.setUnitsScope = setUnitsScope;
