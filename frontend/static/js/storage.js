// Storage page: disks with their partitions, filesystems and usage, plus
// recent storage log lines from the systemd journal.

const STORAGE_ICONS = {
  disk: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 16h.01"/><path d="M10 16h8"/></svg>',
  lvm: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m12 2 10 5-10 5L2 7z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/></svg>',
};

let storageLogLimit = 30;
let storageLogEntries = [];

// Decimal units, like disk vendors and most system tools: 2.0 TB, 110 GB.
function storageUnit(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (bytes >= 1000 && i < units.length - 1) { bytes /= 1000; i++; }
  return { div: Math.pow(1000, i), unit: units[i] };
}

function storageNumber(value) {
  if (value === 0) return "0";
  if (value < 0.1) return value.toFixed(2);
  if (value < 10) return value.toFixed(1);
  return Math.round(value).toString();
}

function storageSize(bytes) {
  if (bytes == null) return "—";
  const { div, unit } = storageUnit(bytes);
  return `${storageNumber(bytes / div)} ${unit}`;
}

// "62 / 110 GB": used is shown in the unit of the total.
function storageUsage(used, total) {
  const { div, unit } = storageUnit(total);
  return `${storageNumber(used / div)} / ${storageNumber(total / div)} ${unit}`;
}

function storageRow(dev, isChild) {
  const hasUsage = dev.fs_used != null && dev.fs_size;
  const pct = hasUsage ? Math.min(100, (dev.fs_used / dev.fs_size) * 100) : 0;
  const level = pct >= 85 ? "is-hot" : pct >= 60 ? "is-warm" : "";
  const icon = isChild ? "" : (STORAGE_ICONS[dev.kind === "lvm" ? "lvm" : "disk"]);
  const detail = [dev.model, dev.serial ? `(${dev.serial})` : ""].filter(Boolean).join(" ");
  const label = dev.label ? `<span class="st-tag">${esc(dev.label)}</span>` : "";

  return `
    <div class="st-row ${isChild ? "is-child" : "is-parent"}" role="row">
      <div class="st-id" role="cell">
        <span class="st-icon">${icon}</span>
        <span class="st-name">${esc(dev.name)}</span>
        ${detail ? `<span class="st-detail" title="${esc(detail)}">${esc(detail)}</span>` : ""}
        ${label}
      </div>
      <div class="st-cell" role="cell">${esc(dev.type)}</div>
      <div class="st-cell st-mono" role="cell">${dev.mountpoint ? esc(dev.mountpoint) : '<span class="st-none">—</span>'}</div>
      <div class="st-size" role="cell">
        <span class="st-size-text">${hasUsage ? storageUsage(dev.fs_used, dev.fs_size) : storageSize(dev.size)}</span>
        ${hasUsage
          ? `<div class="ov-meter st-meter ${level}" title="${pct.toFixed(1)}% used"><div class="ov-meter-fill" style="width:${pct.toFixed(1)}%"></div></div>`
          : '<span class="st-meter" aria-hidden="true"></span>'}
      </div>
    </div>`;
}

async function loadStorageDevices() {
  const list = document.getElementById("storageList");
  const summary = document.getElementById("storageSummary");
  try {
    const res = await apiFetch("/storage");
    const data = await res.json();
    const devices = data.devices || [];

    if (!devices.length) {
      list.innerHTML = '<div class="st-empty">No storage devices found</div>';
    } else {
      list.innerHTML = devices.map((dev) => `
        <div class="st-group" role="rowgroup">
          ${storageRow(dev, false)}
          ${(dev.children || []).map((c) => storageRow(c, true)).join("")}
        </div>`).join("");
    }

    // Totals over mounted filesystems, counted once each.
    const mounted = [];
    const collect = (d) => { if (d.mountpoint && d.fs_size) mounted.push(d); (d.children || []).forEach(collect); };
    devices.forEach(collect);
    const used = mounted.reduce((s, d) => s + (d.fs_used || 0), 0);
    const total = mounted.reduce((s, d) => s + d.fs_size, 0);
    const disks = devices.filter((d) => d.kind === "disk").length;
    if (summary) {
      summary.textContent = total
        ? `${storageUsage(used, total)} used across ${mounted.length} filesystem${mounted.length === 1 ? "" : "s"}${disks ? ` on ${disks} disk${disks === 1 ? "" : "s"}` : ""}`
        : "";
    }
    const note = document.getElementById("storageSourceNote");
    if (note) note.style.display = data.source === "volumes" ? "" : "none";
  } catch (e) {
    list.innerHTML = `<div class="st-empty">Could not read storage devices. ${esc(e.message || "")}</div>`;
  }
}

function renderStorageLogs() {
  const list = document.getElementById("storageLogList");
  const more = document.getElementById("storageLogMore");
  const shown = storageLogEntries.slice(0, storageLogLimit);
  let lastDay = "";

  list.innerHTML = shown.map((e) => {
    const d = new Date(e.time);
    const day = d.toLocaleDateString(undefined, { month: "long", day: "numeric", year: "numeric" });
    const head = day !== lastDay ? `<li class="st-log-day">${esc(day)}</li>` : "";
    lastDay = day;
    const level = e.priority <= 3 ? "is-error" : e.priority === 4 ? "is-warning" : "";
    const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    return `${head}<li class="st-log ${level}">
      <span class="st-log-time">${time}</span>
      <span class="st-log-source">${esc(e.source)}</span>
      <span class="st-log-msg">${esc(e.message)}</span>
    </li>`;
  }).join("");

  if (more) more.style.display = storageLogEntries.length > storageLogLimit ? "" : "none";
}

async function loadStorageLogs() {
  const list = document.getElementById("storageLogList");
  const panel = document.getElementById("storageLogsPanel");
  if (!hasRole("operator")) {
    if (panel) panel.style.display = "none";
    return;
  }
  if (panel) panel.style.display = "";
  try {
    const res = await apiFetch("/storage/logs");
    const data = await res.json();
    if (!data.available) {
      list.innerHTML = `<li class="st-empty">Logs unavailable: ${esc(data.reason || "unknown reason")}</li>`;
      document.getElementById("storageLogMore").style.display = "none";
      return;
    }
    storageLogEntries = data.entries || [];
    if (!storageLogEntries.length) {
      list.innerHTML = '<li class="st-empty">No storage messages in the journal</li>';
      return;
    }
    renderStorageLogs();
  } catch (e) {
    list.innerHTML = `<li class="st-empty">Could not read logs. ${esc(e.message || "")}</li>`;
  }
}

function showMoreStorageLogs() {
  storageLogLimit += 30;
  renderStorageLogs();
}

function loadStoragePage() {
  storageLogLimit = 30;
  loadStorageDevices();
  loadStorageLogs();
}

window.loadStoragePage = loadStoragePage;
window.showMoreStorageLogs = showMoreStorageLogs;
