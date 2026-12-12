// File Manager & Explorer
    function setFileManagerEnvVaultMsg(message = "", isError = false) {
      const el = document.getElementById("fmEnvVaultMsg");
      if (!el) return;
      el.className = isError ? "error-text" : "info-text";
      el.innerText = message;
    }

    function updateFileManagerEnvKey(idx, val) {
      if (!fileManagerEnvVars[idx]) return;
      fileManagerEnvVars[idx].key = val;
    }

    function updateFileManagerEnvVal(idx, val) {
      if (!fileManagerEnvVars[idx]) return;
      fileManagerEnvVars[idx].value = val;
    }

    function addFileManagerEnvVariableRow() {
      const file = (document.getElementById("fmEnvProjectSelect")?.value || "").trim();
      if (!file) return alert("Please select an environment file first.");
      fileManagerEnvPath = file;
      fileManagerEnvVars.push({ key: "", value: "" });
      renderFileManagerEnvVault();
    }

    function removeFileManagerEnvRow(idx) {
      if (confirm("Delete this key-value pair?")) {
        fileManagerEnvVars.splice(idx, 1);
        renderFileManagerEnvVault();
      }
    }

    function renderFileManagerEnvVault() {
      const editor = document.getElementById("fmEnvVaultEditor");
      if (!editor) return;

      if (!fileManagerEnvVars.length) {
        editor.innerHTML = '<div class="muted">No valid KEY=VALUE entries found. You can add new variables below.</div>';
        return;
      }

      editor.innerHTML = fileManagerEnvVars.map((item, idx) => `
        <div style="display: flex; gap: 8px; align-items: center; background: var(--card-soft); padding: 10px; border-radius: 10px; border: 1px solid var(--border);">
          <input type="text" class="field" style="width: 230px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;" value="${esc(item.key)}" oninput="updateFileManagerEnvKey(${idx}, this.value)" placeholder="KEY_NAME" />
          <span style="color: var(--muted);">=</span>
          <div style="position: relative; flex: 1;">
            <input type="password" id="fm_env_val_${idx}" class="field" style="width: 100%; padding-right: 48px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;" value="${esc(item.value)}" oninput="updateFileManagerEnvVal(${idx}, this.value)" placeholder="Secret value..." />
            <button class="btn-neutral" style="position: absolute; right: 6px; top: 6px; padding: 6px; min-height: 0; box-shadow: none; background: transparent;" onclick="toggleEnvVisible('fm_env_val_${idx}')">
              <i data-lucide="eye" style="width: 18px; height: 18px; color: var(--muted);"></i>
            </button>
          </div>
          <button class="btn-danger" style="padding: 8px;" onclick="removeFileManagerEnvRow(${idx})"><i data-lucide="x" style="width:16px;height:16px;"></i></button>
        </div>
      `).join("");

      lucide.createIcons();
    }

    async function loadFileManagerEnvVault() {
      const file = (document.getElementById("fmEnvProjectSelect")?.value || "").trim();
      const editor = document.getElementById("fmEnvVaultEditor");
      if (!editor) return;

      if (!file) {
        fileManagerEnvPath = "";
        fileManagerEnvVars = [];
        editor.innerHTML = '<div class="muted">Select an environment file to manage its secrets.</div>';
        setFileManagerEnvVaultMsg("");
        return;
      }

      try {
        const res = await apiFetch("/files/read", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: file }),
        });

        const data = await res.json();
        fileManagerEnvPath = file;
        fileManagerEnvVars = parseEnvContent(data.content || "");
        renderFileManagerEnvVault();
        setFileManagerEnvVaultMsg(`Loaded ${fileManagerEnvVars.length} variables from ${file}`);
      } catch (e) {
        fileManagerEnvPath = file;
        fileManagerEnvVars = [];
        renderFileManagerEnvVault();
        setFileManagerEnvVaultMsg(e.message || "Failed to load environment file.", true);
      }
    }

    async function saveFileManagerEnvVault() {
      const file = fileManagerEnvPath || (document.getElementById("fmEnvProjectSelect")?.value || "").trim();
      if (!file) {
        setFileManagerEnvVaultMsg("Select an environment file first.", true);
        return;
      }

      const keyPattern = /^[A-Za-z_][A-Za-z0-9_]*$/;
      const lines = [];

      for (const row of fileManagerEnvVars) {
        const key = String(row.key || "").trim();
        if (!key) continue;
        if (!keyPattern.test(key)) {
          setFileManagerEnvVaultMsg(`Invalid env key: ${key}`, true);
          return;
        }
        lines.push(`${key}=${serializeEnvValue(row.value)}`);
      }

      const content = lines.length ? `${lines.join("\n")}\n` : "";

      try {
        await apiFetch("/files/write", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: file, content }),
        });

        setFileManagerEnvVaultMsg(`Saved ${lines.length} variables to ${file}`);
      } catch (e) {
        setFileManagerEnvVaultMsg(e.message || "Failed to save environment file.", true);
      }
    }



    // ---- Browsing state -------------------------------------------------
    // Items of the folder on screen, plus how they are sorted and filtered.
    let fmItems = [];
    let fmSort = { key: "name", dir: 1 };
    let fmFilterText = "";
    fileView = localStorage.getItem("fmView") || "list";

    const FM_ICONS = {
      download: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
      perms: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
      trash: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
    };

    // Paths come back as "/a/b" on Linux and "D:\a\b" on Windows.
    function splitFsPath(path) {
      const p = String(path || "/");
      const win = /^[A-Za-z]:/.test(p) || (p.includes("\\") && !p.includes("/"));
      const sep = win ? "\\" : "/";
      const parts = p.split(/[\\/]+/).filter(Boolean);
      const crumbs = [];
      if (win) {
        let acc = "";
        parts.forEach((part, i) => {
          acc = i === 0 ? `${part}\\` : `${acc.replace(/\\$/, "")}\\${part}`;
          crumbs.push({ label: part, path: acc });
        });
      } else {
        crumbs.push({ label: "/", path: "/" });
        let acc = "";
        parts.forEach((part) => {
          acc += `/${part}`;
          crumbs.push({ label: part, path: acc });
        });
      }
      return { sep, crumbs };
    }

    function renderBreadcrumb(path) {
      const breadcrumb = document.getElementById("fileBreadcrumb");
      const { crumbs } = splitFsPath(path);
      // Long paths keep the root and the last three folders visible.
      const shown = crumbs.length > 5 ? [crumbs[0], null, ...crumbs.slice(-3)] : crumbs;

      breadcrumb.innerHTML = shown.map((c, i) => {
        if (!c) return '<span class="fm-crumb-gap" aria-hidden="true">…</span><span class="breadcrumb-separator" aria-hidden="true">/</span>';
        const last = i === shown.length - 1;
        const sep = last ? "" : '<span class="breadcrumb-separator" aria-hidden="true">/</span>';
        return last
          ? `<span class="breadcrumb-item fm-crumb is-current" aria-current="page">${esc(c.label)}</span>`
          : `<button class="breadcrumb-item fm-crumb" data-path="${esc(c.path)}">${esc(c.label)}</button>${sep}`;
      }).join("");

      const up = document.getElementById("fmUpBtn");
      if (up) up.disabled = crumbs.length <= 1;
      const dropTarget = document.getElementById("fmDropTarget");
      if (dropTarget) dropTarget.textContent = `Into ${crumbs.length ? crumbs[crumbs.length - 1].label : "this folder"}`;
    }

    function browseParentDir() {
      const { crumbs } = splitFsPath(currentPath);
      if (crumbs.length > 1) browseFiles(crumbs[crumbs.length - 2].path);
    }

    async function browseFiles(path) {
      if (!hasRole("admin")) {
        alert("Admin role required.");
        return;
      }

      const requestedPath = path;
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        const res = await apiFetch(`/files/browse?path=${encodeURIComponent(requestedPath)}`);
        const data = await res.json();

        if (data.type === "file") {
          await openFileEditor(requestedPath);
          return;
        }

        const changedFolder = (data.path || requestedPath) !== currentPath;
        currentPath = data.path || requestedPath;
        lastDirectoryPath = currentPath;
        if (changedFolder) {
          fmFilterText = "";
          const filter = document.getElementById("fmFilter");
          if (filter) filter.value = "";
        }
        renderBreadcrumb(currentPath);
        fmItems = data.items || [];
        renderFileList();
      } catch (e) {
        msg.innerText = e.message || "Failed to browse directory.";
      }
    }

    function visibleFmItems() {
      const q = fmFilterText.trim().toLowerCase();
      const items = q ? fmItems.filter((i) => i.name.toLowerCase().includes(q)) : fmItems.slice();
      const { key, dir } = fmSort;
      items.sort((a, b) => {
        if (a.is_directory !== b.is_directory) return a.is_directory ? -1 : 1; // folders first
        let r = 0;
        if (key === "size") r = (a.size || 0) - (b.size || 0);
        else if (key === "modified") r = (a.modified || 0) - (b.modified || 0);
        else r = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
        return r * dir;
      });
      return items;
    }

    function renderFileList() {
      const gridView = document.getElementById("fileGridView");
      const listView = document.getElementById("fileListView");
      const head = document.getElementById("fmListHead");
      const items = visibleFmItems();

      document.getElementById("gridViewBtn")?.classList.toggle("active", fileView === "grid");
      document.getElementById("listViewBtn")?.classList.toggle("active", fileView === "list");
      document.getElementById("gridViewBtn")?.setAttribute("aria-pressed", String(fileView === "grid"));
      document.getElementById("listViewBtn")?.setAttribute("aria-pressed", String(fileView === "list"));

      if (fileView === "grid") {
        renderGridView(items);
        gridView.style.display = "";
        listView.style.display = "none";
        if (head) head.style.display = "none";
      } else {
        renderListView(items);
        gridView.style.display = "none";
        listView.style.display = "";
        if (head) head.style.display = "";
      }

      document.querySelectorAll(".fm-sort").forEach((btn) => {
        const active = btn.dataset.sort === fmSort.key;
        btn.classList.toggle("is-sorted", active);
        btn.dataset.dir = active ? (fmSort.dir === 1 ? "asc" : "desc") : "";
        btn.setAttribute("aria-sort", active ? (fmSort.dir === 1 ? "ascending" : "descending") : "none");
      });

      const folders = fmItems.filter((i) => i.is_directory).length;
      const files = fmItems.length - folders;
      const status = document.getElementById("fmStatus");
      if (status) {
        const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
        const base = `${plural(folders, "folder")}, ${plural(files, "file")}`;
        status.textContent = fmFilterText ? `${items.length} of ${fmItems.length} shown · ${base}` : base;
      }
    }

    function fmEmptyText() {
      return fmFilterText ? `Nothing here matches "${esc(fmFilterText)}"` : "This folder is empty. Drop files here to upload.";
    }

    function fmItemAttrs(item) {
      return `data-path="${esc(item.path)}" data-name="${esc(item.name)}" data-dir="${item.is_directory ? 1 : 0}" data-perms="${esc(item.permissions || "")}"`;
    }

    function fmRowActions(item) {
      return `
        <button class="fm-icon-btn" data-action="download" title="Download" aria-label="Download ${esc(item.name)}">${FM_ICONS.download}</button>
        <button class="fm-icon-btn" data-action="perms" title="Permissions" aria-label="Permissions for ${esc(item.name)}">${FM_ICONS.perms}</button>
        <button class="fm-icon-btn is-danger" data-action="delete" title="Delete" aria-label="Delete ${esc(item.name)}">${FM_ICONS.trash}</button>`;
    }

    function fmModified(ts) {
      if (!ts) return "";
      const d = new Date(ts * 1000);
      const sameYear = d.getFullYear() === new Date().getFullYear();
      return d.toLocaleDateString(undefined, { day: "numeric", month: "short", ...(sameYear ? {} : { year: "numeric" }) })
        + (sameYear ? ` ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}` : "");
    }

    function renderGridView(items) {
      const gridView = document.getElementById("fileGridView");
      if (!items.length) {
        gridView.innerHTML = `<div class="fm-empty">${fmEmptyText()}</div>`;
        return;
      }
      gridView.innerHTML = items.map((item) => `
        <div class="file-item fm-tile ${item.is_directory ? "is-dir" : ""}" ${fmItemAttrs(item)} tabindex="0" role="button" aria-label="${item.is_directory ? "Folder" : "File"} ${esc(item.name)}">
          <div class="file-icon fm-tile-icon">${getFileIcon(item)}</div>
          <div class="file-name fm-tile-name" title="${esc(item.name)}">${esc(item.name)}</div>
          <div class="file-meta fm-tile-meta">${item.is_directory ? "Folder" : formatFileSize(item.size)}</div>
          <div class="file-item-actions fm-tile-actions">${fmRowActions(item)}</div>
        </div>`).join("");
    }

    function renderListView(items) {
      const listView = document.getElementById("fileListView");
      if (!items.length) {
        listView.innerHTML = `<li class="fm-empty">${fmEmptyText()}</li>`;
        return;
      }
      listView.innerHTML = items.map((item) => `
        <li class="file-list-item fm-row ${item.is_directory ? "is-dir" : ""}" ${fmItemAttrs(item)} tabindex="0" role="button" aria-label="${item.is_directory ? "Folder" : "File"} ${esc(item.name)}">
          <span class="fm-name"><span class="file-icon fm-row-icon">${getFileIcon(item)}</span><span class="fm-name-text" title="${esc(item.name)}">${esc(item.name)}</span></span>
          <span class="fm-cell">${fmModified(item.modified)}</span>
          <span class="fm-cell fm-num">${item.is_directory ? "—" : formatFileSize(item.size)}</span>
          <span class="fm-cell fm-col-perms">${esc(item.permissions || "")}</span>
          <span class="fm-row-actions">${fmRowActions(item)}</span>
        </li>`).join("");
    }

    // One listener for both views: open on click or Enter, row actions by data-action.
    function openFmItem(el) {
      if (!el) return;
      const path = el.dataset.path;
      if (el.dataset.dir === "1") browseFiles(path);
      else openFileEditor(path);
    }

    (function initFileManagerEvents() {
      const panel = document.getElementById("fmPanel");
      if (!panel) return;

      panel.addEventListener("click", (e) => {
        const crumb = e.target.closest(".fm-crumb[data-path]");
        if (crumb) { browseFiles(crumb.dataset.path); return; }

        const sort = e.target.closest(".fm-sort");
        if (sort) {
          const key = sort.dataset.sort;
          fmSort = fmSort.key === key ? { key, dir: -fmSort.dir } : { key, dir: key === "name" ? 1 : -1 };
          renderFileList();
          return;
        }

        const item = e.target.closest("[data-path][data-dir]");
        if (!item) return;
        const action = e.target.closest("[data-action]")?.dataset.action;
        if (action === "download") {
          item.dataset.dir === "1" ? downloadFolder(item.dataset.path) : downloadFile(item.dataset.path);
        } else if (action === "perms") {
          openPermissionsModal(item.dataset.path, item.dataset.perms);
        } else if (action === "delete") {
          deleteFileOrFolder(item.dataset.path, item.dataset.name);
        } else {
          openFmItem(item);
        }
      });

      panel.addEventListener("keydown", (e) => {
        const item = e.target.closest?.("[data-path][data-dir]");
        if (!item || e.target !== item) return;
        if (e.key === "Enter") { e.preventDefault(); openFmItem(item); }
        else if (e.key === "Backspace") { e.preventDefault(); browseParentDir(); }
        else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          const all = [...panel.querySelectorAll("[data-path][data-dir]")].filter((n) => n.offsetParent);
          const next = all[all.indexOf(item) + (e.key === "ArrowDown" ? 1 : -1)];
          next?.focus();
        }
      });

      const filter = document.getElementById("fmFilter");
      filter?.addEventListener("input", () => { fmFilterText = filter.value; renderFileList(); });
      filter?.addEventListener("keydown", (e) => {
        if (e.key === "Escape") { filter.value = ""; fmFilterText = ""; renderFileList(); }
        if (e.key === "Enter") panel.querySelector("[data-path][data-dir]")?.focus();
      });

      // Close any open toolbar menu when clicking elsewhere.
      document.addEventListener("click", (e) => {
        document.querySelectorAll(".fm-menu[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; });
      });
    })();

    function handleFileClick(path, isDirectory) {}

    function handleFileDoubleClick(path, isDirectory) {
      if (isDirectory) browseFiles(path);
      else openFileEditor(path);
    }

    function switchView(view) {
      fileView = view;
      localStorage.setItem("fmView", view);
      renderFileList();
    }

    function refreshCurrentDir() {
      browseFiles(currentPath);
    }

    function buildTerminalCdCommand(path) {
      const raw = String(path || "").replace(/[\r\n]+/g, " ").trim();
      if (!raw) return "";
      const escaped = raw
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"');
      return `cd "${escaped}"\r`;
    }

    function sendTerminalCd(tab, path) {
      if (!tab) return false;
      const cmd = buildTerminalCdCommand(path);
      if (!cmd) return false;
      sendTerminalMessage(tab, { type: "input", data: cmd });
      return true;
    }

    function applyPendingTerminalPath() {
      if (!pendingTerminalPath) return;

      const tab = terminalTabs.find((t) => t.id === activeTerminalTabId)
        || terminalTabs[terminalTabs.length - 1];
      if (!tab) return;

      const targetPath = pendingTerminalPath;
      if (tab.ws && tab.ws.readyState === WebSocket.OPEN) {
        if (sendTerminalCd(tab, targetPath)) {
          pendingTerminalPath = null;
        }
      } else {
        tab.pendingPath = targetPath;
        pendingTerminalPath = null;
      }
    }

    function openCurrentFolderInTerminal() {
      if (!hasRole("operator")) {
        alert("Operator or Admin role required.");
        return;
      }

      const targetPath = String(lastDirectoryPath || currentPath || "").trim();
      if (!targetPath) {
        alert("No folder selected.");
        return;
      }

      pendingTerminalPath = targetPath;
      goToPage("terminal");
    }

    async function openFileEditor(path) {
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        const res = await apiFetch("/files/read", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path }),
        });

        const data = await res.json();
        currentEditingFile = path;

        document.getElementById("editorTitle").innerText = "Edit File";
        document.getElementById("editorPath").innerText = path;
        document.getElementById("fileEditorContent").value = data.content || "";
        document.getElementById("fileEditorModal").style.display = "block";
      } catch (e) {
        msg.innerText = e.message || "Failed to read file.";
      }
    }

    function closeFileEditor() {
      document.getElementById("fileEditorModal").style.display = "none";
      currentEditingFile = null;
    }

    async function saveFileContent() {
      if (!currentEditingFile) {
        alert("No file is being edited.");
        return;
      }

      const content = document.getElementById("fileEditorContent").value;
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        await apiFetch("/files/write", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: currentEditingFile, content }),
        });

        msg.innerText = `File saved: ${currentEditingFile}`;
        closeFileEditor();
        browseFiles(currentPath);
      } catch (e) {
        alert(e.message || "Failed to save file.");
      }
    }

    async function deleteFileOrFolder(path, name) {
      if (!confirm(`Delete "${name}"?`)) {
        return;
      }

      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        await apiFetch("/files/delete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path }),
        });

        msg.innerText = `Deleted: ${name}`;
        browseFiles(currentPath);
      } catch (e) {
        msg.innerText = e.message || "Failed to delete.";
      }
    }

    async function createNewFile() {
      const fileName = prompt("Enter file name:");
      if (!fileName) return;

      const newPath = currentPath + "/" + fileName;
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        await apiFetch("/files/write", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: newPath, content: "" }),
        });

        msg.innerText = `Created file: ${fileName}`;
        browseFiles(currentPath);
      } catch (e) {
        msg.innerText = e.message || "Failed to create file.";
      }
    }

    async function createNewFolder() {
      const folderName = prompt("Enter folder name:");
      if (!folderName) return;

      const newPath = currentPath + "/" + folderName;
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "";

      try {
        await apiFetch("/files/mkdir", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: newPath }),
        });

        msg.innerText = `Created folder: ${folderName}`;
        browseFiles(currentPath);
      } catch (e) {
        msg.innerText = e.message || "Failed to create folder.";
      }
    }

    function suggestCloneFolderName(repoUrl) {
      const cleaned = String(repoUrl || "").trim().replace(/\/+$/g, "");
      const tail = (cleaned.split("/").pop() || "repo-clone").replace(/\.git$/i, "");
      const sanitized = tail.replace(/[^a-zA-Z0-9._-]/g, "-").replace(/^[._-]+|[._-]+$/g, "");
      return sanitized || "repo-clone";
    }

    async function gitCloneRepo() {
      if (!hasRole("admin")) {
        alert("Admin role required.");
        return;
      }

      const repo_url = prompt("Enter repository URL (https://... or git@...):");
      if (!repo_url || !repo_url.trim()) return;

      const defaultFolder = suggestCloneFolderName(repo_url);
      const folderPrompt = prompt("Folder name (optional):", defaultFolder);
      if (folderPrompt === null) return;

      const folder_name = folderPrompt.trim();
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = "Cloning repository... this may take a moment.";

      try {
        const res = await apiFetch("/files/git-clone", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            path: currentPath,
            repo_url: repo_url.trim(),
            folder_name: folder_name || null,
          }),
        });

        const data = await res.json();
        msg.innerText = `Repository cloned: ${data.folder_name}`;
        await browseFiles(currentPath);
      } catch (e) {
        msg.innerText = e.message || "Failed to clone repository.";
      }
    }

    function downloadFile(path) {
      window.open(`/files/download?path=${encodeURIComponent(path)}`, '_blank');
    }

    function downloadFolder(path) {
      window.open(`/files/download-folder?path=${encodeURIComponent(path)}`, '_blank');
    }

    async function uploadSelectedFile(event) {
      const fileInput = event.target;
      if (!fileInput.files.length) return;

      if (fileInput.files.length > 1) {
        await uploadFilesWithProgress(Array.from(fileInput.files), false);
        fileInput.value = "";
        return;
      }

      const file = fileInput.files[0];
      const msg = document.getElementById("fileManagerMsg");
      msg.innerText = `Uploading ${file.name}...`;

      const formData = new FormData();
      formData.append("file", file);

      try {
        const response = await fetch(`/files/upload?path=${encodeURIComponent(currentPath)}`, {
          method: "POST",
          body: formData,
          credentials: "include"
        });
        
        if (!response.ok) {
          const err = await response.json();
          throw new Error(err.detail || "Upload failed");
        }

        msg.innerText = `Uploaded file: ${file.name}`;
        browseFiles(currentPath);
      } catch (e) {
        msg.innerText = e.message;
      }

      fileInput.value = ""; // Reset input
    }

    async function uploadSelectedFolder(event) {
      const fileInput = event.target;
      if (!fileInput.files.length) return;

      const files = Array.from(fileInput.files);
      await uploadFilesWithProgress(files, true);
      fileInput.value = "";
    }

    async function uploadFilesWithProgress(files, isFolder) {
      const paths = isFolder ? files.map(f => f.webkitRelativePath || f.name) : files.map(f => f.name);
      return uploadFilesWithPaths(files, paths);
    }

    async function uploadFilesWithPaths(files, paths) {
      const progressArea = document.getElementById("uploadProgressArea");
      const progressBar = document.getElementById("uploadProgressBar");
      const progressText = document.getElementById("uploadProgressText");
      const progressCount = document.getElementById("uploadProgressCount");
      const progressDetail = document.getElementById("uploadProgressDetail");
      const msg = document.getElementById("fileManagerMsg");

      progressArea.style.display = "block";
      progressBar.style.width = "0%";
      progressText.textContent = `Uploading ${files.length} file${files.length > 1 ? 's' : ''}...`;
      progressCount.textContent = `0 / ${files.length}`;
      progressDetail.textContent = "";
      msg.innerText = "";

      const BATCH_SIZE = 20;
      let uploaded = 0;
      let errors = 0;

      for (let i = 0; i < files.length; i += BATCH_SIZE) {
        const batchFiles = files.slice(i, i + BATCH_SIZE);
        const batchPaths = paths.slice(i, i + BATCH_SIZE);
        const formData = new FormData();

        batchFiles.forEach((f, idx) => {
          formData.append("files", f);
          formData.append("paths", batchPaths[idx]);
        });

        try {
          const response = await fetch(`/files/upload-folder?path=${encodeURIComponent(currentPath)}`, {
            method: "POST",
            body: formData,
            credentials: "include"
          });

          if (!response.ok) {
            const err = await response.json();
            throw new Error(err.detail || "Upload failed");
          }

          const result = await response.json();
          uploaded += result.uploaded || 0;
          errors += result.errors || 0;
        } catch (e) {
          errors += batchFiles.length;
          progressDetail.textContent = `Error: ${e.message}`;
        }

        const done = Math.min(i + BATCH_SIZE, files.length);
        const pct = Math.round((done / files.length) * 100);
        progressBar.style.width = pct + "%";
        progressCount.textContent = `${done} / ${files.length}`;
      }

      progressBar.style.width = "100%";
      progressText.textContent = `Upload complete`;
      progressCount.textContent = `${uploaded} uploaded, ${errors} failed`;
      msg.innerText = `Uploaded ${uploaded} file(s) to ${currentPath}${errors ? `, ${errors} failed` : ""}`;
      browseFiles(currentPath);

      setTimeout(() => { progressArea.style.display = "none"; }, 4000);
    }

    (function initDropZone() {
      const fm = document.getElementById("fileManagerPage");
      if (!fm) return;

      let dragCounter = 0;

      fm.addEventListener("dragenter", (e) => {
        e.preventDefault();
        dragCounter++;
        const dz = document.getElementById("fileDropZone");
        dz.style.display = "flex";
      });

      fm.addEventListener("dragleave", (e) => {
        e.preventDefault();
        dragCounter--;
        if (dragCounter <= 0) {
          dragCounter = 0;
          document.getElementById("fileDropZone").style.display = "none";
        }
      });

      fm.addEventListener("dragover", (e) => {
        e.preventDefault();
      });

      fm.addEventListener("drop", async (e) => {
        e.preventDefault();
        dragCounter = 0;
        document.getElementById("fileDropZone").style.display = "none";

        const items = e.dataTransfer.items;
        if (!items || !items.length) return;

        const allFiles = [];
        const allPaths = [];

        async function traverseEntry(entry, basePath) {
          if (entry.isFile) {
            const file = await new Promise((resolve) => entry.file(resolve));
            allFiles.push(file);
            allPaths.push(basePath + file.name);
          } else if (entry.isDirectory) {
            const reader = entry.createReader();
            const entries = await new Promise((resolve) => {
              const batch = [];
              function readBatch() {
                reader.readEntries((results) => {
                  if (results.length === 0) {
                    resolve(batch);
                  } else {
                    batch.push(...results);
                    readBatch();
                  }
                });
              }
              readBatch();
            });
            for (const child of entries) {
              await traverseEntry(child, basePath + entry.name + "/");
            }
          }
        }

        for (let i = 0; i < items.length; i++) {
          const entry = items[i].webkitGetAsEntry ? items[i].webkitGetAsEntry() : null;
          if (entry) {
            await traverseEntry(entry, "");
          } else {
            const file = items[i].getAsFile();
            if (file) {
              allFiles.push(file);
              allPaths.push(file.name);
            }
          }
        }

        if (allFiles.length > 0) {
          await uploadFilesWithPaths(allFiles, allPaths);
        }
      });
    })();

    let currentPermsFile = null;

    function openPermissionsModal(path, currentOctal) {
      currentPermsFile = path;
      document.getElementById("permsFilePath").innerText = path;
      
      // Parse octal (e.g. "644")
      const octalStr = currentOctal && currentOctal.length === 3 ? currentOctal : "644";
      const userStr = parseInt(octalStr[0], 8).toString(2).padStart(3, '0');
      const groupStr = parseInt(octalStr[1], 8).toString(2).padStart(3, '0');
      const otherStr = parseInt(octalStr[2], 8).toString(2).padStart(3, '0');

      document.getElementById("perm_u_r").checked = userStr[0] === '1';
      document.getElementById("perm_u_w").checked = userStr[1] === '1';
      document.getElementById("perm_u_x").checked = userStr[2] === '1';

      document.getElementById("perm_g_r").checked = groupStr[0] === '1';
      document.getElementById("perm_g_w").checked = groupStr[1] === '1';
      document.getElementById("perm_g_x").checked = groupStr[2] === '1';

      document.getElementById("perm_o_r").checked = otherStr[0] === '1';
      document.getElementById("perm_o_w").checked = otherStr[1] === '1';
      document.getElementById("perm_o_x").checked = otherStr[2] === '1';

      updatePermsPreview();
      document.getElementById("permissionsModal").style.display = "flex";
    }

    function closePermissionsModal() {
      document.getElementById("permissionsModal").style.display = "none";
      currentPermsFile = null;
    }

    function updatePermsPreview() {
      const u = (document.getElementById("perm_u_r").checked ? 4 : 0) +
                (document.getElementById("perm_u_w").checked ? 2 : 0) +
                (document.getElementById("perm_u_x").checked ? 1 : 0);
      const g = (document.getElementById("perm_g_r").checked ? 4 : 0) +
                (document.getElementById("perm_g_w").checked ? 2 : 0) +
                (document.getElementById("perm_g_x").checked ? 1 : 0);
      const o = (document.getElementById("perm_o_r").checked ? 4 : 0) +
                (document.getElementById("perm_o_w").checked ? 2 : 0) +
                (document.getElementById("perm_o_x").checked ? 1 : 0);
      
      document.getElementById("permsOctalPreview").innerText = `${u}${g}${o}`;
    }

    // Attach listeners to all checkboxes
    document.querySelectorAll('#permissionsBox input[type="checkbox"]').forEach(cb => {
      cb.addEventListener('change', updatePermsPreview);
    });

    async function savePermissions() {
      if (!currentPermsFile) return;
      const perms = document.getElementById("permsOctalPreview").innerText;
      
      try {
        await apiFetch("/files/chmod", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: currentPermsFile, permissions: perms }),
        });
        
        closePermissionsModal();
        browseFiles(currentPath);
      } catch (e) {
        alert(e.message || "Failed to update permissions.");
      }
    }


// Expose to window
window.setFileManagerEnvVaultMsg = setFileManagerEnvVaultMsg;
window.updateFileManagerEnvKey = updateFileManagerEnvKey;
window.updateFileManagerEnvVal = updateFileManagerEnvVal;
window.addFileManagerEnvVariableRow = addFileManagerEnvVariableRow;
window.removeFileManagerEnvRow = removeFileManagerEnvRow;
window.renderFileManagerEnvVault = renderFileManagerEnvVault;
window.loadFileManagerEnvVault = loadFileManagerEnvVault;
window.saveFileManagerEnvVault = saveFileManagerEnvVault;
window.renderBreadcrumb = renderBreadcrumb;
window.browseParentDir = browseParentDir;
window.browseFiles = browseFiles;
window.renderFileList = renderFileList;
window.renderGridView = renderGridView;
window.renderListView = renderListView;
window.handleFileClick = handleFileClick;
window.handleFileDoubleClick = handleFileDoubleClick;
window.switchView = switchView;
window.refreshCurrentDir = refreshCurrentDir;
window.buildTerminalCdCommand = buildTerminalCdCommand;
window.sendTerminalCd = sendTerminalCd;
window.applyPendingTerminalPath = applyPendingTerminalPath;
window.openCurrentFolderInTerminal = openCurrentFolderInTerminal;
window.openFileEditor = openFileEditor;
window.closeFileEditor = closeFileEditor;
window.saveFileContent = saveFileContent;
window.deleteFileOrFolder = deleteFileOrFolder;
window.createNewFile = createNewFile;
window.createNewFolder = createNewFolder;
window.suggestCloneFolderName = suggestCloneFolderName;
window.gitCloneRepo = gitCloneRepo;
window.downloadFile = downloadFile;
window.downloadFolder = downloadFolder;
window.uploadSelectedFile = uploadSelectedFile;
window.uploadSelectedFolder = uploadSelectedFolder;
window.uploadFilesWithProgress = uploadFilesWithProgress;
window.uploadFilesWithPaths = uploadFilesWithPaths;
window.openPermissionsModal = openPermissionsModal;
window.closePermissionsModal = closePermissionsModal;
window.updatePermsPreview = updatePermsPreview;
window.savePermissions = savePermissions;
