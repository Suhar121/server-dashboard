// Terminal WebSocket & Session Management

    // The terminal stays dark in every app theme: shell output assumes a dark
    // background, and ANSI colours are tuned for contrast against it.
    const TERMINAL_THEME = {
      background: "#0b1220",
      foreground: "#d6e2f5",
      cursor: "#60a5fa",
      cursorAccent: "#0b1220",
      selectionBackground: "rgba(96, 165, 250, 0.32)",
      black: "#1e293b",
      red: "#f87171",
      green: "#4ade80",
      yellow: "#facc15",
      blue: "#60a5fa",
      magenta: "#c084fc",
      cyan: "#22d3ee",
      white: "#cbd5e1",
      brightBlack: "#64748b",
      brightRed: "#fca5a5",
      brightGreen: "#86efac",
      brightYellow: "#fde047",
      brightBlue: "#93c5fd",
      brightMagenta: "#d8b4fe",
      brightCyan: "#67e8f9",
      brightWhite: "#f8fafc",
    };

    const TERMINAL_STATUS_TEXT = {
      connecting: "Connecting…",
      open: "Connected",
      closed: "Disconnected",
      error: "Connection failed",
    };

    function getTerminalSocketUrl() {
      const protocol = location.protocol === "https:" ? "wss" : "ws";
      return `${protocol}://${location.host}/ws/terminal?protocol=v2`;
    }

    function getActiveTerminalTab() {
      return terminalTabs.find((t) => t.id === activeTerminalTabId) || null;
    }

    function sendTerminalMessage(tab, payload) {
      if (!tab || !tab.ws || tab.ws.readyState !== WebSocket.OPEN) return;

      const messageType = String(payload?.type || "").toLowerCase();

      if (messageType === "input") {
        const inputData = typeof payload?.data === "string" ? payload.data : "";
        if (!inputData) return;

        try {
          if (tab.protocolVersion >= 2) {
            tab.ws.send(JSON.stringify({ type: "input", data: inputData }));
          } else {
            tab.ws.send(inputData);
          }
        } catch (_) {}
        return;
      }

      if (messageType === "resize") {
        if (tab.protocolVersion < 2) return;
        try {
          tab.ws.send(JSON.stringify({
            type: "resize",
            cols: payload?.cols,
            rows: payload?.rows,
          }));
        } catch (_) {}
        return;
      }

      try {
        tab.ws.send(JSON.stringify(payload));
      } catch (_) {}
    }

    function sendTerminalResize(tab) {
      if (!tab || !tab.term) return;
      const cols = Math.max(20, Number(tab.term.cols) || 80);
      const rows = Math.max(5, Number(tab.term.rows) || 24);
      sendTerminalMessage(tab, { type: "resize", cols, rows });
    }

    function fitTerminalTab(tab) {
      if (!tab || !tab.term) return;

      if (tab.fitAddon && typeof tab.fitAddon.fit === "function") {
        try {
          tab.fitAddon.fit();
        } catch (_) {}
      }

      sendTerminalResize(tab);
      updateTerminalStatusBar();
    }

    function fitActiveTerminal() {
      const tab = getActiveTerminalTab();
      if (!tab) return;
      fitTerminalTab(tab);
    }

    function requestFitActiveTerminal() {
      if (terminalResizeRaf) {
        cancelAnimationFrame(terminalResizeRaf);
      }
      terminalResizeRaf = requestAnimationFrame(() => {
        terminalResizeRaf = null;
        fitActiveTerminal();
      });
    }

    function isTerminalFullscreenActive() {
      const terminalPage = document.getElementById("terminalPage");
      if (!terminalPage) return false;
      return document.fullscreenElement === terminalPage || terminalPage.classList.contains("terminal-fallback-fullscreen");
    }

    function syncTerminalFullscreenUi() {
      const btn = document.getElementById("terminalFullscreenBtn");
      if (!btn) return;

      const isActive = isTerminalFullscreenActive();
      btn.setAttribute("aria-pressed", String(isActive));
      const label = btn.querySelector("span");
      if (label) label.textContent = isActive ? "Exit full screen" : "Full screen";
    }

    async function toggleTerminalFullscreen() {
      const terminalPage = document.getElementById("terminalPage");
      if (!terminalPage) return;

      if (terminalPage.classList.contains("terminal-fallback-fullscreen")) {
        terminalPage.classList.remove("terminal-fallback-fullscreen");
        syncTerminalFullscreenUi();
        requestFitActiveTerminal();
        return;
      }

      if (document.fullscreenElement === terminalPage) {
        try {
          await document.exitFullscreen();
        } catch (_) {}
        syncTerminalFullscreenUi();
        requestFitActiveTerminal();
        return;
      }

      if (typeof terminalPage.requestFullscreen === "function") {
        try {
          await terminalPage.requestFullscreen();
          syncTerminalFullscreenUi();
          requestFitActiveTerminal();
          return;
        } catch (_) {
          // fallback below
        }
      }

      terminalPage.classList.add("terminal-fallback-fullscreen");
      syncTerminalFullscreenUi();
      requestFitActiveTerminal();
    }

    async function exitTerminalFullscreenIfActive() {
      const terminalPage = document.getElementById("terminalPage");
      if (!terminalPage) return;

      if (terminalPage.classList.contains("terminal-fallback-fullscreen")) {
        terminalPage.classList.remove("terminal-fallback-fullscreen");
      }

      if (document.fullscreenElement === terminalPage && typeof document.exitFullscreen === "function") {
        try {
          await document.exitFullscreen();
        } catch (_) {}
      }

      syncTerminalFullscreenUi();
      requestFitActiveTerminal();
    }

    // History panel visibility is remembered between visits.
    function applyTerminalHistoryPanelState() {
      const hidden = localStorage.getItem("terminalHistoryHidden") === "1";
      document.getElementById("terminalWorkspace")?.classList.toggle("is-history-hidden", hidden);
      document.getElementById("terminalHistoryToggle")?.setAttribute("aria-pressed", String(!hidden));
    }

    function toggleTerminalHistoryPanel() {
      const hidden = localStorage.getItem("terminalHistoryHidden") === "1";
      localStorage.setItem("terminalHistoryHidden", hidden ? "0" : "1");
      applyTerminalHistoryPanelState();
      requestFitActiveTerminal();
    }

    function ensureTerminalReady() {
      applyTerminalHistoryPanelState();
      const host = document.getElementById("terminalHost");
      if (host) host.textContent = location.hostname;

      if (!terminalTabs.length) {
        createTerminalTab();
      } else {
        switchTerminalTab(terminalTabs[terminalTabs.length - 1].id);
      }
      applyPendingTerminalPath();
      syncTerminalFullscreenUi();
      requestFitActiveTerminal();
    }

    function renderTerminalTabs() {
      const tabsWrap = document.getElementById("terminalTabs");
      tabsWrap.innerHTML = terminalTabs.map((tab) => {
        const active = tab.id === activeTerminalTabId;
        return `
          <div class="terminal-tab tm-tab ${active ? "active" : ""}" role="tab" tabindex="${active ? 0 : -1}"
               aria-selected="${active}" title="Shell ${tab.index}: ${TERMINAL_STATUS_TEXT[tab.status] || ""}"
               onclick="switchTerminalTab('${tab.id}')"
               onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();switchTerminalTab('${tab.id}');}">
            <span class="tm-dot" data-state="${tab.status}" aria-hidden="true"></span>
            <span class="tm-tab-label">Shell ${tab.index}</span>
            <button class="terminal-tab-close tm-tab-close" aria-label="Close shell ${tab.index}"
                    onclick="event.stopPropagation(); closeTerminalTab('${tab.id}')">
              <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            </button>
          </div>`;
      }).join("");
    }

    function renderTerminalHistory() {
      const list = document.getElementById("terminalHistoryList");
      const tab = getActiveTerminalTab();
      if (!tab || !tab.history.length) {
        list.innerHTML = `<li class="tm-history-empty">Commands you run in this shell show up here.</li>`;
        return;
      }

      // Newest first, without repeats, so the list stays short and scannable.
      const seen = new Set();
      const visible = [];
      for (let i = tab.history.length - 1; i >= 0 && visible.length < 40; i -= 1) {
        const cmd = tab.history[i];
        if (seen.has(cmd)) continue;
        seen.add(cmd);
        visible.push(cmd);
      }

      list.innerHTML = visible.map((cmd) => `
        <li><button class="tm-history-item" data-cmd="${esc(cmd)}" onclick="pasteTerminalCommand(this.dataset.cmd)" title="Paste at prompt">${esc(cmd)}</button></li>
      `).join("");
    }

    // Paste only: the user presses Enter themselves, so nothing runs by accident.
    function pasteTerminalCommand(cmd) {
      const tab = getActiveTerminalTab();
      if (!tab || !cmd) return;
      if (tab.status !== "open") {
        tab.term.focus();
        return;
      }
      tab.inputBuffer += cmd;
      sendTerminalMessage(tab, { type: "input", data: cmd });
      tab.term.focus();
    }

    function updateTerminalStatusBar() {
      const tab = getActiveTerminalTab();
      const status = document.getElementById("terminalStatus");
      const text = document.getElementById("terminalStatusText");
      const size = document.getElementById("terminalSize");
      const empty = document.getElementById("terminalEmpty");

      if (empty) empty.hidden = terminalTabs.length > 0;
      if (!status || !text) return;

      if (!tab) {
        status.dataset.state = "idle";
        text.textContent = "No session";
        if (size) size.textContent = "";
        return;
      }

      status.dataset.state = tab.status;
      text.textContent = TERMINAL_STATUS_TEXT[tab.status] || "";
      if (size && tab.term) size.textContent = `${tab.term.cols} × ${tab.term.rows}`;
    }

    function setTerminalTabStatus(tab, status) {
      tab.status = status;
      const holder = document.getElementById(`terminal-instance-${tab.id}`);
      if (holder) holder.classList.toggle("is-ended", status === "closed" || status === "error");
      renderTerminalTabs();
      updateTerminalStatusBar();
    }

    function switchTerminalTab(tabId) {
      activeTerminalTabId = tabId;
      document.querySelectorAll(".terminal-instance").forEach((node) => {
        node.classList.remove("active");
      });
      const activeNode = document.getElementById(`terminal-instance-${tabId}`);
      if (activeNode) activeNode.classList.add("active");

      renderTerminalTabs();
      renderTerminalHistory();
      updateTerminalStatusBar();

      const tab = terminalTabs.find((t) => t.id === tabId);
      if (tab && tab.term) {
        tab.term.focus();
        requestFitActiveTerminal();
      }
    }

    function trackTerminalInput(tab, data) {
      if (data === "\r") {
        const cmd = tab.inputBuffer.trim();
        if (cmd) {
          tab.history.push(cmd);
          if (tab.history.length > 200) {
            tab.history = tab.history.slice(-200);
          }
          if (tab.id === activeTerminalTabId) renderTerminalHistory();
        }
        tab.inputBuffer = "";
        return;
      }

      if (data === "\u007f") {
        tab.inputBuffer = tab.inputBuffer.slice(0, -1);
        return;
      }

      if (data.startsWith("\u001b")) {
        return;
      }

      tab.inputBuffer += data.replace(/[\x00-\x1F\x7F]/g, "");
    }

    // Opens (or re-opens) the socket for a tab. Reuses the same xterm, so the
    // scrollback from the previous session stays visible above the new prompt.
    function connectTerminalTab(tab) {
      const { term } = tab;
      tab.protocolVersion = 1;
      tab.inputBuffer = "";
      setTerminalTabStatus(tab, "connecting");

      const ws = new WebSocket(getTerminalSocketUrl());
      tab.ws = ws;
      let failed = false;

      ws.onopen = () => {
        setTerminalTabStatus(tab, "open");
        if (tab.pendingPath) {
          sendTerminalCd(tab, tab.pendingPath);
          tab.pendingPath = null;
        }
        requestFitActiveTerminal();
      };

      ws.onmessage = (event) => {
        if ((event.data || "") === TERMINAL_PROTOCOL_V2_MARKER) {
          tab.protocolVersion = 2;
          requestFitActiveTerminal();
          return;
        }
        term.write(event.data || "");
      };

      ws.onerror = () => {
        failed = true;
      };

      ws.onclose = () => {
        if (tab.ws !== ws) return; // a newer connection replaced this one
        const neverOpened = tab.status === "connecting";
        term.write(`\r\n\u001b[90m── ${neverOpened || failed ? "could not connect" : "session ended"} ──\u001b[0m\r\n`);
        setTerminalTabStatus(tab, neverOpened || failed ? "error" : "closed");
      };
    }

    function reconnectTerminalTab(tabId) {
      const tab = terminalTabs.find((t) => t.id === tabId);
      if (!tab) return;
      try {
        if (tab.ws && tab.ws.readyState < 2) tab.ws.close();
      } catch (_) {}
      connectTerminalTab(tab);
      tab.term.focus();
    }

    function createTerminalTab() {
      if (!hasRole("operator")) {
        alert("Operator or Admin role required.");
        return;
      }

      const shell = document.getElementById("terminalShell");
      if (!shell) return;

      terminalTabCounter += 1;
      const tabId = `tab-${Date.now()}-${terminalTabCounter}`;

      const holder = document.createElement("div");
      holder.id = `terminal-instance-${tabId}`;
      holder.className = "terminal-instance tm-instance";
      holder.innerHTML = `
        <div class="tm-xterm"></div>
        <div class="tm-ended">
          <span>This session has ended.</span>
          <button class="ov-btn-quiet" onclick="reconnectTerminalTab('${tabId}')">Reconnect</button>
        </div>`;
      shell.appendChild(holder);

      const term = new Terminal({
        cursorBlink: true,
        convertEol: true,
        fontFamily: 'ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace',
        fontSize: 13.5,
        lineHeight: 1.25,
        scrollback: 5000,
        theme: TERMINAL_THEME,
      });

      const fitAddon = window.FitAddon && typeof window.FitAddon.FitAddon === "function"
        ? new window.FitAddon.FitAddon()
        : null;
      if (fitAddon) {
        term.loadAddon(fitAddon);
      }

      term.open(holder.querySelector(".tm-xterm"));

      const tab = {
        id: tabId,
        index: terminalTabCounter,
        term,
        fitAddon,
        ws: null,
        status: "connecting",
        protocolVersion: 1,
        history: [],
        inputBuffer: "",
        pendingPath: pendingTerminalPath,
      };

      pendingTerminalPath = null;

      term.onData((data) => {
        trackTerminalInput(tab, data);
        sendTerminalMessage(tab, { type: "input", data });
      });

      term.onResize(() => {
        if (tab.id === activeTerminalTabId) updateTerminalStatusBar();
      });

      terminalTabs.push(tab);
      connectTerminalTab(tab);
      switchTerminalTab(tabId);
      requestFitActiveTerminal();
    }

    function closeTerminalTab(tabId) {
      const index = terminalTabs.findIndex((t) => t.id === tabId);
      if (index === -1) return;

      const [tab] = terminalTabs.splice(index, 1);

      try {
        if (tab.ws && tab.ws.readyState < 2) {
          tab.ws.close();
        }
      } catch (_) {}

      try {
        tab.term.dispose();
      } catch (_) {}

      const holder = document.getElementById(`terminal-instance-${tabId}`);
      if (holder) holder.remove();

      if (!terminalTabs.length) {
        activeTerminalTabId = null;
        renderTerminalTabs();
        renderTerminalHistory();
        updateTerminalStatusBar();
        return;
      }

      const nextTab = terminalTabs[Math.max(0, index - 1)] || terminalTabs[0];
      switchTerminalTab(nextTab.id);
      requestFitActiveTerminal();
    }

    function clearTerminalHistory() {
      const tab = getActiveTerminalTab();
      if (!tab) return;
      tab.history = [];
      renderTerminalHistory();
    }

    function closeAllTerminalTabs() {
      const ids = terminalTabs.map((t) => t.id);
      ids.forEach((id) => closeTerminalTab(id));
      terminalTabs = [];
      activeTerminalTabId = null;
      renderTerminalTabs();
      renderTerminalHistory();
      updateTerminalStatusBar();
    }

    window.addEventListener("resize", () => {
      const page = document.getElementById("terminalPage");
      if (page && page.style.display !== "none") requestFitActiveTerminal();
    });


// Expose to window
window.getTerminalSocketUrl = getTerminalSocketUrl;
window.sendTerminalMessage = sendTerminalMessage;
window.sendTerminalResize = sendTerminalResize;
window.fitTerminalTab = fitTerminalTab;
window.fitActiveTerminal = fitActiveTerminal;
window.requestFitActiveTerminal = requestFitActiveTerminal;
window.isTerminalFullscreenActive = isTerminalFullscreenActive;
window.syncTerminalFullscreenUi = syncTerminalFullscreenUi;
window.toggleTerminalFullscreen = toggleTerminalFullscreen;
window.exitTerminalFullscreenIfActive = exitTerminalFullscreenIfActive;
window.ensureTerminalReady = ensureTerminalReady;
window.renderTerminalTabs = renderTerminalTabs;
window.renderTerminalHistory = renderTerminalHistory;
window.switchTerminalTab = switchTerminalTab;
window.trackTerminalInput = trackTerminalInput;
window.createTerminalTab = createTerminalTab;
window.closeTerminalTab = closeTerminalTab;
window.clearTerminalHistory = clearTerminalHistory;
window.closeAllTerminalTabs = closeAllTerminalTabs;
window.reconnectTerminalTab = reconnectTerminalTab;
window.toggleTerminalHistoryPanel = toggleTerminalHistoryPanel;
window.pasteTerminalCommand = pasteTerminalCommand;
