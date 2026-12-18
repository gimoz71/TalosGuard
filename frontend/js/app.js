/* TalosGuard — Core SPA Router, API Client & WebSocket Telemetry Manager */

window.TalosApp = (function () {
  const state = {
    activeTab: "dashboard",
    config: null,
    hardware: null,
    ws: null,
    wsConnected: false,
    reconnectTimer: null,
    listeners: [],
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, level = "info", durationMs = 4200) {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    const cls = level === "ok" ? "toast-ok" : level === "warn" ? "toast-warn" : level === "err" ? "toast-err" : "";
    el.className = `app-toast ${cls}`.trim();
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, durationMs);
  }

  async function apiFetch(path, options = {}) {
    const opts = { ...options };
    opts.headers = {
      Accept: "application/json",
      ...(options.headers || {}),
    };
    if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, opts);
    let payload = null;
    const ctype = resp.headers.get("content-type") || "";
    if (ctype.includes("application/json")) {
      payload = await resp.json();
    } else {
      payload = await resp.text();
    }
    if (!resp.ok) {
      const errMsg =
        (payload && typeof payload === "object" && (payload.detail || payload.error)) ||
        `Errore HTTP ${resp.status}`;
      throw new Error(errMsg);
    }
    return payload;
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });

    if (tabName === "wizard" && window.TalosWizard) {
      window.TalosWizard.refreshCurrentStep();
    } else if (tabName === "whitelist" && window.TalosDashboard) {
      window.TalosDashboard.loadWhitelist();
    } else if (tabName === "dfir" && window.TalosDashboard) {
      window.TalosDashboard.loadDfirStatus();
      window.TalosDashboard.loadMachinesHistory();
    }
  }

  function updateTopSentinelPill(snapshot) {
    const pill = document.getElementById("sentinelStatePill");
    const label = document.getElementById("sentinelStateLabel");
    const reasonEl = document.getElementById("pauseReasonText");
    const navBadge = document.getElementById("navAlertBadge");

    if (!pill || !label) return;
    pill.classList.remove("state-active", "state-paused", "state-alert");

    const sState = snapshot.sentinel_state || "active";
    const highCount = (snapshot.alert_counts && snapshot.alert_counts.HIGH) || 0;
    const medCount = (snapshot.alert_counts && snapshot.alert_counts.MEDIUM) || 0;
    const activeRisks = highCount + medCount;

    if (navBadge) {
      if (activeRisks > 0) {
        navBadge.hidden = false;
        navBadge.textContent = String(activeRisks);
      } else {
        navBadge.hidden = true;
      }
    }

    if (sState === "alert") {
      pill.classList.add("state-alert");
      label.textContent = `Alert Rilevato (${highCount} HIGH)`;
    } else if (sState === "paused") {
      pill.classList.add("state-paused");
      label.textContent = "In Pausa (Gaming / Carico Alto)";
    } else {
      pill.classList.add("state-active");
      label.textContent = "Sentinella Attiva (Zero-Idle)";
    }

    const pauseReason = snapshot.governor && snapshot.governor.pause_reason;
    if (reasonEl) {
      if (pauseReason) {
        reasonEl.hidden = false;
        reasonEl.textContent = pauseReason;
      } else {
        reasonEl.hidden = true;
        reasonEl.textContent = "";
      }
    }
  }

  function setWsIndicator(online, text) {
    const led = document.getElementById("wsLed");
    const txt = document.getElementById("wsStatusText");
    state.wsConnected = online;
    if (led) {
      led.classList.toggle("online", online);
      led.classList.toggle("offline", !online);
    }
    if (txt) {
      txt.textContent = text;
    }
  }

  function onTelemetry(cb) {
    state.listeners.push(cb);
  }

  function connectWebSocket() {
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/ws/telemetry`;
    try {
      const ws = new WebSocket(wsUrl);
      state.ws = ws;

      ws.onopen = () => {
        setWsIndicator(true, "Telemetria Live Attiva (2s)");
      };

      ws.onmessage = (evt) => {
        try {
          const snapshot = JSON.parse(evt.data);
          updateTopSentinelPill(snapshot);
          state.listeners.forEach((fn) => {
            try {
              fn(snapshot);
            } catch (err) {
              console.error("Telemetry listener error:", err);
            }
          });
        } catch (err) {
          console.error("WS parse error:", err);
        }
      };

      ws.onclose = () => {
        setWsIndicator(false, "Riconnessione WebSocket...");
        state.reconnectTimer = setTimeout(connectWebSocket, 2500);
      };

      ws.onerror = () => {
        ws.close();
      };
    } catch (err) {
      setWsIndicator(false, "WebSocket non disponibile");
      state.reconnectTimer = setTimeout(connectWebSocket, 3000);
    }
  }

  function openStaticReport() {
    window.open("/api/report/html", "_blank", "noopener");
  }

  async function init() {
    // Bind sidebar navigation
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Sidebar collapse toggle (persisted in localStorage)
    const appShell = document.querySelector(".app-shell");
    const btnToggleSidebar = document.getElementById("btnToggleSidebar");
    const brandShield = document.getElementById("brandShield");
    if (appShell && btnToggleSidebar) {
      if (localStorage.getItem("talosguard_sidebar_collapsed") === "1") {
        appShell.classList.add("sidebar-collapsed");
      }
      btnToggleSidebar.addEventListener("click", () => {
        appShell.classList.add("sidebar-collapsed");
        localStorage.setItem("talosguard_sidebar_collapsed", "1");
      });
      if (brandShield) {
        const expandSidebar = () => {
          if (appShell.classList.contains("sidebar-collapsed")) {
            appShell.classList.remove("sidebar-collapsed");
            localStorage.setItem("talosguard_sidebar_collapsed", "0");
          }
        };
        brandShield.addEventListener("click", expandSidebar);
        brandShield.addEventListener("keydown", (evt) => {
          if (evt.key === "Enter" || evt.key === " ") {
            evt.preventDefault();
            expandSidebar();
          }
        });
      }
    }

    // Topbar quick actions
    const btnTopRep = document.getElementById("btnTopOpenReport");
    if (btnTopRep) btnTopRep.addEventListener("click", openStaticReport);

    // Preferences modal
    const prefsModal = document.getElementById("preferencesModal");
    const btnOpenPrefs = document.getElementById("btnOpenPrefsModal");
    const btnClosePrefs = document.getElementById("btnClosePrefsModal");
    const btnClosePrefsFoot = document.getElementById("btnClosePrefsModalFooter");
    const closePrefsModal = () => {
      if (prefsModal) prefsModal.hidden = true;
    };
    if (btnOpenPrefs && prefsModal) {
      btnOpenPrefs.addEventListener("click", () => {
        prefsModal.hidden = false;
      });
    }
    if (btnClosePrefs) btnClosePrefs.addEventListener("click", closePrefsModal);
    if (btnClosePrefsFoot) btnClosePrefsFoot.addEventListener("click", closePrefsModal);
    if (prefsModal) {
      prefsModal.addEventListener("click", (evt) => {
        if (evt.target === prefsModal) closePrefsModal();
      });
      document.addEventListener("keydown", (evt) => {
        if (evt.key === "Escape" && !prefsModal.hidden) closePrefsModal();
      });
    }

    // Load initial config to check if first-run Wizard should open automatically
    try {
      state.config = await apiFetch("/api/config");
      if (!state.config.wizard_completed) {
        switchTab("wizard");
        showToast("Primo avvio rilevato: completa il Wizard di verifica e setup.", "info", 5500);
      }
    } catch (err) {
      showToast(`Errore caricamento configurazione: ${err.message}`, "err");
    }

    connectWebSocket();
  }

  document.addEventListener("DOMContentLoaded", init);

  return {
    state,
    escapeHtml,
    showToast,
    apiFetch,
    switchTab,
    onTelemetry,
    openStaticReport,
  };
})();
