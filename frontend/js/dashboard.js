/* TalosGuard — Live Dashboard, Sparklines, Governor, Alert Feed, Whitelist & DFIR */

window.TalosDashboard = (function () {
  const MAX_POINTS = 45;
  const series = {
    cpu: Array(MAX_POINTS).fill(0),
    ram: Array(MAX_POINTS).fill(0),
    vram: Array(MAX_POINTS).fill(0),
    ollamaVram: Array(MAX_POINTS).fill(0),
    epm: Array(MAX_POINTS).fill(0),
    ollamaAnalisi: Array(MAX_POINTS).fill(0),
  };

  let activeRiskFilter = "";
  let cachedAlerts = [];
  let cachedWhitelist = [];
  let slidersInitialized = false;
  let userDraggingSlider = false;

  function pushPoint(arr, val) {
    arr.push(Number.isFinite(val) ? val : 0);
    if (arr.length > MAX_POINTS) arr.shift();
  }

  function drawSparkline(canvasId, data, strokeColor, fillColor, maxVal = 100, overlayData = null, overlayColor = "#f59e0b") {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(120, Math.floor(rect.width || 260));
    const h = Math.max(40, Math.floor(rect.height || 54));

    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const ceil = maxVal > 0 ? maxVal : Math.max(10, ...data);
    const stepX = w / Math.max(1, data.length - 1);

    // Subtle grid line at 50%
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h * 0.5);
    ctx.lineTo(w, h * 0.5);
    ctx.stroke();

    // Area path
    ctx.beginPath();
    data.forEach((v, idx) => {
      const clamped = Math.min(ceil, Math.max(0, v));
      const x = idx * stepX;
      const y = h - 4 - (clamped / ceil) * (h - 10);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });

    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.9;
    ctx.stroke();

    if (overlayData && overlayData.length > 1) {
      ctx.beginPath();
      overlayData.forEach((v, idx) => {
        const clamped = Math.min(ceil, Math.max(0, v));
        const x = idx * stepX;
        const y = h - 4 - (clamped / ceil) * (h - 10);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = overlayColor;
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    ctx.stroke();

    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
    ctx.restore();
  }

  function syncGovernorUI(gov) {
    if (!gov) return;
    const profileBadge = document.getElementById("govProfileBadge");
    if (profileBadge) profileBadge.textContent = gov.profile || "Auto-Adattivo";

    document.querySelectorAll("#govProfileButtons .prof-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.profile === gov.profile);
    });

    const th = gov.thresholds || {};
    if (!slidersInitialized || !userDraggingSlider) {
      setSliderValue("rngQuotaVram", "lblQuotaVram", th.vram_pause_percent ?? 80, "%");
      setSliderValue("rngQuotaCpu", "lblQuotaCpu", th.cpu_pause_percent ?? 85, "%");
      setSliderValue("rngQuotaRam", "lblQuotaRam", th.ram_pause_percent ?? 88, "%");
      setSliderValue("rngQuotaThreads", "lblQuotaThreads", th.max_cpu_threads ?? 4, "");
      slidersInitialized = true;
    }

    const heavyEl = document.getElementById("heavyProcHint");
    const heavyProc = gov.metrics && gov.metrics.heavy_process_detected;
    if (heavyEl) {
      if (heavyProc) {
        heavyEl.textContent = `Processo pesante attivo: ${heavyProc} (AI sospesa)`;
        heavyEl.style.color = "#fcd34d";
      } else {
        heavyEl.textContent = "Nessun processo pesante rilevato";
        heavyEl.style.color = "";
      }
    }
  }

  function setSliderValue(inputId, labelId, val, suffix) {
    const inp = document.getElementById(inputId);
    const lbl = document.getElementById(labelId);
    if (inp) inp.value = String(val);
    if (lbl) lbl.textContent = `${val}${suffix}`;
  }

  function updateOllamaAndChannels(snapshot) {
    if (snapshot.ollama) {
      const ol = snapshot.ollama;
      const badge = document.getElementById("ollamaReachBadge");
      const modelCode = document.getElementById("ollamaModelBadge");
      const vramState = document.getElementById("ollamaVramState");
      if (badge) {
        badge.className = `badge ${ol.reachable ? "badge-ok" : "badge-warn"}`;
        badge.textContent = ol.reachable ? `Online (${ol.backend || "auto"})` : "Offline (Fallback Euristico)";
      }
      if (modelCode) {
        modelCode.textContent = ol.active_model || "non configurato";
      }
      if (vramState) {
        const runningCount = (ol.running_models || []).length;
        const act = snapshot.ollama_activity || {};
        const perMin = act.inferences_per_min || 0;
        if ((act.active_inferences || 0) > 0) {
          vramState.textContent = `In inferenza ora (${act.active_inferences} attiva) · ${perMin} analisi/min`;
        } else if (runningCount > 0) {
          vramState.textContent = `Modello in VRAM (${runningCount} attivo) · ${perMin} analisi/min`;
        } else {
          vramState.textContent = `Inattivo · VRAM Ollama: 0 MB · ${perMin} analisi/min`;
        }
      }
    }
    if (!snapshot.ollama && snapshot.ollama_activity) {
      const vramState = document.getElementById("ollamaVramState");
      if (vramState) {
        const act = snapshot.ollama_activity;
        const perMin = act.inferences_per_min || 0;
        if ((act.active_inferences || 0) > 0) {
          vramState.textContent = `In inferenza ora (${act.active_inferences} attiva) · ${perMin} analisi/min`;
        } else {
          vramState.textContent = `Inattivo · VRAM Ollama: 0 MB · ${perMin} analisi/min`;
        }
      }
    }

    const ch = snapshot.channels || {};
    const sysBadge = document.getElementById("chanSysmonBadge");
    const secBadge = document.getElementById("chanSecBadge");

    if (sysBadge && ch["Microsoft-Windows-Sysmon/Operational"]) {
      const s = ch["Microsoft-Windows-Sysmon/Operational"];
      const sysOk = Boolean(s.accessible ?? s.ok);
      sysBadge.className = `badge ${sysOk ? "badge-ok" : "badge-warn"}`;
      sysBadge.textContent = sysOk ? "Sysmon: Attivo" : "Sysmon: Non attivo / UAC";
    }
    if (secBadge && ch["Security"]) {
      const sec = ch["Security"];
      const secOk = Boolean(sec.accessible ?? sec.ok);
      secBadge.className = `badge ${secOk ? "badge-ok" : "badge-neutral"}`;
      secBadge.textContent = secOk ? "Security 4663: Attivo" : "Security 4663: Richiede Privilegi";
    }
  }

  function handleTelemetrySnapshot(snapshot) {
    const gov = snapshot.governor || {};
    const m = gov.metrics || {};
    const th = gov.thresholds || {};

    const cpu = Number(m.cpu_percent || 0);
    const ram = Number(m.ram_percent || 0);
    const hasVram = m.vram_percent !== null && m.vram_percent !== undefined;
    const vram = hasVram ? Number(m.vram_percent) : 0;
    const ollamaVramMb = Number((snapshot.ollama_activity || {}).ollama_vram_mb || 0);
    const ollamaVramPct =
      hasVram && Number(m.vram_total_mb || 0) > 0
        ? Math.min(100, (ollamaVramMb / Number(m.vram_total_mb)) * 100)
        : 0;
    const epm = Number(snapshot.events_per_minute || 0);
    const ollamaAnalisi = Number((snapshot.ollama_activity || {}).inferences_per_min || 0);

    pushPoint(series.cpu, cpu);
    pushPoint(series.ram, ram);
    pushPoint(series.vram, vram);
    pushPoint(series.ollamaVram, ollamaVramPct);
    pushPoint(series.epm, epm);
    pushPoint(series.ollamaAnalisi, ollamaAnalisi);

    const elCpu = document.getElementById("valCpu");
    const subCpu = document.getElementById("subCpu");
    if (elCpu) elCpu.textContent = `${cpu.toFixed(1)}%`;
    if (subCpu) subCpu.textContent = `Soglia pausa AI: ${th.cpu_pause_percent ?? 85}%`;

    const elRam = document.getElementById("valRam");
    const subRam = document.getElementById("subRam");
    if (elRam) elRam.textContent = `${ram.toFixed(1)}%`;
    if (subRam) subRam.textContent = `${m.ram_used_gb ?? 0} / ${m.ram_total_gb ?? 0} GB (Tetto ${th.ram_pause_percent ?? 88}%)`;

    const elVram = document.getElementById("valVram");
    const subVram = document.getElementById("subVram");
    if (elVram) elVram.textContent = hasVram ? `${vram.toFixed(1)}%` : "CPU / iGPU";
    if (subVram) {
      subVram.textContent = hasVram
        ? `${Math.round(m.vram_used_mb || 0)} / ${Math.round(m.vram_total_mb || 0)} MB (GPU ${m.gpu_util_percent ?? 0}%)`
        : "Nessuna telemetria VRAM dedicata";
    }

    const elEpm = document.getElementById("valEpm");
    const subQueue = document.getElementById("subQueue");
    if (elEpm) elEpm.textContent = `${epm} /min`;
    if (subQueue) subQueue.textContent = `Coda differita SQLite: ${snapshot.pending_queue_count ?? 0} in attesa`;

    drawSparkline("chartCpu", series.cpu, "#06b6d4", "rgba(6,182,212,0.16)", 100);
    drawSparkline("chartRam", series.ram, "#3b82f6", "rgba(59,130,246,0.16)", 100);
    drawSparkline("chartVram", series.vram, "#10b981", "rgba(16,185,129,0.16)", 100, series.ollamaVram, "#f59e0b");
    const maxEpm = Math.max(20, ...series.epm, ...series.ollamaAnalisi);
    drawSparkline("chartEpm", series.epm, "#a855f7", "rgba(168,85,247,0.16)", maxEpm, series.ollamaAnalisi, "#f59e0b");

    syncGovernorUI(gov);
    updateOllamaAndChannels(snapshot);

    // Risk counters
    const counts = snapshot.alert_counts || {};
    setText("cntHigh", counts.HIGH ?? 0);
    const brandShield = document.getElementById("brandShield");
    if (brandShield) brandShield.classList.toggle("is-alert", Number(counts.HIGH || 0) > 0);
    setText("cntMedium", counts.MEDIUM ?? 0);
    setText("cntLow", counts.LOW ?? 0);
    setText("cntInfo", counts.INFO ?? 0);

    // Update feed if snapshot carries recent_alerts and no manual filter is active
    if (Array.isArray(snapshot.recent_alerts) && !activeRiskFilter) {
      cachedAlerts = snapshot.recent_alerts;
      renderAlertsFeed(cachedAlerts);
    }
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  }

  function riskBadgeClass(risk) {
    if (risk === "HIGH") return "badge-err";
    if (risk === "MEDIUM") return "badge-warn";
    if (risk === "LOW") return "badge-cyan";
    return "badge-neutral";
  }

  function formatLocalTime(isoStr) {
    if (!isoStr) return "";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString("it-IT", { dateStyle: "short", timeStyle: "medium" });
  }

  function renderAlertsFeed(alerts) {
    const container = document.getElementById("alertsFeedContainer");
    if (!container) return;

    const activeAlerts = alerts.filter((a) => !a.whitelisted);
    const filtered = activeRiskFilter
      ? activeAlerts.filter((a) => String(a.risk_level || "").toUpperCase() === activeRiskFilter)
      : activeAlerts;

    if (!filtered.length) {
      container.innerHTML = `<div class="empty-box">Nessun alert ${activeRiskFilter ? `di livello ${TalosApp.escapeHtml(activeRiskFilter)}` : "registrato"}.</div>`;
      return;
    }

    const html = filtered
      .map((a) => {
        const esc = TalosApp.escapeHtml;
        const risk = String(a.risk_level || "INFO").toUpperCase();
        const pid = Number(a.process_id || 0);
        const procName = esc(a.process_name || a.process_image || "Processo Sconosciuto");
        const simBadge = a.is_simulated ? `<span class="badge badge-cyan">SIMULATO</span>` : "";
        const wlBadge = a.whitelisted ? `<span class="badge badge-ok">IN WHITELIST</span>` : "";
        const net = a.destination_ip ? `${esc(a.destination_ip)}:${Number(a.destination_port || 0)}` : "";

        return `
        <article class="feed-card risk-${esc(risk)}">
          <div class="feed-top">
            <div class="feed-title-group">
              <span class="badge ${riskBadgeClass(risk)}">${esc(risk)}</span>
              <strong>${procName}</strong>
              <code>PID ${pid}</code>
              ${simBadge}
              ${wlBadge}
            </div>
            <div class="feed-title-group">
              <span class="hint-inline">Confidenza ${Number(a.confidence || 0)}% (${esc(a.ai_model || "heuristic")})</span>
              <span class="hint-inline">${esc(formatLocalTime(a.created_at))}</span>
            </div>
          </div>

          <div class="feed-summary">${esc(a.summary_it || "Nessuna sintesi disponibile.")}</div>

          <div class="feed-meta-grid">
            ${a.technical_reason ? `<span class="mk">Motivo AI:</span><div style="color:#cbd5e1;">${esc(a.technical_reason)}</div>` : ""}
            <span class="mk">Regola / Canale:</span>
            <div><code>${esc(a.trigger_rule)}</code> &bull; <span class="hint-inline">${esc(a.channel)} (EventID ${Number(a.event_id || 0)})</span></div>
            <span class="mk">Eseguibile:</span>
            <div><code>${esc(a.process_image || "-")}</code></div>
            ${a.command_line ? `<span class="mk">Command Line:</span><div><code>${esc(a.command_line)}</code></div>` : ""}
            ${a.target_object ? `<span class="mk">Target / File:</span><div><code>${esc(a.target_object)}</code></div>` : ""}
            ${net ? `<span class="mk"> Connessione:</span><div><code>${net}</code></div>` : ""}
            ${a.recommended_action ? `<span class="mk">Azione Consigliata:</span><div style="color:#fcd34d;">${esc(a.recommended_action)}</div>` : ""}
          </div>

          <div class="feed-actions">
            <button class="btn btn-success btn-sm" data-act="whitelist" data-id="${Number(a.id)}" ${a.whitelisted ? "disabled" : ""}>
              ${a.whitelisted ? "Gia in Whitelist" : "Segna come Sicuro (Whitelist)"}
            </button>
            ${
              pid > 4 && !a.is_simulated
                ? `<button class="btn btn-danger btn-sm" data-act="kill" data-pid="${pid}" data-name="${procName}">Termina Processo (PID ${pid})</button>`
                : ""
            }
          </div>
        </article>`;
      })
      .join("");

    container.innerHTML = html;

    container.querySelectorAll("button[data-act='whitelist']").forEach((btn) => {
      btn.addEventListener("click", () => whitelistAlert(Number(btn.dataset.id)));
    });
    container.querySelectorAll("button[data-act='kill']").forEach((btn) => {
      btn.addEventListener("click", () => killProcess(Number(btn.dataset.pid), btn.dataset.name));
    });
  }

  async function loadAlertsFromApi() {
    try {
      const q = activeRiskFilter ? `?limit=80&risk_level=${encodeURIComponent(activeRiskFilter)}` : "?limit=50";
      const data = await TalosApp.apiFetch(`/api/alerts${q}`);
      cachedAlerts = data.alerts || [];
      renderAlertsFeed(cachedAlerts);
    } catch (err) {
      TalosApp.showToast(`Errore caricamento alert: ${err.message}`, "err");
    }
  }

  async function whitelistAlert(alertId) {
    try {
      const res = await TalosApp.apiFetch(`/api/alerts/${alertId}/whitelist`, { method: "POST" });
      TalosApp.showToast(`Aggiunto in whitelist: ${res.whitelisted_entry}`, "ok");
      await loadAlertsFromApi();
      await loadWhitelist();
    } catch (err) {
      TalosApp.showToast(`Errore whitelist: ${err.message}`, "err");
    }
  }

  async function killProcess(pid, procName) {
    if (!window.confirm(`Terminare immediatamente il processo ${procName} (PID ${pid})?`)) return;
    try {
      const res = await TalosApp.apiFetch("/api/process/kill", {
        method: "POST",
        body: { pid },
      });
      if (res.ok) {
        TalosApp.showToast(res.message || `Processo PID ${pid} terminato.`, "ok");
      } else {
        TalosApp.showToast(res.error || "Impossibile terminare il processo.", "warn");
      }
    } catch (err) {
      TalosApp.showToast(`Errore terminazione PID ${pid}: ${err.message}`, "err");
    }
  }

  async function triggerSimulation(scenario) {
    const btnInfo = document.getElementById("btnSimInfostealer");
    const btnBeac = document.getElementById("btnSimBeaconing");
    try {
      if (btnInfo) btnInfo.disabled = true;
      if (btnBeac) btnBeac.disabled = true;
      TalosApp.showToast(`Simulazione "${scenario}" inviata all'Analista AI...`, "info");
      const res = await TalosApp.apiFetch("/api/simulate", {
        method: "POST",
        body: { scenario },
      });
      const r = res.result || {};
      if (r.error) {
        TalosApp.showToast(r.error, "warn");
        return;
      }
      TalosApp.showToast(
        `Alert simulato generato: [${r.risk_level || "HIGH"}] ${r.process_name || scenario}`,
        "warn"
      );
      await loadAlertsFromApi();
    } catch (err) {
      TalosApp.showToast(`Errore simulazione: ${err.message}`, "err");
    } finally {
      if (btnInfo) btnInfo.disabled = false;
      if (btnBeac) btnBeac.disabled = false;
    }
  }

  async function clearAllAlerts() {
    if (!window.confirm("Azzerare tutti gli alert dal database SQLite, alerts_log.md e alerts_report.html?")) {
      return;
    }
    try {
      const res = await TalosApp.apiFetch("/api/alerts", { method: "DELETE" });
      TalosApp.showToast(`Storico azzerato (${res.deleted || 0} alert rimossi).`, "ok");
      cachedAlerts = [];
      renderAlertsFeed([]);
    } catch (err) {
      TalosApp.showToast(`Errore azzeramento alert: ${err.message}`, "err");
    }
  }

  // ------------------------------------------------------------------
  // Whitelist Tab Management
  // ------------------------------------------------------------------
  async function loadWhitelist() {
    try {
      const data = await TalosApp.apiFetch("/api/whitelist");
      cachedWhitelist = data.entries || [];
      const badge = document.getElementById("navWhitelistCount");
      if (badge) badge.textContent = String(cachedWhitelist.length);
      renderWhitelist();
    } catch (err) {
      TalosApp.showToast(`Errore lettura whitelist: ${err.message}`, "err");
    }
  }

  function renderWhitelist() {
    const container = document.getElementById("whitelistContainer");
    const filterInp = document.getElementById("inpFilterWhitelist");
    const lbl = document.getElementById("wlTotalLabel");
    if (!container) return;

    const q = ((filterInp && filterInp.value) || "").trim().toLowerCase();
    const items = q ? cachedWhitelist.filter((e) => e.toLowerCase().includes(q)) : cachedWhitelist;

    if (lbl) lbl.textContent = `${items.length} / ${cachedWhitelist.length} regole attive`;

    if (!items.length) {
      container.innerHTML = `<div class="empty-box">Nessuna regola trovata per il filtro corrente.</div>`;
      return;
    }

    container.innerHTML = items
      .map(
        (entry) => `
      <div class="wl-item">
        <code>${TalosApp.escapeHtml(entry)}</code>
        <button class="btn btn-danger btn-sm" data-wl-remove="${TalosApp.escapeHtml(entry)}">Rimuovi</button>
      </div>`
      )
      .join("");

    container.querySelectorAll("button[data-wl-remove]").forEach((btn) => {
      btn.addEventListener("click", () => removeWhitelistEntry(btn.getAttribute("data-wl-remove")));
    });
  }

  async function removeWhitelistEntry(entry) {
    try {
      const res = await TalosApp.apiFetch("/api/whitelist", {
        method: "DELETE",
        body: { entry },
      });
      cachedWhitelist = res.entries || [];
      const badge = document.getElementById("navWhitelistCount");
      if (badge) badge.textContent = String(cachedWhitelist.length);
      renderWhitelist();
      TalosApp.showToast(`Regola rimossa: ${entry}`, "ok");
    } catch (err) {
      TalosApp.showToast(`Errore rimozione whitelist: ${err.message}`, "err");
    }
  }

  // ------------------------------------------------------------------
  // DFIR Tab Management
  // ------------------------------------------------------------------
  async function loadDfirStatus() {
    try {
      const st = await TalosApp.apiFetch("/api/dfir/status");
      const badge = document.getElementById("dfirAvailBadge");
      const dirCode = document.getElementById("dfirDirCode");
      const pathInp = document.getElementById("inpDfirPath");
      const argsInp = document.getElementById("inpDfirArgs");

      if (badge) {
        badge.className = `badge ${st.available ? "badge-ok" : "badge-warn"}`;
        badge.textContent = st.available ? "Velociraptor Rilevato" : "Binario Non Trovato";
      }
      if (dirCode) dirCode.textContent = st.dfir_dir || "tools/dfir";
      if (pathInp) pathInp.value = st.executable_path || "";
      if (argsInp) argsInp.value = (st.args || ["gui"]).join(" ");
    } catch (err) {
      TalosApp.showToast(`Errore stato DFIR: ${err.message}`, "err");
    }
  }

  async function saveDfirConfig() {
    const pathInp = document.getElementById("inpDfirPath");
    const argsInp = document.getElementById("inpDfirArgs");
    const velociraptor_path = (pathInp ? pathInp.value : "").trim();
    const rawArgs = (argsInp ? argsInp.value : "gui").trim();
    const args = rawArgs ? rawArgs.split(/\s+/) : ["gui"];

    try {
      await TalosApp.apiFetch("/api/dfir/config", {
        method: "PATCH",
        body: { velociraptor_path, args },
      });
      TalosApp.showToast("Configurazione DFIR salvata e percorso sincronizzato in whitelist.", "ok");
      await loadDfirStatus();
      await loadWhitelist();
    } catch (err) {
      TalosApp.showToast(`Errore salvataggio DFIR: ${err.message}`, "err");
    }
  }

  async function launchVelociraptor() {
    try {
      const res = await TalosApp.apiFetch("/api/dfir/launch", { method: "POST" });
      if (res.ok) {
        TalosApp.showToast(`${res.message} (PID ${res.pid})`, "ok");
      } else {
        TalosApp.showToast(res.error || "Velociraptor non trovato.", "warn", 6000);
      }
    } catch (err) {
      TalosApp.showToast(`Errore avvio DFIR: ${err.message}`, "err");
    }
  }

  function bindEvents() {
    // Governor profiles
    document.querySelectorAll("#govProfileButtons .prof-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const profile = btn.dataset.profile;
          const res = await TalosApp.apiFetch("/api/governor/profile", {
            method: "POST",
            body: { profile },
          });
          slidersInitialized = false;
          TalosApp.showToast(`Profilo Governatore impostato su "${profile}".`, "ok");
          if (res.governor) {
            setSliderValue("rngQuotaVram", "lblQuotaVram", res.governor.vram_pause_percent, "%");
            setSliderValue("rngQuotaCpu", "lblQuotaCpu", res.governor.cpu_pause_percent, "%");
            setSliderValue("rngQuotaRam", "lblQuotaRam", res.governor.ram_pause_percent, "%");
          }
        } catch (err) {
          TalosApp.showToast(`Errore cambio profilo: ${err.message}`, "err");
        }
      });
    });

    // Sliders live preview
    const sliderPairs = [
      ["rngQuotaVram", "lblQuotaVram", "%"],
      ["rngQuotaCpu", "lblQuotaCpu", "%"],
      ["rngQuotaRam", "lblQuotaRam", "%"],
      ["rngQuotaThreads", "lblQuotaThreads", ""],
    ];
    sliderPairs.forEach(([inpId, lblId, suffix]) => {
      const inp = document.getElementById(inpId);
      if (!inp) return;
      inp.addEventListener("pointerdown", () => {
        userDraggingSlider = true;
      });
      inp.addEventListener("pointerup", () => {
        userDraggingSlider = false;
      });
      inp.addEventListener("input", () => {
        const lbl = document.getElementById(lblId);
        if (lbl) lbl.textContent = `${inp.value}${suffix}`;
      });
    });

    const btnSaveQuotas = document.getElementById("btnSaveQuotas");
    if (btnSaveQuotas) {
      btnSaveQuotas.addEventListener("click", async () => {
        try {
          await TalosApp.apiFetch("/api/governor/quotas", {
            method: "PATCH",
            body: {
              vram_pause_percent: Number(document.getElementById("rngQuotaVram").value),
              cpu_pause_percent: Number(document.getElementById("rngQuotaCpu").value),
              ram_pause_percent: Number(document.getElementById("rngQuotaRam").value),
              max_cpu_threads: Number(document.getElementById("rngQuotaThreads").value),
            },
          });
          userDraggingSlider = false;
          TalosApp.showToast("Quote personalizzate del Governatore salvate.", "ok");
        } catch (err) {
          TalosApp.showToast(`Errore salvataggio quote: ${err.message}`, "err");
        }
      });
    }

    // Simulator & report buttons
    const bSim1 = document.getElementById("btnSimInfostealer");
    if (bSim1) bSim1.addEventListener("click", () => triggerSimulation("infostealer"));

    const bSim2 = document.getElementById("btnSimBeaconing");
    if (bSim2) bSim2.addEventListener("click", () => triggerSimulation("beaconing"));

    const bRep1 = document.getElementById("btnOpenReportDash");
    if (bRep1) bRep1.addEventListener("click", TalosApp.openStaticReport);

    const bRep2 = document.getElementById("btnOpenReportDfir");
    if (bRep2) bRep2.addEventListener("click", TalosApp.openStaticReport);

    const bClr1 = document.getElementById("btnClearAlertsDash");
    if (bClr1) bClr1.addEventListener("click", clearAllAlerts);

    const bClr2 = document.getElementById("btnClearAlertsDfir");
    if (bClr2) bClr2.addEventListener("click", clearAllAlerts);

    // Alert risk filter chips
    document.querySelectorAll("#alertFilterBar .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll("#alertFilterBar .chip").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        activeRiskFilter = chip.dataset.risk || "";
        loadAlertsFromApi();
      });
    });

    // Whitelist events
    const formWl = document.getElementById("formAddWhitelist");
    if (formWl) {
      formWl.addEventListener("submit", async (evt) => {
        evt.preventDefault();
        const inp = document.getElementById("inpWhitelistEntry");
        const entry = (inp ? inp.value : "").trim();
        if (!entry) return;
        try {
          const res = await TalosApp.apiFetch("/api/whitelist", {
            method: "POST",
            body: { entry },
          });
          cachedWhitelist = res.entries || [];
          if (inp) inp.value = "";
          const badge = document.getElementById("navWhitelistCount");
          if (badge) badge.textContent = String(cachedWhitelist.length);
          renderWhitelist();
          TalosApp.showToast(`Voce aggiunta in whitelist: ${entry}`, "ok");
        } catch (err) {
          TalosApp.showToast(`Errore aggiunta whitelist: ${err.message}`, "err");
        }
      });
    }

    const inpFilterWl = document.getElementById("inpFilterWhitelist");
    if (inpFilterWl) inpFilterWl.addEventListener("input", renderWhitelist);

    const btnReloadWl = document.getElementById("btnReloadWhitelist");
    if (btnReloadWl) btnReloadWl.addEventListener("click", loadWhitelist);

    // DFIR events
    const btnSaveDfir = document.getElementById("btnSaveDfir");
    if (btnSaveDfir) btnSaveDfir.addEventListener("click", saveDfirConfig);

    const btnLaunchDfir = document.getElementById("btnLaunchDfir");
    if (btnLaunchDfir) btnLaunchDfir.addEventListener("click", launchVelociraptor);

    // Desktop Tray Preferences
    initDesktopPreferences();

    // Multi-machine history
    const btnRefM = document.getElementById("btnRefreshMachines");
    if (btnRefM) btnRefM.addEventListener("click", loadMachinesHistory);
    const selM = document.getElementById("selMachineHistory");
    if (selM) selM.addEventListener("change", () => loadMachineAlerts(selM.value));
    const btnRepM = document.getElementById("btnOpenMachineReport");
    if (btnRepM) {
      btnRepM.addEventListener("click", () => {
        const m = selM ? selM.value : "";
        if (m) window.open(`/api/machines/${encodeURIComponent(m)}/report/html`, "_blank", "noopener");
      });
    }
  }

  async function loadMachinesHistory() {
    const sel = document.getElementById("selMachineHistory");
    if (!sel) return;
    try {
      const data = await TalosApp.apiFetch("/api/machines");
      const list = data.machines || [];
      if (!list.length) {
        sel.innerHTML = `<option value="">Nessuna sessione registrata</option>`;
        return;
      }
      sel.innerHTML = list
        .map(
          (m) =>
            `<option value="${TalosApp.escapeHtml(m.machine_id)}" ${m.is_current ? "selected" : ""}>${TalosApp.escapeHtml(m.machine_id)}${m.is_current ? " (PC attuale)" : ""}</option>`
        )
        .join("");
      await loadMachineAlerts(sel.value);
    } catch (err) {
      TalosApp.showToast(`Errore caricamento macchine: ${err.message}`, "err");
    }
  }

  async function loadMachineAlerts(machineId) {
    const box = document.getElementById("machineHistoryAlerts");
    if (!box || !machineId) return;
    try {
      const data = await TalosApp.apiFetch(`/api/machines/${encodeURIComponent(machineId)}/alerts?limit=25`);
      const alerts = data.alerts || [];
      if (!alerts.length) {
        box.innerHTML = `<div class="empty-box">Nessun alert salvato per ${TalosApp.escapeHtml(machineId)}.</div>`;
        return;
      }
      box.innerHTML = alerts
        .map(
          (a) => `
        <div class="feed-card risk-${TalosApp.escapeHtml(a.risk_level)}">
          <div class="feed-top">
            <div class="feed-title-group">
              <span class="badge ${riskBadgeClass(a.risk_level)}">${TalosApp.escapeHtml(a.risk_level)}</span>
              <strong>${TalosApp.escapeHtml(a.process_name || "-")}</strong>
              <code>${TalosApp.escapeHtml(a.trigger_rule || "")}</code>
            </div>
            <span class="hint-inline">${TalosApp.escapeHtml(formatLocalTime(a.created_at))}</span>
          </div>
          <div class="feed-summary">${TalosApp.escapeHtml(a.summary_it || "")}</div>
          ${a.technical_reason ? `<div class="hint-inline" style="margin-bottom:8px;color:#cbd5e1;"><strong>Motivo AI:</strong> ${TalosApp.escapeHtml(a.technical_reason)}</div>` : ""}
        </div>`
        )
        .join("");
    } catch (err) {
      box.innerHTML = `<div class="empty-box">Errore: ${TalosApp.escapeHtml(err.message)}</div>`;
    }
  }

  async function initDesktopPreferences() {
    const chkMin = document.getElementById("chkMinimizeToTray");
    const chkClose = document.getElementById("chkCloseToTray");
    if (!chkMin || !chkClose) return;

    try {
      const cfg = (TalosApp.state && TalosApp.state.config) || (await TalosApp.apiFetch("/api/config"));
      const d = (cfg && cfg.desktop) || {};
      chkMin.checked = d.minimize_to_tray !== false;
      chkClose.checked = d.close_to_tray !== false;
    } catch (err) {
      // Keep defaults checked if config hasn't loaded yet
    }

    async function saveDesktopPrefs() {
      try {
        const res = await TalosApp.apiFetch("/api/config", {
          method: "PATCH",
          body: {
            desktop: {
              minimize_to_tray: Boolean(chkMin.checked),
              close_to_tray: Boolean(chkClose.checked),
            },
          },
        });
        if (TalosApp.state) TalosApp.state.config = res;
        TalosApp.showToast("Preferenze area di notifica aggiornate.", "ok");
      } catch (err) {
        TalosApp.showToast(`Errore salvataggio preferenze: ${err.message}`, "err");
      }
    }

    chkMin.addEventListener("change", saveDesktopPrefs);
    chkClose.addEventListener("change", saveDesktopPrefs);

    const chkAutoStart = document.getElementById("chkAutoStartWindows");
    if (chkAutoStart) {
      try {
        const autoRes = await TalosApp.apiFetch("/api/autostart");
        chkAutoStart.checked = Boolean(autoRes && autoRes.enabled);
      } catch (err) {
        chkAutoStart.checked = false;
      }

      chkAutoStart.addEventListener("change", async () => {
        const desired = Boolean(chkAutoStart.checked);
        try {
          const res = await TalosApp.apiFetch("/api/autostart", {
            method: "POST",
            body: { enabled: desired },
          });
          if (!res.ok) {
            chkAutoStart.checked = Boolean(res.enabled);
            TalosApp.showToast(res.error || "Impossibile aggiornare avvio automatico.", "err");
            return;
          }
          chkAutoStart.checked = Boolean(res.enabled);
          TalosApp.showToast(
            res.enabled
              ? "Avvio automatico con Windows attivato."
              : "Avvio automatico con Windows disattivato.",
            "ok"
          );
        } catch (err) {
          chkAutoStart.checked = !desired;
          TalosApp.showToast(`Errore avvio automatico: ${err.message}`, "err");
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    TalosApp.onTelemetry(handleTelemetrySnapshot);
    loadAlertsFromApi();
    loadWhitelist();
  });

  return {
    triggerSimulation,
    loadWhitelist,
    loadDfirStatus,
    loadAlertsFromApi,
    loadMachinesHistory,
  };
})();
