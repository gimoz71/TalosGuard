/* TalosGuard — 4-Step Guided Setup, Diagnostics & Self-Test Wizard */

window.TalosWizard = (function () {
  let currentStep = 1;
  let hwProfile = null;
  let ollamaStatus = null;

  function goToStep(stepNum) {
    currentStep = Number(stepNum);
    document.querySelectorAll("#wizardStepPills .step-pill").forEach((pill) => {
      pill.classList.toggle("active", Number(pill.dataset.wstep) === currentStep);
    });
    document.querySelectorAll(".wizard-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `wstep-${currentStep}`);
    });
    refreshCurrentStep();
  }

  function refreshCurrentStep() {
    if (currentStep === 1) loadHardwareStep(false);
    else if (currentStep === 2) loadOllamaStep();
    else if (currentStep === 3) loadSysmonStep();
    else if (currentStep === 4) loadBrowsersStep();
  }

  // ------------------------------------------------------------------
  // STEP 1: Hardware & Gatekeeper
  // ------------------------------------------------------------------
  async function loadHardwareStep(forceRefresh = false) {
    const grid = document.getElementById("hwSummaryGrid");
    const checksBox = document.getElementById("hwChecksList");
    const warnBox = document.getElementById("hwWarningsBox");
    if (!grid) return;

    try {
      hwProfile = await TalosApp.apiFetch(`/api/hardware${forceRefresh ? "?refresh=true" : ""}`);
      const esc = TalosApp.escapeHtml;
      const os = hwProfile.os || {};
      const cpu = hwProfile.cpu || {};
      const ram = hwProfile.ram || {};
      const st = hwProfile.storage || {};
      const gpu = (hwProfile.gpu && hwProfile.gpu.primary_gpu) || null;
      const backends = (hwProfile.gpu && hwProfile.gpu.backends) || {};
      const tier = hwProfile.tier || {};
      const req = hwProfile.requirements || {};

      grid.innerHTML = `
        <div class="info-tile">
          <div class="tk">Sistema Operativo</div>
          <div class="tv">${esc(os.product_name || "Windows")} (${esc(os.display_version || "")})</div>
          <div class="tsub">Build ${Number(os.build || 0)} &bull; ${esc(os.architecture || "")} &bull; Admin: ${os.is_admin ? "Si" : "No (UAC on-demand)"}</div>
        </div>
        <div class="info-tile">
          <div class="tk">Processore (CPU)</div>
          <div class="tv">${esc(cpu.model || "CPU x64")}</div>
          <div class="tsub">${Number(cpu.physical_cores || 0)} Core fisici / ${Number(cpu.logical_cores || 0)} Thread &bull; AVX2: <strong>${cpu.avx2 ? "Supportato" : "Assente"}</strong></div>
        </div>
        <div class="info-tile">
          <div class="tk">Memoria &amp; Storage</div>
          <div class="tv">${Number(ram.total_gb || 0)} GB RAM (${Number(ram.available_gb || 0)} GB liberi)</div>
          <div class="tsub">Install (${esc(st.install_drive || "")}): ${Number(st.install_free_gb || 0)} GB liberi &bull; Modelli (${esc(st.ollama_drive || "")}): ${Number(st.ollama_free_gb || 0)} GB</div>
        </div>
        <div class="info-tile">
          <div class="tk">Acceleratore GPU</div>
          <div class="tv">${gpu ? esc(gpu.name) : "Nessuna GPU Dedicata"}</div>
          <div class="tsub">${gpu ? `${Number(gpu.vram_gb || 0)} GB VRAM` : "Modalita CPU"} &bull; CUDA: ${backends.cuda ? "Si" : "No"} &bull; Vulkan: ${backends.vulkan ? "Si" : "No"}</div>
        </div>
        <div class="info-tile" style="border-color: rgba(6,182,212,0.5);">
          <div class="tk">Profilo &amp; Tier Assegnato</div>
          <div class="tv" style="color:#67e8f9;">${esc(tier.label || tier.id || "Tier Standard")}</div>
          <div class="tsub">Modello consigliato: <code>${esc(tier.recommended_model || "qwen3:4b")}</code> &bull; Contesto: ${Number(tier.num_ctx || 4096)}</div>
        </div>
        <div class="info-tile">
          <div class="tk">Esito Gatekeeper</div>
          <div class="tv" style="color:${req.passed ? "#6ee7b7" : "#fca5a5"};">${req.passed ? "IDONEO (PASS)" : "REQUISITI INSUFFICIENTI"}</div>
          <div class="tsub">keep_alive: <code>"0"</code> (0 MB VRAM a riposo)</div>
        </div>
      `;

      if (checksBox) {
        checksBox.innerHTML = (req.checks || [])
          .map(
            (c) => `
          <div class="check-row ${c.passed ? "pass" : "fail"}">
            <div>
              <strong>${esc(c.label)}</strong>
              <div class="hint-inline">Rilevato: ${esc(c.actual)}</div>
            </div>
            <span class="badge ${c.passed ? "badge-ok" : "badge-err"}">${c.passed ? "PASS" : "FAIL"}</span>
          </div>`
          )
          .join("");
      }

      if (warnBox) {
        const warnings = [...(req.blocking_reasons || []), ...(req.warnings || [])];
        warnBox.innerHTML = warnings.length
          ? warnings.map((w) => `<div class="warn-banner" style="margin-top:8px;">${esc(w)}</div>`).join("")
          : "";
      }
    } catch (err) {
      grid.innerHTML = `<div class="empty-box">Errore profilazione hardware: ${TalosApp.escapeHtml(err.message)}</div>`;
    }
  }

  // ------------------------------------------------------------------
  // STEP 2: Local AI Engine (Ollama)
  // ------------------------------------------------------------------
  async function loadOllamaStep() {
    const infoBox = document.getElementById("ollamaWizardInfo");
    const btnInstall = document.getElementById("btnInstallOllama");
    const modelInput = document.getElementById("selOllamaModel");
    const datalist = document.getElementById("ollamaModelsDatalist");
    if (!infoBox) return;

    try {
      if (!hwProfile) {
        hwProfile = await TalosApp.apiFetch("/api/hardware");
      }
      ollamaStatus = await TalosApp.apiFetch("/api/ollama/status");
      const esc = TalosApp.escapeHtml;
      const tier = (hwProfile && hwProfile.tier) || {};
      const recModel = tier.recommended_model || "qwen3:4b";

      if (btnInstall) {
        btnInstall.hidden = Boolean(ollamaStatus.installed);
      }

      if (modelInput && !modelInput.value) {
        modelInput.value = ollamaStatus.active_model || recModel;
      }

      if (datalist) {
        const candidates = new Set([
          recModel,
          ...(tier.alternative_models || []),
          ...(ollamaStatus.models || []),
        ]);
        datalist.innerHTML = Array.from(candidates)
          .filter(Boolean)
          .map((m) => `<option value="${esc(m)}"></option>`)
          .join("");
      }

      const installedModelsStr =
        ollamaStatus.models && ollamaStatus.models.length
          ? ollamaStatus.models.map((m) => `<code>${esc(m)}</code>`).join(" ")
          : "<span class='hint-inline'>Nessun modello scaricato</span>";

      infoBox.innerHTML = `
        <div class="info-tile">
          <div class="tk">Servizio Locale Ollama</div>
          <div class="tv" style="color:${ollamaStatus.reachable ? "#6ee7b7" : "#fcd34d"};">
            ${ollamaStatus.reachable ? `Attivo (v${esc(ollamaStatus.version || "?")})` : ollamaStatus.installed ? "Installato ma non avviato" : "Non Installato"}
          </div>
          <div class="tsub">Endpoint: <code>${esc(ollamaStatus.host)}</code></div>
        </div>
        <div class="info-tile">
          <div class="tk">Backend &amp; Self-Test</div>
          <div class="tv">Backend: <code>${esc(ollamaStatus.backend || "auto")}</code></div>
          <div class="tsub">Self-Test: <strong>${ollamaStatus.self_test_passed ? "Superato" : "Da eseguire"}</strong> &bull; keep_alive: <code>"0"</code></div>
        </div>
        <div class="info-tile">
          <div class="tk">Modelli Locali Disponibili</div>
          <div class="tv" style="font-size:0.86rem;font-weight:500;margin-top:6px;">${installedModelsStr}</div>
        </div>
      `;
    } catch (err) {
      infoBox.innerHTML = `<div class="empty-box">Errore controllo Ollama: ${TalosApp.escapeHtml(err.message)}</div>`;
    }
  }

  async function installOllamaOneClick() {
    const btn = document.getElementById("btnInstallOllama");
    try {
      if (btn) btn.disabled = true;
      TalosApp.showToast("Download/avvio di OllamaSetup.exe in corso...", "info");
      const res = await TalosApp.apiFetch("/api/ollama/install", { method: "POST" });
      TalosApp.showToast(res.message || "Installer Ollama avviato.", "ok", 6500);
    } catch (err) {
      TalosApp.showToast(`Errore installer Ollama: ${err.message}`, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function pullSelectedModel() {
    const modelInput = document.getElementById("selOllamaModel");
    const model = (modelInput ? modelInput.value : "").trim();
    if (!model) {
      TalosApp.showToast("Inserisci il nome del modello (es. qwen3:8b).", "warn");
      return;
    }

    const wrap = document.getElementById("pullProgressWrap");
    const statusTxt = document.getElementById("pullStatusText");
    const pctTxt = document.getElementById("pullPercentText");
    const fill = document.getElementById("pullProgressFill");
    const btnPull = document.getElementById("btnPullModel");

    if (wrap) wrap.hidden = false;
    if (btnPull) btnPull.disabled = true;
    if (statusTxt) statusTxt.textContent = `Connessione a Ollama per pull di ${model}...`;
    if (pctTxt) pctTxt.textContent = "0%";
    if (fill) fill.style.width = "0%";

    try {
      const resp = await fetch("/api/ollama/pull", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model }),
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split("\n\n");
        buffer = parts.pop() || "";

        for (const block of parts) {
          const line = block.trim();
          if (!line.startsWith("data:")) continue;
          const jsonStr = line.slice(5).trim();
          if (!jsonStr) continue;
          const evt = JSON.parse(jsonStr);
          if (evt.error) {
            throw new Error(evt.error);
          }
          if (statusTxt) statusTxt.textContent = evt.status || "Download in corso...";
          if (evt.percent !== null && evt.percent !== undefined) {
            if (pctTxt) pctTxt.textContent = `${evt.percent}%`;
            if (fill) fill.style.width = `${evt.percent}%`;
          }
          if (evt.done) {
            if (pctTxt) pctTxt.textContent = "100%";
            if (fill) fill.style.width = "100%";
          }
        }
      }

      TalosApp.showToast(`Modello ${model} pronto. Esegui ora il Self-Test.`, "ok");
      await loadOllamaStep();
    } catch (err) {
      if (statusTxt) statusTxt.textContent = `Errore: ${err.message}`;
      TalosApp.showToast(`Errore download modello: ${err.message}`, "err");
    } finally {
      if (btnPull) btnPull.disabled = false;
    }
  }

  async function runOllamaSelfTest() {
    const modelInput = document.getElementById("selOllamaModel");
    const model = (modelInput ? modelInput.value : "").trim() || null;
    const outBox = document.getElementById("selfTestOutput");
    const btn = document.getElementById("btnRunSelfTest");

    if (outBox) {
      outBox.hidden = false;
      outBox.innerHTML = "Esecuzione micro-inferenza di test (verifica CUDA &rarr; Vulkan &rarr; CPU e rilascio VRAM)...";
    }
    if (btn) btn.disabled = true;

    try {
      const res = await TalosApp.apiFetch("/api/ollama/selftest", {
        method: "POST",
        body: { model },
      });
      const esc = TalosApp.escapeHtml;
      const attemptsHtml = (res.attempts || [])
        .map(
          (a) =>
            `<div>&bull; Backend <code>${esc(a.backend)}</code>: ${
              a.ok
                ? `<strong style="color:#6ee7b7;">OK (${Number(a.elapsed_ms || 0)} ms)</strong>`
                : `<span style="color:#fca5a5;">FALLITO (${esc(a.error || "errore")})</span>`
            }</div>`
        )
        .join("");

      if (res.ok) {
        outBox.innerHTML = `
          <div style="color:#6ee7b7;font-weight:700;margin-bottom:6px;">
            Self-Test Superato! Backend attivo: <code>${esc(res.selected_backend)}</code> (${esc(res.model)})
          </div>
          ${attemptsHtml}
        `;
        TalosApp.showToast(`Self-Test AI superato su backend "${res.selected_backend}".`, "ok");
      } else {
        outBox.innerHTML = `
          <div style="color:#fca5a5;font-weight:700;margin-bottom:6px;">
            Self-Test Fallito: ${esc(res.error || "Verifica che il modello sia stato scaricato.")}
          </div>
          ${attemptsHtml}
        `;
        TalosApp.showToast(`Self-Test non riuscito: ${res.error}`, "warn");
      }
      await loadOllamaStep();
    } catch (err) {
      if (outBox) outBox.innerHTML = `<span style="color:#fca5a5;">Errore Self-Test: ${TalosApp.escapeHtml(err.message)}</span>`;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ------------------------------------------------------------------
  // STEP 3: Microsoft Sysmon Sensor
  // ------------------------------------------------------------------
  async function loadSysmonStep() {
    const statusBox = document.getElementById("sysmonStatusBox");
    const actionsBox = document.getElementById("sysmonActionsBox");
    if (!statusBox || !actionsBox) return;

    try {
      const st = await TalosApp.apiFetch("/api/sysmon/status");
      const esc = TalosApp.escapeHtml;

      statusBox.innerHTML = `
        <div class="info-tile">
          <div class="tk">Stato Servizio Sysmon</div>
          <div class="tv" style="color:${st.running ? "#6ee7b7" : st.installed ? "#fcd34d" : "#fca5a5"};">
            ${st.installed ? `${esc(st.service_name)} (${st.running ? "In Esecuzione" : esc(st.state)})` : "Non Installato"}
          </div>
          <div class="tsub">Binario: <code>${esc(st.binary_path || "Assente nel sistema")}</code></div>
        </div>
        <div class="info-tile">
          <div class="tk">Modalita Configurata TalosGuard</div>
          <div class="tv"><code>${esc(st.configured_mode || "unconfigured")}</code></div>
          <div class="tsub">Profilo XML: <code>talosguard_anti_infostealer.xml</code></div>
        </div>
      `;

      if (!st.installed) {
        actionsBox.innerHTML = `
          <div class="choice-card">
            <div>
              <h3>Installa Microsoft Sysmon (1-Click via UAC)</h3>
              <p>Sysmon non risulta presente su questo PC. TalosGuard scarichera automaticamente il binario ufficiale Microsoft Sysinternals in <code>tools/sysmon/</code> e lo installera con il profilo XML anti-infostealer a basso rumore (<code>-accepteula -i</code>).</p>
            </div>
            <button class="btn btn-accent" id="btnSysmonInstall">Scarica &amp; Installa Sysmon (UAC)</button>
          </div>
        `;
        document.getElementById("btnSysmonInstall").addEventListener("click", () => runSysmonAction("install"));
      } else {
        actionsBox.innerHTML = `
          <div class="choice-card">
            <div>
              <h3>Opzione A — Aggiorna Regole con Profilo TalosGuard (<code>-c</code>)</h3>
              <p>Sysmon e gia installato (<code>${esc(st.service_name)}</code>). Applica a caldo la configurazione XML anti-infostealer di TalosGuard tramite UAC senza reinstallare il driver.</p>
            </div>
            <button class="btn btn-accent" id="btnSysmonUpdate">Aggiorna Regole TalosGuard (-c via UAC)</button>
          </div>
          <div class="choice-card">
            <div>
              <h3>Opzione B — Mantieni Configurazione Esistente</h3>
              <p>Lascia invariate le regole Sysmon gia presenti sulla macchina e utilizza direttamente il canale <code>Microsoft-Windows-Sysmon/Operational</code> attuale.</p>
            </div>
            <button class="btn btn-ghost" id="btnSysmonKeep">Mantieni Configurazione Attuale</button>
          </div>
        `;
        document.getElementById("btnSysmonUpdate").addEventListener("click", () => runSysmonAction("update"));
        document.getElementById("btnSysmonKeep").addEventListener("click", () => runSysmonAction("keep"));
      }
    } catch (err) {
      statusBox.innerHTML = `<div class="empty-box">Errore verifica Sysmon: ${TalosApp.escapeHtml(err.message)}</div>`;
    }
  }

  async function runSysmonAction(action) {
    try {
      TalosApp.showToast(`Esecuzione azione Sysmon (${action})... Conferma eventuale finestra UAC.`, "info");
      const res = await TalosApp.apiFetch(`/api/sysmon/${action}`, { method: "POST" });
      if (res.ok) {
        TalosApp.showToast("Configurazione Sysmon completata con successo.", "ok");
      } else {
        TalosApp.showToast(res.error || "Operazione Sysmon non completata.", "warn", 6000);
      }
      await loadSysmonStep();
    } catch (err) {
      TalosApp.showToast(`Errore Sysmon: ${err.message}`, "err");
    }
  }

  // ------------------------------------------------------------------
  // STEP 4: Browser SACL Hardening & Complete Wizard
  // ------------------------------------------------------------------
  async function loadBrowsersStep() {
    const box = document.getElementById("browsersListBox");
    if (!box) return;

    try {
      const data = await TalosApp.apiFetch("/api/browsers");
      const detected = data.detected || [];
      const protectedPaths = new Set((data.hardening && data.hardening.protected_paths) || []);
      const esc = TalosApp.escapeHtml;

      if (!detected.length) {
        box.innerHTML = `<div class="empty-box">Nessun profilo browser Chromium/Firefox rilevato per l'utente corrente.</div>`;
        return;
      }

      box.innerHTML = detected
        .map((b, idx) => {
          const isProtected = protectedPaths.has(b.path);
          return `
          <label class="browser-item">
            <input type="checkbox" class="chk-browser-path" value="${esc(b.path)}" checked />
            <div style="flex:1;">
              <strong>${esc(b.browser)}</strong>
              <span class="badge badge-neutral" style="margin-left:6px;">${esc(b.engine)}</span>
              ${isProtected ? '<span class="badge badge-ok" style="margin-left:6px;">SACL Attiva</span>' : ""}
              <div class="hint-inline"><code>${esc(b.path)}</code> &bull; ${Number(b.sensitive_files_found || 0)} DB sensibili rilevati</div>
            </div>
          </label>`;
        })
        .join("");
    } catch (err) {
      box.innerHTML = `<div class="empty-box">Errore rilevamento browser: ${TalosApp.escapeHtml(err.message)}</div>`;
    }
  }

  async function applySelectedBrowserHardening() {
    const checks = Array.from(document.querySelectorAll(".chk-browser-path:checked"));
    const paths = checks.map((c) => c.value);
    if (!paths.length) {
      TalosApp.showToast("Seleziona almeno un profilo browser.", "warn");
      return;
    }

    const btn = document.getElementById("btnApplyBrowserHarden");
    try {
      if (btn) btn.disabled = true;
      TalosApp.showToast("Applicazione regole SACL e auditpol via UAC...", "info");
      const res = await TalosApp.apiFetch("/api/browsers/harden", {
        method: "POST",
        body: { paths },
      });
      if (res.ok) {
        TalosApp.showToast(`Hardening SACL attivo su ${(res.protected_paths || []).length} profili browser.`, "ok");
        await loadBrowsersStep();
      } else {
        TalosApp.showToast(res.error || "Hardening SACL annullato o fallito.", "warn", 6000);
      }
    } catch (err) {
      TalosApp.showToast(`Errore hardening browser: ${err.message}`, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function completeWizard() {
    try {
      await TalosApp.apiFetch("/api/wizard/complete", { method: "POST" });
      if (TalosApp.state.config) TalosApp.state.config.wizard_completed = true;
      TalosApp.showToast("Setup TalosGuard completato! Sentinella operativa.", "ok");
      TalosApp.switchTab("dashboard");
    } catch (err) {
      TalosApp.showToast(`Errore chiusura wizard: ${err.message}`, "err");
    }
  }

  function bindWizardEvents() {
    document.querySelectorAll("#wizardStepPills .step-pill").forEach((pill) => {
      pill.addEventListener("click", () => goToStep(pill.dataset.wstep));
    });

    document.querySelectorAll("[data-goto-wstep]").forEach((btn) => {
      btn.addEventListener("click", () => goToStep(btn.getAttribute("data-goto-wstep")));
    });

    const bHw = document.getElementById("btnRefreshHardware");
    if (bHw) bHw.addEventListener("click", () => loadHardwareStep(true));

    const bOl = document.getElementById("btnRefreshOllama");
    if (bOl) bOl.addEventListener("click", loadOllamaStep);

    const bInstOl = document.getElementById("btnInstallOllama");
    if (bInstOl) bInstOl.addEventListener("click", installOllamaOneClick);

    const bPull = document.getElementById("btnPullModel");
    if (bPull) bPull.addEventListener("click", pullSelectedModel);

    const bSelf = document.getElementById("btnRunSelfTest");
    if (bSelf) bSelf.addEventListener("click", runOllamaSelfTest);

    const bSys = document.getElementById("btnRefreshSysmon");
    if (bSys) bSys.addEventListener("click", loadSysmonStep);

    const bBr = document.getElementById("btnRefreshBrowsers");
    if (bBr) bBr.addEventListener("click", loadBrowsersStep);

    const bHarden = document.getElementById("btnApplyBrowserHarden");
    if (bHarden) bHarden.addEventListener("click", applySelectedBrowserHardening);

    const bDone = document.getElementById("btnCompleteWizard");
    if (bDone) bDone.addEventListener("click", completeWizard);
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindWizardEvents();
    loadHardwareStep(false);
  });

  return {
    goToStep,
    refreshCurrentStep,
  };
})();
