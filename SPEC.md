# Specifica Tecnica di Progetto: TalosGuard

## Ruolo e Modalità Operativa (Vincolante)
Agisci come Senior Security Engineer & Full-Stack Desktop Developer. Progetta e sviluppa **TalosGuard**, un'applicazione desktop portabile e agnostica rispetto all'hardware per Windows 10/11 (x64) che funge da sentinella comportamentale anti-infostealer e anti-malware basata su telemetria di sistema (Microsoft Sysmon + Windows Event Log) e analisi AI locale tramite Ollama.

**Regole di interazione:**
- **Nessuna esecuzione autonoma non autorizzata:** Procedi rigorosamente uno step alla volta seguendo la Sezione 4. Prima di creare file o lanciare comandi sul terminale, esponi cosa stai per fare e attendi conferma esplicita.
- **Zero percorsi hardcodati e zero vincoli su singolo hardware:** L'installer e l'app devono interrogare dinamicamente la macchina ospite, bloccare l'installazione con un report diagnostico chiaro se mancano i requisiti minimi, oppure auto-configurare motore AI, backend GPU/CPU, modello e quote di risorse in base alle reali capacità del sistema.

---

## 1. Installer Universale & Hardware Profiler (Pre-Flight Gatekeeper)

### A. Bootstrapper Portabile (`Install_TalosGuard.bat` + `installer/bootstrap.ps1`)
1. Funziona da qualsiasi directory su qualsiasi PC Windows 10/11 x64 senza percorsi fissi.
2. Rileva automaticamente un interprete Python 3.10–3.13 valido nel sistema (via `py` launcher, `PATH` o registro di Windows). Se Python non è presente, scarica e configura automaticamente una distribuzione **Python Embeddable** locale dentro `runtime/python/`, quindi crea l'ambiente virtuale isolato `.venv` e installa le dipendenze.
3. Prima di scaricare modelli o installare servizi, avvia `backend/hardware_profiler.py` per ispezionare la macchina ospite.

### B. Interrogazione Hardware e Requisiti Minimi (`hardware_profiler.py`)
Il profiler raccoglie tramite API standard Windows (WMI/CIM, `psutil`, registro, `nvidia-smi` se presente):
- **OS:** Versione e build di Windows (minimo: Windows 10 build 19041 / Windows 11, x64) e stato privilegi amministrativi/UAC.
- **CPU:** Modello, core fisici/logici e supporto istruzioni `AVX2`.
- **RAM:** Memoria totale e disponibile.
- **Storage:** Spazio libero sul volume di installazione e sul volume dei modelli Ollama.
- **GPU:** Rilevamento di tutte le GPU installate (NVIDIA, AMD, Intel integrata/dedicata), VRAM dedicata reale, versione driver e disponibilità di CUDA / ROCm / Vulkan.

**Criteri di Blocco (Requisiti Minimi):**
Se la macchina non rispetta i requisiti minimi, l'installer e il Wizard devono fermarsi mostrando l'esatto requisito mancante:
- OS inferiore a Windows 10 (64-bit).
- RAM totale inferiore a **8 GB** (o meno di 4 GB disponibili).
- Spazio su disco disponibile inferiore a **12 GB**.
- Assenza di GPU compatibile abbinata a CPU priva di supporto `AVX2`.

### C. Auto-Tuning a Livelli (`data/hardware_profile.json`)
Se i requisiti minimi sono soddisfatti, assegna automaticamente uno dei 4 profili hardware (modificabile dall'utente):
1. **`TIER_1_GPU_HIGH` (GPU dedicata con ≥ 8 GB VRAM):** Modello `qwen3:8b` (o `qwen2.5-coder:7b`), `num_ctx: 8192`, offload GPU 100%, soglia pausa VRAM dinamica.
2. **`TIER_2_GPU_MID` (GPU con 4–7 GB VRAM):** Modello `qwen3:4b` (o `qwen2.5:3b`), `num_ctx: 4096`, offload GPU 100%, soglia pausa VRAM dinamica.
3. **`TIER_3_CPU_STANDARD` (Nessuna GPU idonea, RAM ≥ 16 GB, CPU AVX2):** Modello `qwen2.5:3b` o `qwen3:4b`, inferenza CPU con `num_thread` pari al 50% dei core fisici, elaborazione differita se CPU > 50%.
4. **`TIER_4_MINIMAL` (Nessuna GPU idonea, RAM 8–15 GB):** Modello `qwen3:1.7b` (o `qwen2.5:1.5b`), `num_ctx: 2048`, modalità batch/idle.

### D. Auto-Fallback Intelligente del Backend GPU (CUDA -> Vulkan -> CPU)
Implementa un **Self-Test al primo avvio** senza forzare a priori variabili specifiche di una singola scheda:
1. Esegue una micro-inferenza di test (1 token) con la configurazione nativa di Ollama.
2. Se rileva errori HTTP 500 o crash CUDA/PTX su una GPU presente (es. driver non aggiornati), imposta automaticamente il fallback **Vulkan** (`OLLAMA_VULKAN=1` e `CUDA_VISIBLE_DEVICES=-1`), riavvia il worker Ollama e ripete il micro-test.
3. Se anche Vulkan fallisce, ripiega su CPU e salva il backend funzionante in `data/config.json`.

---

## 2. Stack Tecnologico & Architettura
- **Backend & Sentinella (`backend/`, `sentinel_agent.py`):** Python (`fastapi`, `uvicorn`, `websockets`, `psutil`, `sqlite3`) con esecuzione silenziosa in background (`pythonw.exe` via Task Scheduler).
- **Protocollo URI Locale & Action Dispatcher (`toast_action.py`):** Registrazione di un gestore custom `sysmonai://` nel registro utente (`HKCU\Software\Classes\sysmonai`) eseguito on-demand tramite `pythonw.exe` (0 MB RAM a riposo) per gestire azioni dirette da notifiche e report HTML (`whitelist`, `folder`, `stato`, `clear`).
- **Sistema di Notifica Nativo Persistente:** Banner Windows Toast (`Windows.UI.Notifications`, template `ToastGeneric` con `scenario='reminder'` per permanenza estesa a 25s e `launch='sysmonai://stato'` per azione rapida dal Centro notifiche) inviato in modo asincrono senza finestra (`NO_WINDOW`) passando titolo, corpo e URI tramite variabili d'ambiente temporanee (`SYSAI_T`, `SYSAI_B`, `SYSAI_U1..U3`) per prevenire errori di escaping e falsi positivi CLI, abbinato a segnale acustico (`winsound`) sui verdetti `HIGH` e `MEDIUM`.
- **Report Storico Statico Interattivo (`report_gen.py` -> `alerts_report.html`):** Pagina HTML5/CSS3 standalone rigenerata automaticamente a ogni nuovo alert a partire da `alerts_log.md`, dotata di schede ordinate cronologicamente con pulsanti CTA `sysmonai://` persistenti anche dopo la scadenza delle notifiche di sistema.
- **Desktop Wrapper & System Tray (`desktop/`):** `pywebview` (finestra nativa leggera con fallback automatico sul browser predefinito) + `pystray` e `Pillow` per l'icona nella System Tray di Windows con cambio colore dinamico (Verde = Attiva/Zero-Idle, Giallo = Pausa Gaming/Carico Alto, Rosso = Alert Rilevato).
- **Frontend (`frontend/`):** Single-Page App moderna in HTML5, CSS3 (tema scuro telemetrico ad alto contrasto) e Vanilla JavaScript ES6+ aggiornata via WebSocket.

---

## 3. Moduli Funzionali

### A. Wizard Guidato di Setup, Verifica e Diagnostica
Avviato al primo avvio e richiamabile dal cruscotto:
1. **Step 1 – Ispezione Sistema & Requisiti:** Mostra OS, CPU, RAM, Disco, GPU/VRAM, esito controllo requisiti (Pass/Fail) e Tier assegnato.
2. **Step 2 – Motore AI Locale (Ollama):** Verifica se Ollama risponde su `127.0.0.1:11434`. Se assente, offre installazione 1-click (`OllamaSetup.exe`), esegue il Self-Test GPU/Vulkan/CPU e scarica il modello del Tier rilevato con barra di avanzamento streaming.
3. **Step 3 – Sensore Kernel (Microsoft Sysmon):** Verifica se il servizio `Sysmon` / `Sysmon64` è già registrato e attivo.
   - **Se assente:** Scarica il binario ufficiale Sysinternals in `tools/sysmon/`, genera `talosguard_anti_infostealer.xml` a basso rumore (Event ID `1` ProcessCreate fuori da percorsi di sistema, `3` NetworkConnect anomali, `11` FileCreate in cartelle utente/Temp, `12/13/14` persistenza Registro, `22` DNSQuery) e installa il servizio via UAC con `Sysmon64.exe -accepteula -i talosguard_anti_infostealer.xml`.
   - **Se già presente:** Non tenta una nuova installazione (`-i`), ma propone all'utente di **aggiornare le regole** applicando il profilo TalosGuard tramite UAC (`Sysmon64.exe -c talosguard_anti_infostealer.xml`) oppure di **mantenere la configurazione esistente**.
4. **Step 4 – Hardening Browser (Opzionale 1-Click):** Configura le regole di auditing lettura (SACL) sulle cartelle `User Data` / `Profiles` dei browser rilevati (Chromium e Firefox) per intercettare tramite Security Event ID `4663` accessi esterni a cookie, `Local State`, `Login Data` o `key4.db`.

### B. Governatore Dinamico delle Risorse ("Zero-Idle" e Modulabile)
- **Impronta a riposo quasi nulla:** Sensore Python < 40 MB RAM, < 0.5% CPU, 0 MB VRAM.
- **Rilascio immediato memoria (`keep_alive: "0"`):** Ogni chiamata a Ollama imposta `"keep_alive": "0"` (configurabile), svuotando la VRAM/RAM subito dopo il verdetto.
- **Auto-Pausa Gaming / 3D / Carico Elevato:** Monitora ogni 2 secondi processi pesanti configurabili (giochi a schermo intero, software 3D/CAD/rendering, compilatori) e soglie VRAM/CPU/RAM. Durante attività pesanti sospende l'inferenza AI (0% overhead), accoda gli eventi sospetti in SQLite e li analizza automaticamente al ritorno in idle.
- **Quote regolabili:** Selettore rapido (`Auto-Adattivo`, `Eco / Gaming`, `Bilanciato`, `Deep Audit`), slider tetto VRAM/RAM e thread CPU.

### C. Pipeline di Rilevamento Ibrida, CTA Persistenti & DFIR On-Demand
1. **Collector incrementale (`collector.py`):** Legge solo i nuovi eventi dai canali `Microsoft-Windows-Sysmon/Operational` e `Security` (`EventID=4663`) tracciando separatamente i cursori `EventRecordID` in SQLite.
2. **Pre-filtro deterministico e comportamentale (`rules_engine.py`):** Scarta il 99% del traffico normale e inoltra all'AI (o accoda) solo pattern sospetti:
   - Accesso esterno a database/chiavi dei profili browser (`EventID=4663`) da processi non autorizzati.
   - Flag `--remote-debugging-port` / `--headless`, PowerShell offuscati/Base64, eseguibili avviati da `Temp`/`Downloads`/`ProgramData`, modifiche alle chiavi `Run`, esfiltrazione verso webhook/Telegram dopo creazione archivi.
   - **Esclusione Build & Test di Sviluppo (su `EventID=1`):** Ignora gli eseguibili avviati da sottocartelle standard di compilazione (`\bin\debug\`, `\bin\release\`, `\x64\debug\`, `\x64\release\`) anche se generate dentro `AppData\Local\Temp` da test runner (.NET/C++/IDE), mantenendo comunque attivi tutti i controlli di rete (`EventID=3`) e accesso file browser (`EventID=4663`) sugli stessi binari.
   - **Rilevamento comportamentale ibrido su `rundll32.exe` (Anti-Beaconing C2):**
     - *Trigger immediato (Soglia = 1):* su `EventID=1` con argomenti o percorsi LOLBin sospetti (`javascript:`, `vbscript:`, `http://`, `https://`, `comsvcs.dll`, `scrobj.dll`, `mshtml`, `\temp\`, `\appdata\`, `\programdata\`, `\users\public\`) oppure su `EventID=3` verso porte diverse da `80`/`443`.
     - *Trigger comportamentale su finestra mobile (`EventID=3` su `80`/`443`):* traccia in memoria le connessioni esterne per singolo `ProcessGuid` ignorando la telemetria isolata Windows/Azure; attiva l'alert arricchito solo se lo stesso `ProcessGuid` effettua **≥ 4 connessioni esterne entro 300s** (con cooldown di **600s** per evitare saturazione della coda).
   - **Whitelist dinamica granulare (`whitelist.txt`):** Esclusioni ricaricabili a caldo per software legittimi ad alta frequenza e sottocartelle specifiche di estensioni IDE (es. updater MEGAsync, driver `3DxNLServer`, VPN Surfshark, client Bitwarden, installer NSIS `signal-desktop`, `gh.exe`, `Acrobat.exe`, `\globalstorage\github.copilot-chat\` evitando di escludere l'intero `Code.exe`).
3. **Analista AI (`ai_analyst.py`):** Imposta `"think": false` per modelli Qwen3 (con pulizia regex `<think>`) e restituisce JSON strutturato (`risk_level`, `confidence`, `category`, `summary_it`, `technical_reason`, `recommended_action`).
4. **Alerting Persistente, Storico HTML & Integrazione DFIR On-Demand:**
   - Su verdetti `HIGH` e `MEDIUM` mostra un banner Toast nativo (`scenario='reminder'`) con livello di rischio, processo, trigger e sintesi AI (`summary_it`) affiancato dal bip sonoro e da 3 CTA (`Metti in Whitelist`, `Stato Sentinella`, `Apri Cartella`).
   - Aggiorna contestualmente `alerts_log.md` e rigenera `alerts_report.html` (`report_gen.py`) mantenendo le stesse CTA attive via `sysmonai://` (inclusa l'azione `sysmonai://clear` per azzerare log e report).
   - Supporta l'avvio manuale a zero impatto in background di strumenti DFIR esterni (es. **Velociraptor** in modalità GUI locale con percorso in whitelist) per indagini forensi approfondite post-alert.
5. **Dashboard & Simulatore Sicuro:** Grafici real-time (CPU, RAM, GPU/VRAM, stato modello Ollama, eventi/minuto, coda), feed alert con `Segna come Sicuro (Whitelist)` e `Termina Processo`, e pulsante **Simula Evento Test**.

---

## 4. Piano di Esecuzione Step-by-Step
1. **Step 1 – Scaffolding & Bootstrapper Universale:** Struttura directory (`installer/`, `backend/`, `frontend/`, `desktop/`, `tools/`, `data/`) e `Install_TalosGuard.bat` / `bootstrap.ps1`.
2. **Step 2 – Hardware Profiler & Gatekeeper Requisiti Minimi:** Implementazione e test di `hardware_profiler.py`.
3. **Step 3 – Integrazione Ollama (Auto-Fallback CUDA -> Vulkan -> CPU) & Sysmon Manager:** Implementazione di `ollama_client.py` e `sysmon_manager.py` con micro-test e rilascio VRAM (`keep_alive: "0"`).
4. **Step 4 – Database, Resource Governor, Collector & Rules Engine:** Implementazione SQLite, governatore quote, lettura incrementale Sysmon/Security, esclusioni build di sviluppo, regole comportamentali anti-beaconing e API FastAPI/WebSocket.
5. **Step 5 – Frontend Dashboard, Report HTML Statico & Wizard Guidato:** Sviluppo UI completa con Wizard, telemetria live, Whitelist, `report_gen.py` (`alerts_report.html`) e simulatore eventi.
6. **Step 6 – Desktop Wrapper, System Tray, Protocollo `sysmonai://` & Test End-to-End:** Completamento `run_talosguard.py` (`pywebview` + `pystray`), gestore URI `toast_action.py`, notifiche Toast persistenti e test simulato completo.