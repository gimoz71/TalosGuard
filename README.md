# TalosGuard — Sentinella Comportamentale Anti-Infostealer & Anti-Malware (AI Locale)

**TalosGuard** è una sentinella portatile per **Windows 10/11 (64-bit)** progettata per rilevare comportamenti tipici di infostealer, LOLBins, persistenza nel Registro e C2 beaconing combinando telemetria di sistema (**Microsoft Sysmon** + **Windows Security Event ID 4663**), regole deterministiche/comportamentali, verifica della firma digitale **Authenticode** e analisi locale tramite **Ollama**.

> **Stato del progetto (`v0.9.0-beta`):** tutte le funzionalità principali e l'eseguibile standalone sono completi e funzionanti. Questa versione è rilasciata in **Beta** in attesa di test sul campo su un parco hardware eterogeneo (GPU AMD/Intel/solo CPU) e ulteriore taratura dei falsi positivi.

---

## Requisiti Minimi di Sistema

- **Sistema Operativo:** Windows 10 (Build 19041+) o Windows 11 **64-bit (x64)**
- **RAM:** almeno **8 GB totali** (con almeno 4 GB disponibili)
- **Spazio su Disco:** almeno **12 GB liberi** (per runtime, Sysmon e modelli Ollama)
- **Accelerazione AI:** GPU dedicata compatibile (`>= 4 GB VRAM`, CUDA o Vulkan) **oppure** CPU x64 con supporto **AVX2**

---

## Avvio Rapido (Eseguibile Portatile `TalosGuard.exe`)

1. Scarica **`TalosGuard.exe`** dalla sezione [**Releases**](https://github.com/gimoz71/TalosGuard/releases).
2. Copialo in una cartella dedicata (es. `C:\Tools\TalosGuard\`). Le cartelle `data\` e `tools\` verranno create automaticamente accanto all'eseguibile.
3. Fai doppio clic su `TalosGuard.exe` e conferma la richiesta **UAC (Amministratore)**: i privilegi elevati servono per leggere in tempo reale i canali `Microsoft-Windows-Sysmon/Operational` e `Security` (Event ID `4663`).
4. **Al primo avvio**, completa il **Wizard Guidato in 4 Step**:
   - **Step 1 — Hardware & Tier:** verifica i requisiti minimi e assegna automaticamente il modello AI adatto (es. `qwen3:8b` su GPU `>= 8 GB` o `qwen3:4b` su hardware leggero).
   - **Step 2 — Motore AI Locale (Ollama):** verifica o installa Ollama 1-click, scarica il modello consigliato ed esegue il **Self-Test** con auto-fallback **CUDA &rarr; Vulkan &rarr; CPU** e rilascio immediato della VRAM (`keep_alive: "0"`).
   - **Step 3 — Sensore Microsoft Sysmon:** se assente scarica e installa `Sysmon64` con il profilo XML anti-infostealer (`-i`); se già presente permette di aggiornare le regole (`-c`) oppure mantenere la configurazione esistente.
   - **Step 4 — Hardening Browser (Opzionale 1-Click):** applica regole di auditing lettura (SACL) sui profili Chromium e Firefox rilevati per intercettare letture sospette di Cookie, `Login Data`, `Local State` e `key4.db` (`Event ID 4663`).

### Utilizzo Quotidiano &amp; Area di Notifica (System Tray)

- **Architettura Zero-Idle:** a riposo TalosGuard mantiene 0 MB di VRAM occupata (`keep_alive: "0"`) e sospende automaticamente l'analisi AI durante gaming, rendering 3D o compilazioni pesanti accodando gli eventi in SQLite.
- **Avvio automatico silenzioso di Ollama:** all'avvio `TalosGuard.exe` lancia `ollama serve` in background se non già attivo e lo chiude all'uscita (puoi quindi disabilitare Ollama dall'avvio automatico di Windows).
- **Finestra &amp; Tray:** i pulsanti Riduci a icona (`_`) e Chiudi (`X`) nascondono la finestra nella **System Tray** (icona scudo verde = attiva, gialla = pausa gaming/carico, rossa = alert `HIGH`). Puoi modificare il comportamento dalle **Preferenze Finestra &amp; Area di Notifica** nel Cruscotto. Per chiudere definitivamente il programma: tasto destro sull'icona nella System Tray &rarr; **Esci da TalosGuard**.
- **Strumento DFIR Opzionale (Velociraptor):** per indagini forensi manuali post-alert, copia `velociraptor*.exe` in `tools\dfir\` (o imposta il percorso nella scheda *DFIR &amp; Report HTML*) e avvialo on-demand.

---

## Avvio da Codice Sorgente (Sviluppatori)

1. Clona il repository:
   ```powershell
   git clone https://github.com/gimoz71/TalosGuard.git
   cd TalosGuard
   ```
2. Esegui una sola volta **`Install_TalosGuard.bat`**: rileva Python 3.10–3.13 x64 (o scarica Python Embeddable portatile in `runtime\python\`), crea `.venv`, installa `requirements.txt` e lancia il pre-flight hardware.
3. Avvia l'applicazione con **tasto destro &rarr; Esegui come amministratore** su **`Avvia_TalosGuard.bat`** (oppure avvia la sola sentinella headless con `sentinel_agent.py`).
4. Per rigenerare l'eseguibile singolo `dist\TalosGuard.exe`, esegui **`Build_Exe.bat`**.
