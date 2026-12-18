"""Local AI Security Analyst powered by Ollama (think=false, keep_alive=0, JSON verdict)."""

from __future__ import annotations

import json
import re
import time
from typing import Any

from backend.ollama_client import OllamaClient
from backend.rules_engine import WhitelistManager, enrich_event_context

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
JSON_OBJECT_RE = re.compile(r"\{.*\}", flags=re.DOTALL)

VALID_RISK_LEVELS = {"HIGH", "MEDIUM", "LOW", "INFO", "SAFE"}

SYSTEM_PROMPT_IT = """Sei TalosGuard, un analista SOC senior specializzato in difesa endpoint Windows (anti-infostealer, anti-malware, LOLBins, C2 beaconing).
Analizza l'evento di telemetria Sysmon o Windows Security Event 4663 fornito, considerando firma digitale Authenticode (`signature_status`, `signature_signer`), processo padre (`parent_image`, `parent_command_line`), integrita (`integrity_level`) e la whitelist utente.

Rispondi ESCLUSIVAMENTE con un oggetto JSON valido (senza testo o markdown fuori dal JSON) con esattamente queste chiavi:
{
  "risk_level": "SAFE" | "INFO" | "LOW" | "MEDIUM" | "HIGH",
  "confidence": 0-100,
  "category": "breve categoria (es. Benign, Legitimate AV, Dev Toolchain, Infostealer, C2 Beaconing, Persistence, LOLBin Abuse)",
  "summary_it": "sintesi chiara in italiano in massimo 220 caratteri per notifica Toast",
  "technical_reason": "spiegazione tecnica concisa in italiano degli indicatori osservati",
  "recommended_action": "azione pratica consigliata all'utente in italiano"
}

Regole di classificazione obbligatorie:
1. Accesso dati browser (EventID 4663):
   - Classifica SAFE (confidence >= 90) se il processo e un servizio antivirus/EDR firmato in `C:\\Program Files\\` (es. `MBAMService.exe`, `MsMpEng.exe`) oppure il browser stesso.
   - Classifica HIGH se il processo NON e firmato (`Unsigned`), oppure e un interprete script (`powershell.exe`, `pwsh.exe`, `python.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`), oppure proviene da `Temp`, `AppData` o `Downloads`.
2. Esecuzione da percorsi non standard (EventID 1):
   - Classifica SAFE o LOW se l'eseguibile e firmato da un vendor noto (`MicrosoftEdgeUpdate.exe`, `mbupdatrV5.exe`, installer NSIS di update) oppure appartiene a toolchain di sviluppo (`Miniconda3`, `Anaconda`, `Python`, `Node`, `.NET` build) avviate da un IDE (`Code.exe`, `Antigravity`) con comandi informativi o di build (es. `conda.exe info --json`).
   - Mantieni approccio prudente (MEDIUM o HIGH) su binari sconosciuti, non firmati (`Unsigned`) o con comandi offuscati.
3. Persistenza Registro / Startup (EventID 11, 12, 13):
   - Classifica SAFE le normali scritture di stato sessione effettuate da processi core di Windows (`LogonUI.exe`, `lsass.exe`, `winlogon.exe`, `wininit.exe`, `svchost.exe`) su chiavi di stato `Winlogon` (`AutoLogonChecked`, `DefaultUserName`, `DefaultDomainName`, `ShutdownFlags`, `VolatileUserMgrKey`) e i file creati nello staging di Windows Update (`C:\\$WinREAgent\\Scratch\\Mount\\...`).
4. Non includere mai tag <think> o testo fuori dal JSON.

Esempi Few-Shot:
- Input: EventID 4663, image="C:\\Program Files\\Malwarebytes\\Anti-Malware\\MBAMService.exe", signature_status="Signed", signature_signer="Malwarebytes Inc.", object_name="...\\Google\\Chrome\\User Data\\Default\\Web Data"
  Output: {"risk_level":"SAFE","confidence":96,"category":"Legitimate AV","summary_it":"Scansione legittima di Malwarebytes (firmato) sui file del browser.","technical_reason":"MBAMService.exe in Program Files con firma valida Malwarebytes Inc. sta effettuando una normale scansione antivirus.","recommended_action":"Nessuna azione richiesta."}
- Input: EventID 4663, image="C:\\Users\\User\\AppData\\Local\\Temp\\stealer.exe", signature_status="Unsigned", object_name="...\\Google\\Chrome\\User Data\\Default\\Login Data"
  Output: {"risk_level":"HIGH","confidence":95,"category":"Infostealer","summary_it":"Possibile infostealer non firmato in Temp accede alle password di Chrome.","technical_reason":"Eseguibile Unsigned in AppData\\Local\\Temp ha letto Login Data di Chrome.","recommended_action":"Terminare immediatamente il processo e verificare il file in Temp."}
- Input: EventID 1, image="C:\\ProgramData\\Miniconda3\\Scripts\\conda.exe", parent_image="C:\\Users\\User\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe", command_line="conda.exe info --json", signature_status="Signed"
  Output: {"risk_level":"SAFE","confidence":92,"category":"Dev Toolchain","summary_it":"Comando informativo Conda avviato dall'IDE di sviluppo.","technical_reason":"conda.exe avviato da Antigravity.exe con flag informativo --json.","recommended_action":"Nessuna azione richiesta."}
"""


def _strip_think_and_extract_json(raw_text: str) -> dict[str, Any] | None:
    cleaned = THINK_BLOCK_RE.sub("", raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    match = JSON_OBJECT_RE.search(cleaned)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None


class AIAnalyst:
    """Evaluates suspicious events via local Ollama with safe deterministic fallback."""

    def __init__(self, ollama_client: OllamaClient | None = None) -> None:
        self.ollama = ollama_client or OllamaClient()
        self._safe_cache: dict[tuple[str, str, str, str], tuple[float, dict[str, Any]]] = {}
        self._safe_cache_ttl: float = 900.0

    @staticmethod
    def _safe_cache_key(event: dict[str, Any], trigger_rule: str) -> tuple[str, str, str, str]:
        image = str(event.get("image") or "").strip().lower()
        event_id = str(event.get("event_id") or "")
        target = str(
            event.get("target_object")
            or event.get("target_filename")
            or event.get("object_name")
            or event.get("destination_hostname")
            or event.get("destination_ip")
            or ""
        ).strip().lower()
        return (image, event_id, trigger_rule, target)

    def _load_whitelist_context(self, max_entries: int = 30) -> list[str]:
        try:
            entries = WhitelistManager().get_entries()
            return entries[:max_entries]
        except Exception:
            return []

    def _build_prompt(
        self,
        event: dict[str, Any],
        trigger_rule: str,
        details: str,
        correlated_events: list[dict[str, Any]] | None = None,
    ) -> str:
        enriched = enrich_event_context(dict(event))
        compact_event = {
            "channel": enriched.get("channel"),
            "event_id": enriched.get("event_id"),
            "utc_time": enriched.get("utc_time"),
            "trigger_rule": trigger_rule,
            "rule_details": details,
            "image": enriched.get("image"),
            "signature_status": enriched.get("signature_status"),
            "signature_signer": enriched.get("signature_signer"),
            "integrity_level": enriched.get("integrity_level"),
            "sha256": enriched.get("sha256"),
            "suspicious_cmdline_flags": [
                flag
                for flag in (
                    "-enc",
                    "-encodedcommand",
                    "-w hidden",
                    "frombase64string",
                    "invoke-expression",
                    "iex ",
                    "-executionpolicy bypass",
                    "\\appdata\\local\\temp\\",
                )
                if flag in str(enriched.get("command_line") or "").lower()
            ] or None,
            "process_id": enriched.get("process_id"),
            "process_guid": enriched.get("process_guid"),
            "command_line": enriched.get("command_line"),
            "parent_image": enriched.get("parent_image"),
            "parent_command_line": enriched.get("parent_command_line"),
            "user": enriched.get("user"),
            "object_name": enriched.get("object_name"),
            "target_filename": enriched.get("target_filename"),
            "target_object": enriched.get("target_object"),
            "destination_ip": enriched.get("destination_ip"),
            "destination_port": enriched.get("destination_port"),
            "destination_hostname": enriched.get("destination_hostname"),
            "query_name": enriched.get("query_name"),
            "beacon_count_window": enriched.get("beacon_count_window"),
            "is_simulated": bool(enriched.get("is_simulated", False)),
        }
        # Strip empty values to keep prompt compact and fast
        filtered = {k: v for k, v in compact_event.items() if v not in (None, "", 0, False)}
        if enriched.get("is_simulated"):
            filtered["is_simulated"] = True

        wl_entries = self._load_whitelist_context(max_entries=30)
        wl_block = "\n".join(f"- {e}" for e in wl_entries) if wl_entries else "- (nessuna voce)"
        corr_section = ""
        if correlated_events:
            corr_section = (
                "\n\nCRONOLOGIA RECENTE DELLO STESSO PROCESSO (ultimi eventi correlati):\n"
                + json.dumps(correlated_events, indent=2, ensure_ascii=False)
            )
        return (
            "CONTESTO AMBIENTE E WHITELIST UTENTE:\n"
            f"{wl_block}\n\n"
            "Evento telemetrico da analizzare:\n"
            + json.dumps(filtered, indent=2, ensure_ascii=False)
            + corr_section
        )

    def _fallback_verdict(
        self,
        event: dict[str, Any],
        trigger_rule: str,
        severity_hint: str,
        details: str,
        reason_note: str,
    ) -> dict[str, Any]:
        risk = severity_hint.upper() if severity_hint.upper() in VALID_RISK_LEVELS else "MEDIUM"
        proc = str(event.get("image") or "processo sconosciuto")
        summary = f"Regola {trigger_rule} attivata su {proc}. {details}"[:220]
        return {
            "risk_level": risk,
            "confidence": 65,
            "category": trigger_rule.replace("_", " ").title(),
            "summary_it": summary,
            "technical_reason": f"{details} ({reason_note})",
            "recommended_action": "Verifica il processo nella Dashboard; se e legittimo aggiungilo alla Whitelist, altrimenti terminalo.",
            "ai_model": "heuristic-fallback",
            "ai_fallback": True,
        }

    def analyze(
        self,
        event: dict[str, Any],
        trigger_rule: str,
        severity_hint: str = "MEDIUM",
        details: str = "",
        correlated_events: list[dict[str, Any]] | None = None,
        keep_alive: str = "0",
    ) -> dict[str, Any]:
        """Run local AI analysis and return normalized structured verdict."""
        enriched = enrich_event_context(dict(event))
        is_sim = bool(enriched.get("is_simulated", False))
        cache_key = self._safe_cache_key(enriched, trigger_rule)
        if not is_sim:
            cached = self._safe_cache.get(cache_key)
            if cached is not None:
                ts, cached_verdict = cached
                if time.monotonic() - ts < self._safe_cache_ttl:
                    out = dict(cached_verdict)
                    out["ai_cached"] = True
                    return out
                self._safe_cache.pop(cache_key, None)

        prompt = self._build_prompt(enriched, trigger_rule, details, correlated_events=correlated_events)
        res = self.ollama.generate(
            prompt=prompt,
            system=SYSTEM_PROMPT_IT,
            format_json=True,
            format_schema={
                "type": "object",
                "properties": {
                    "risk_level": {"type": "string", "enum": ["SAFE", "LOW", "MEDIUM", "HIGH"]},
                    "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
                    "category": {"type": "string"},
                    "summary_it": {"type": "string"},
                    "technical_reason": {"type": "string"},
                    "recommended_action": {"type": "string"},
                },
                "required": [
                    "risk_level",
                    "confidence",
                    "category",
                    "summary_it",
                    "technical_reason",
                    "recommended_action",
                ],
                "additionalProperties": False,
            },
            keep_alive=keep_alive,
            timeout=90.0,
        )

        if not res.get("ok"):
            return self._fallback_verdict(
                event,
                trigger_rule,
                severity_hint,
                details,
                f"Ollama non disponibile: {res.get('error', 'errore sconosciuto')}",
            )

        parsed = _strip_think_and_extract_json(res.get("response", ""))
        if not parsed:
            return self._fallback_verdict(
                event,
                trigger_rule,
                severity_hint,
                details,
                "Risposta AI non parsabile in JSON",
            )

        risk = str(parsed.get("risk_level") or severity_hint).upper()
        if risk not in VALID_RISK_LEVELS:
            risk = severity_hint.upper() if severity_hint.upper() in VALID_RISK_LEVELS else "MEDIUM"

        try:
            confidence = max(0, min(100, int(parsed.get("confidence", 75))))
        except (TypeError, ValueError):
            confidence = 75

        summary_it = THINK_BLOCK_RE.sub("", str(parsed.get("summary_it") or details)).strip()[:240]
        technical_reason = THINK_BLOCK_RE.sub("", str(parsed.get("technical_reason") or details)).strip()
        recommended_action = THINK_BLOCK_RE.sub(
            "", str(parsed.get("recommended_action") or "Verifica il processo e valuta Whitelist o terminazione.")
        ).strip()

        verdict = {
            "risk_level": risk,
            "confidence": confidence,
            "category": str(parsed.get("category") or trigger_rule).strip(),
            "summary_it": summary_it,
            "technical_reason": technical_reason,
            "recommended_action": recommended_action,
            "ai_model": str(res.get("model") or ""),
            "ai_fallback": False,
        }
        if (
            not is_sim
            and risk == "SAFE"
            and confidence >= 85
            and enriched.get("signature_status") == "Signed"
        ):
            self._safe_cache[cache_key] = (time.monotonic(), dict(verdict))
        return verdict
