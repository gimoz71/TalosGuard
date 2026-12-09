"""Local AI Security Analyst powered by Ollama (think=false, keep_alive=0, JSON verdict)."""

from __future__ import annotations

import json
import re
from typing import Any

from backend.ollama_client import OllamaClient

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
JSON_OBJECT_RE = re.compile(r"\{.*\}", flags=re.DOTALL)

VALID_RISK_LEVELS = {"HIGH", "MEDIUM", "LOW", "INFO"}

SYSTEM_PROMPT_IT = """Sei TalosGuard, un analista SOC senior specializzato in difesa endpoint Windows (anti-infostealer, anti-malware, LOLBins, C2 beaconing).
Analizza l'evento di telemetria Sysmon o Windows Security Event 4663 fornito e rispondi ESCLUSIVAMENTE con un oggetto JSON valido (senza testo fuori dal JSON) con esattamente queste chiavi:
{
  "risk_level": "HIGH" | "MEDIUM" | "LOW" | "INFO",
  "confidence": 0-100,
  "category": "breve categoria in inglese o italiano (es. Infostealer, C2 Beaconing, Persistence, LOLBin Abuse, Benign)",
  "summary_it": "sintesi chiara in italiano in massimo 220 caratteri per notifica Toast",
  "technical_reason": "spiegazione tecnica concisa in italiano degli indicatori osservati",
  "recommended_action": "azione pratica consigliata all'utente in italiano"
}
Regole:
- Sii rigoroso ma pratico: distingui i falsi positivi legittimi dai comportamenti realmente sospetti.
- Non includere tag <think> o markdown intorno al JSON.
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

    def _build_prompt(self, event: dict[str, Any], trigger_rule: str, details: str) -> str:
        compact_event = {
            "channel": event.get("channel"),
            "event_id": event.get("event_id"),
            "utc_time": event.get("utc_time"),
            "trigger_rule": trigger_rule,
            "rule_details": details,
            "image": event.get("image"),
            "process_id": event.get("process_id"),
            "process_guid": event.get("process_guid"),
            "command_line": event.get("command_line"),
            "parent_image": event.get("parent_image"),
            "user": event.get("user"),
            "object_name": event.get("object_name"),
            "target_filename": event.get("target_filename"),
            "target_object": event.get("target_object"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": event.get("destination_port"),
            "destination_hostname": event.get("destination_hostname"),
            "query_name": event.get("query_name"),
            "beacon_count_window": event.get("beacon_count_window"),
            "is_simulated": bool(event.get("is_simulated", False)),
        }
        # Strip empty values to keep prompt compact and fast
        filtered = {k: v for k, v in compact_event.items() if v not in (None, "", 0, False)}
        if event.get("is_simulated"):
            filtered["is_simulated"] = True
        return "Evento telemetrico da analizzare:\n" + json.dumps(filtered, indent=2, ensure_ascii=False)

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
    ) -> dict[str, Any]:
        """Run local AI analysis and return normalized structured verdict."""
        prompt = self._build_prompt(event, trigger_rule, details)
        res = self.ollama.generate(
            prompt=prompt,
            system=SYSTEM_PROMPT_IT,
            format_json=True,
            keep_alive="0",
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

        return {
            "risk_level": risk,
            "confidence": confidence,
            "category": str(parsed.get("category") or trigger_rule).strip(),
            "summary_it": summary_it,
            "technical_reason": technical_reason,
            "recommended_action": recommended_action,
            "ai_model": str(res.get("model") or ""),
            "ai_fallback": False,
        }
