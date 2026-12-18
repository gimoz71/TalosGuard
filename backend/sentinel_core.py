"""Core TalosGuard sentinel loop orchestrating Collector -> Rules -> Queue -> AI -> Alerts."""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable

from backend.ai_analyst import AIAnalyst
from backend.collector import EventCollector
from backend.config import load_config
from backend.database import TalosDatabase
from backend.ollama_client import OllamaClient
from backend.resource_governor import ResourceGovernor
from backend.rules_engine import RulesEngine, WhitelistManager, create_simulated_event, enrich_event_context

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore

logger = logging.getLogger("talosguard.sentinel")
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

PROTECTED_PROCESS_NAMES: set[str] = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "sysmon64.exe",
    "sysmon.exe",
}


class SentinelEngine:
    """Background behavioral sentinel with Zero-Idle governor and deferred queue."""

    def __init__(self) -> None:
        self.db = TalosDatabase()
        self.whitelist = WhitelistManager()
        self.rules = RulesEngine(whitelist=self.whitelist)
        self.governor = ResourceGovernor()
        self.collector = EventCollector(db=self.db)
        self.ollama = OllamaClient()
        self.analyst = AIAnalyst(ollama_client=self.ollama)

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._event_timestamps: deque[float] = deque(maxlen=5000)
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._listeners_lock = threading.RLock()
        self._last_governor_snapshot: dict[str, Any] = self.governor.evaluate()
        self._last_poll_at: str | None = None
        self._running: bool = False
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=250)

    def add_listener(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._listeners_lock:
            if cb not in self._listeners:
                self._listeners.append(cb)

    def remove_listener(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._listeners_lock:
            if cb in self._listeners:
                self._listeners.remove(cb)

    @staticmethod
    def should_notify_user(alert: dict[str, Any]) -> bool:
        """Gate user-facing notifications/reports to HIGH or confident MEDIUM verdicts."""
        risk = str(alert.get("risk_level") or "").upper()
        try:
            confidence = int(alert.get("confidence") or 0)
        except (TypeError, ValueError):
            confidence = 0
        if risk == "HIGH":
            return True
        if risk == "MEDIUM" and confidence >= 75:
            return True
        return False

    def _emit_alert_hooks(self, alert: dict[str, Any]) -> None:
        """Invoke report_gen (Step 5) and notifier (Step 6) if available, plus listeners."""
        # Lazy hook: report_gen.py (Step 5)
        try:
            from backend import report_gen  # type: ignore

            if hasattr(report_gen, "record_alert_and_regenerate"):
                report_gen.record_alert_and_regenerate(alert)
        except ImportError:
            pass
        except Exception as exc:
            logger.warning("report_gen hook error: %s", exc)

        # Lazy hook: notifier.py (Step 6)
        try:
            from backend import notifier  # type: ignore

            if hasattr(notifier, "notify_alert"):
                notifier.notify_alert(alert)
        except ImportError:
            pass
        except Exception as exc:
            logger.warning("notifier hook error: %s", exc)

        with self._listeners_lock:
            for cb in list(self._listeners):
                try:
                    cb({"type": "new_alert", "alert": alert})
                except Exception:
                    pass

    def _events_per_minute(self) -> int:
        now = time.monotonic()
        while self._event_timestamps and (now - self._event_timestamps[0]) > 60.0:
            self._event_timestamps.popleft()
        return len(self._event_timestamps)

    def _record_recent_event(self, event: dict[str, Any]) -> None:
        """Store a compact event summary in the sliding correlation window."""
        compact = {
            "monotonic_ts": time.monotonic(),
            "utc_time": event.get("utc_time"),
            "event_id": event.get("event_id"),
            "process_id": event.get("process_id"),
            "process_guid": event.get("process_guid"),
            "image": event.get("image"),
            "parent_image": event.get("parent_image"),
            "command_line": event.get("command_line"),
            "object_name": event.get("object_name"),
            "target_filename": event.get("target_filename"),
            "target_object": event.get("target_object"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": event.get("destination_port"),
            "destination_hostname": event.get("destination_hostname"),
            "query_name": event.get("query_name"),
        }
        self._recent_events.append({k: v for k, v in compact.items() if v not in (None, "", 0)})

    def _get_correlated_events(
        self,
        event: dict[str, Any],
        window_seconds: float = 120.0,
        max_items: int = 5,
    ) -> list[dict[str, Any]]:
        """Return up to max_items recent events sharing GUID, PID, or Image within window_seconds."""
        now = time.monotonic()
        guid = str(event.get("process_guid") or "").strip().lower()
        pid = event.get("process_id")
        image = str(event.get("image") or "").strip().lower()

        matches: list[dict[str, Any]] = []
        for item in reversed(self._recent_events):
            ts = float(item.get("monotonic_ts") or 0.0)
            if now - ts > window_seconds:
                break
            item_guid = str(item.get("process_guid") or "").strip().lower()
            item_pid = item.get("process_id")
            item_image = str(item.get("image") or "").strip().lower()

            same_guid = bool(guid and item_guid and guid == item_guid)
            same_pid = bool(pid and item_pid and str(pid) == str(item_pid))
            same_image = bool(image and item_image and image == item_image)

            if same_guid or same_pid or same_image:
                cleaned = {k: v for k, v in item.items() if k != "monotonic_ts"}
                matches.append(cleaned)
                if len(matches) >= max_items:
                    break

        matches.reverse()
        return matches

    def process_single_event(
        self,
        event: dict[str, Any],
        is_simulated: bool = False,
        force_immediate_ai: bool = False,
    ) -> dict[str, Any] | None:
        """Run one event through RulesEngine and either enqueue or analyze immediately."""
        self._event_timestamps.append(time.monotonic())
        match = self.rules.evaluate(event)
        if not match.matched:
            self._record_recent_event(event)
            return None

        gov = self.governor.evaluate()
        if gov["paused"] and not force_immediate_ai:
            queue_id = self.db.enqueue_event(
                event=event,
                trigger_rule=match.trigger_rule,
                severity_hint=match.severity_hint,
                is_simulated=is_simulated,
            )
            self._record_recent_event(event)
            return {"queued": True, "queue_id": queue_id, "trigger_rule": match.trigger_rule}

        enrich_event_context(event)
        correlated = self._get_correlated_events(event)
        verdict = self.analyst.analyze(
            event=event,
            trigger_rule=match.trigger_rule,
            severity_hint=match.severity_hint,
            details=match.details,
            correlated_events=correlated,
        )
        self._record_recent_event(event)
        alert = self.db.insert_alert(
            event=event,
            trigger_rule=match.trigger_rule,
            verdict=verdict,
            is_simulated=is_simulated,
        )
        if self.should_notify_user(alert):
            self._emit_alert_hooks(alert)
        return alert

    def drain_pending_queue(self, max_items: int = 3) -> int:
        """Analyze queued suspicious events once the system returns to idle."""
        processed = 0
        batch = self.db.fetch_pending_batch(limit=max_items)
        for idx, item in enumerate(batch):
            gov = self.governor.evaluate()
            if gov["paused"]:
                break
            try:
                # Re-validate against live rules & hot-reloaded whitelist before invoking AI
                recheck = self.rules.evaluate(item["event"])
                if not recheck.matched:
                    self.db.mark_pending_done(int(item["id"]))
                    continue

                ev_payload = item["event"]
                enrich_event_context(ev_payload)
                correlated = self._get_correlated_events(ev_payload)
                ka = "30s" if idx < len(batch) - 1 else "0"
                verdict = self.analyst.analyze(
                    event=ev_payload,
                    trigger_rule=recheck.trigger_rule or item["trigger_rule"],
                    severity_hint=recheck.severity_hint or item["severity_hint"],
                    details=recheck.details or f"Evento analizzato dalla coda differita (regola {item['trigger_rule']})",
                    correlated_events=correlated,
                    keep_alive=ka,
                )
                alert = self.db.insert_alert(
                    event=ev_payload,
                    trigger_rule=recheck.trigger_rule or item["trigger_rule"],
                    verdict=verdict,
                    is_simulated=bool(item.get("is_simulated")),
                )
                self.db.mark_pending_done(int(item["id"]))
                if self.should_notify_user(alert):
                    self._emit_alert_hooks(alert)
                processed += 1
            except Exception as exc:
                self.db.mark_pending_failed(int(item["id"]), str(exc))
        return processed

    def simulate_event(self, scenario: str = "infostealer") -> dict[str, Any]:
        """Inject a safe simulated threat event through the complete pipeline."""
        sim_event = create_simulated_event(scenario=scenario)
        result = self.process_single_event(sim_event, is_simulated=True, force_immediate_ai=True)
        return result or {"error": "Evento simulato filtrato dalla whitelist."}

    def poll_once(self) -> dict[str, Any]:
        """Execute one full poll cycle (Governor -> Collector -> Rules -> Drain Queue)."""
        self._last_governor_snapshot = self.governor.evaluate()
        self._last_poll_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        events = self.collector.poll_all(max_per_channel=100)
        matched_count = 0
        for ev in events:
            res = self.process_single_event(ev, is_simulated=False, force_immediate_ai=False)
            if res is not None:
                matched_count += 1

        drained = 0
        if not self._last_governor_snapshot["paused"] and self.db.get_pending_count() > 0:
            drained = self.drain_pending_queue(max_items=2)

        return {
            "polled_events": len(events),
            "matched_events": matched_count,
            "drained_queue": drained,
        }

    def _run_loop(self) -> None:
        self._running = True
        logger.info("TalosGuard SentinelEngine avviato.")
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                logger.exception("Errore nel ciclo SentinelEngine: %s", exc)
            poll_sec = max(1, int(load_config()["governor"].get("poll_interval_seconds") or 2))
            self._stop_event.wait(poll_sec)
        self._running = False
        logger.info("TalosGuard SentinelEngine arrestato.")

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="TalosSentinelLoop", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def get_telemetry_snapshot(self, include_ollama: bool = False) -> dict[str, Any]:
        gov = self.governor.evaluate()
        self._last_governor_snapshot = gov
        counts = self.db.get_alert_counts()
        pending = self.db.get_pending_count()

        # Tray/UI status color logic: red on HIGH alert, yellow on paused, green on active
        if counts.get("HIGH", 0) > 0:
            sentinel_state = "alert"
        elif gov["paused"]:
            sentinel_state = "paused"
        else:
            sentinel_state = "active"

        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "running": self._running,
            "sentinel_state": sentinel_state,
            "last_poll_at": self._last_poll_at,
            "events_per_minute": self._events_per_minute(),
            "pending_queue_count": pending,
            "alert_counts": counts,
            "governor": gov,
            "channels": self.collector.channel_status,
            "cursors": self.db.get_all_cursors(),
            "ollama_activity": self.ollama.get_activity_snapshot(),
        }
        if include_ollama:
            payload["ollama"] = self.ollama.check_status()
        return payload


def terminate_process_safe(pid: int) -> dict[str, Any]:
    """Safely terminate a suspicious process by PID while protecting core Windows processes."""
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": f"PID {pid} protetto o non valido."}

    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            name = (proc.name() or "").lower()
            if name in PROTECTED_PROCESS_NAMES:
                return {"ok": False, "error": f"Processo di sistema protetto ({name}): terminazione bloccata."}
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except psutil.TimeoutExpired:
                proc.kill()
            return {"ok": True, "pid": pid, "name": name, "message": f"Processo {name} (PID {pid}) terminato."}
        except psutil.NoSuchProcess:
            return {"ok": False, "error": f"Il processo PID {pid} non e piu in esecuzione."}
        except psutil.AccessDenied:
            return {"ok": False, "error": f"Permessi insufficienti per terminare PID {pid}."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    # Fallback without psutil
    proc = subprocess.run(
        ["taskkill", "/PID", str(pid), "/F"],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode == 0:
        return {"ok": True, "pid": pid, "message": f"PID {pid} terminato."}
    return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip() or f"taskkill rc={proc.returncode}"}
