"""Thread-safe SQLite storage (WAL mode) for cursors, pending queue, and alerts."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from backend.paths import DB_PATH, ensure_runtime_dirs


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class TalosDatabase:
    """Manages SQLite persistence with WAL mode and thread-safe access."""

    def __init__(self, db_path: Path | None = None) -> None:
        ensure_runtime_dirs()
        self.db_path = db_path or DB_PATH
        self._lock = threading.RLock()
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS collector_cursors (
                    channel TEXT PRIMARY KEY,
                    last_record_id INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pending_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    record_id INTEGER NOT NULL DEFAULT 0,
                    trigger_rule TEXT NOT NULL,
                    severity_hint TEXT NOT NULL DEFAULT 'MEDIUM',
                    process_image TEXT NOT NULL DEFAULT '',
                    process_id INTEGER NOT NULL DEFAULT 0,
                    process_guid TEXT NOT NULL DEFAULT '',
                    event_json TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    error TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_pending_status
                    ON pending_queue(status, id);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    record_id INTEGER NOT NULL DEFAULT 0,
                    trigger_rule TEXT NOT NULL,
                    process_image TEXT NOT NULL DEFAULT '',
                    process_name TEXT NOT NULL DEFAULT '',
                    process_id INTEGER NOT NULL DEFAULT 0,
                    process_guid TEXT NOT NULL DEFAULT '',
                    command_line TEXT NOT NULL DEFAULT '',
                    target_object TEXT NOT NULL DEFAULT '',
                    destination_ip TEXT NOT NULL DEFAULT '',
                    destination_port INTEGER NOT NULL DEFAULT 0,
                    risk_level TEXT NOT NULL,
                    confidence INTEGER NOT NULL DEFAULT 0,
                    category TEXT NOT NULL DEFAULT '',
                    summary_it TEXT NOT NULL DEFAULT '',
                    technical_reason TEXT NOT NULL DEFAULT '',
                    recommended_action TEXT NOT NULL DEFAULT '',
                    ai_model TEXT NOT NULL DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    whitelisted INTEGER NOT NULL DEFAULT 0,
                    raw_event_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_created
                    ON alerts(id DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_risk
                    ON alerts(risk_level);
                """
            )

    # ------------------------------------------------------------------
    # Collector Cursors
    # ------------------------------------------------------------------
    def get_cursor(self, channel: str) -> int | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT last_record_id FROM collector_cursors WHERE channel = ?",
                (channel,),
            ).fetchone()
            return int(row["last_record_id"]) if row else None

    def set_cursor(self, channel: str, record_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO collector_cursors(channel, last_record_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(channel) DO UPDATE SET
                    last_record_id = excluded.last_record_id,
                    updated_at = excluded.updated_at
                """,
                (channel, int(record_id), _utc_now()),
            )

    def get_all_cursors(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT channel, last_record_id FROM collector_cursors").fetchall()
            return {str(r["channel"]): int(r["last_record_id"]) for r in rows}

    # ------------------------------------------------------------------
    # Pending Queue (for deferred AI analysis during gaming/high load)
    # ------------------------------------------------------------------
    def enqueue_event(
        self,
        event: dict[str, Any],
        trigger_rule: str,
        severity_hint: str = "MEDIUM",
        is_simulated: bool = False,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO pending_queue (
                    created_at, channel, event_id, record_id, trigger_rule,
                    severity_hint, process_image, process_id, process_guid,
                    event_json, is_simulated, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                """,
                (
                    _utc_now(),
                    str(event.get("channel") or "Unknown"),
                    int(event.get("event_id") or 0),
                    int(event.get("record_id") or 0),
                    trigger_rule,
                    severity_hint,
                    str(event.get("image") or ""),
                    int(event.get("process_id") or 0),
                    str(event.get("process_guid") or ""),
                    json.dumps(event, ensure_ascii=False),
                    1 if is_simulated else 0,
                ),
            )
            return int(cur.lastrowid)

    def fetch_pending_batch(self, limit: int = 5) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM pending_queue
                WHERE status = 'pending'
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["event"] = json.loads(d["event_json"])
                except Exception:
                    d["event"] = {}
                items.append(d)
            return items

    def mark_pending_done(self, item_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_queue WHERE id = ?", (item_id,))

    def mark_pending_failed(self, item_id: int, error: str, max_attempts: int = 3) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT attempts FROM pending_queue WHERE id = ?", (item_id,)).fetchone()
            attempts = (int(row["attempts"]) if row else 0) + 1
            new_status = "failed" if attempts >= max_attempts else "pending"
            conn.execute(
                "UPDATE pending_queue SET attempts = ?, status = ?, error = ? WHERE id = ?",
                (attempts, new_status, error[:500], item_id),
            )

    def get_pending_count(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM pending_queue WHERE status = 'pending'").fetchone()
            return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def insert_alert(
        self,
        event: dict[str, Any],
        trigger_rule: str,
        verdict: dict[str, Any],
        is_simulated: bool = False,
    ) -> dict[str, Any]:
        image = str(event.get("image") or "")
        proc_name = Path(image).name if image else str(event.get("process_name") or "unknown")
        target = str(
            event.get("target_object")
            or event.get("object_name")
            or event.get("target_filename")
            or event.get("query_name")
            or ""
        )
        created_at = _utc_now()

        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    created_at, channel, event_id, record_id, trigger_rule,
                    process_image, process_name, process_id, process_guid,
                    command_line, target_object, destination_ip, destination_port,
                    risk_level, confidence, category, summary_it,
                    technical_reason, recommended_action, ai_model,
                    is_simulated, whitelisted, raw_event_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    created_at,
                    str(event.get("channel") or "Unknown"),
                    int(event.get("event_id") or 0),
                    int(event.get("record_id") or 0),
                    trigger_rule,
                    image,
                    proc_name,
                    int(event.get("process_id") or 0),
                    str(event.get("process_guid") or ""),
                    str(event.get("command_line") or ""),
                    target,
                    str(event.get("destination_ip") or ""),
                    int(event.get("destination_port") or 0),
                    str(verdict.get("risk_level") or "MEDIUM").upper(),
                    int(verdict.get("confidence") or 50),
                    str(verdict.get("category") or "Suspicious Activity"),
                    str(verdict.get("summary_it") or ""),
                    str(verdict.get("technical_reason") or ""),
                    str(verdict.get("recommended_action") or ""),
                    str(verdict.get("ai_model") or ""),
                    1 if is_simulated else 0,
                    json.dumps(event, ensure_ascii=False),
                ),
            )
            alert_id = int(cur.lastrowid)
        return self.get_alert(alert_id) or {"id": alert_id}

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(row) if row else None

    def list_alerts(self, limit: int = 100, risk_level: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if risk_level:
                rows = conn.execute(
                    "SELECT * FROM alerts WHERE risk_level = ? ORDER BY id DESC LIMIT ?",
                    (risk_level.upper(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def mark_alert_whitelisted(self, alert_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE alerts SET whitelisted = 1 WHERE id = ?", (alert_id,))
            return cur.rowcount > 0

    def clear_alerts(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM alerts")
            conn.execute("DELETE FROM pending_queue WHERE status = 'pending'")
            return cur.rowcount

    def get_alert_counts(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM alerts WHERE whitelisted = 0 GROUP BY risk_level"
            ).fetchall()
            counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "TOTAL": 0}
            for r in rows:
                lvl = str(r["risk_level"]).upper()
                cnt = int(r["cnt"])
                if lvl in counts:
                    counts[lvl] = cnt
                    counts["TOTAL"] += cnt
            return counts
