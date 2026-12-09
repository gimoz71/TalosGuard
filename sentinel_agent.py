"""Silent background sentinel entrypoint for pythonw.exe / Windows Task Scheduler."""

from __future__ import annotations

import logging
import signal
import sys
import time
from logging.handlers import RotatingFileHandler

from backend.ollama_client import OllamaClient
from backend.paths import DATA_DIR, ensure_runtime_dirs
from backend.sentinel_core import SentinelEngine


def _configure_logging() -> None:
    ensure_runtime_dirs()
    log_path = DATA_DIR / "sentinel.log"
    handler = RotatingFileHandler(
        str(log_path),
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler.setFormatter(formatter)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    root_logger.addHandler(handler)


def main() -> int:
    _configure_logging()
    logger = logging.getLogger("talosguard.agent")
    engine = SentinelEngine()
    ollama_res = OllamaClient().ensure_server_running()
    managed_ollama_pid = ollama_res.get("pid") if ollama_res.get("started_by_us") else None
    logger.info("Stato Ollama all'avvio: %s", ollama_res)

    def _cleanup() -> None:
        engine.stop()
        if managed_ollama_pid:
            OllamaClient.stop_managed_server(int(managed_ollama_pid))

    def _handle_stop(_signum, _frame):
        logger.info("Segnale di arresto ricevuto.")
        _cleanup()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    engine.start()
    try:
        while True:
            time.sleep(5.0)
    except KeyboardInterrupt:
        _cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
