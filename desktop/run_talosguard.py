"""Desktop application launcher for TalosGuard (FastAPI + pywebview + System Tray)."""

from __future__ import annotations

import argparse
import logging
import multiprocessing
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from typing import Any

# Ensure workspace root is on sys.path regardless of CWD
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    import uvicorn
except ImportError:
    uvicorn = None  # type: ignore

from backend.config import load_config
from backend.main import app as fastapi_app
from backend.main import engine as sentinel_engine
from backend.ollama_client import OllamaClient
from backend.paths import DATA_DIR, ensure_runtime_dirs
from backend.toast_action import handle_action_uri, register_protocol
from desktop.tray import TalosTrayIcon

try:
    import webview
except ImportError:
    webview = None  # type: ignore

logger = logging.getLogger("talosguard.desktop")


def _configure_logging() -> None:
    ensure_runtime_dirs()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(str(DATA_DIR / "desktop.log"), encoding="utf-8"),
        ],
    )


def _is_server_up(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=1.2) as resp:
            return resp.status == 200
    except Exception:
        return False


def _wait_for_server(url: str, timeout: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_server_up(url):
            return True
        time.sleep(0.25)
    return False


class TalosDesktopApp:
    """Coordinates embedded Uvicorn server, System Tray icon, and pywebview/browser window."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8765, use_browser: bool = False, no_gui: bool = False) -> None:
        self.host = host
        self.port = port
        self.url = f"http://{host}:{port}"
        self.use_browser = use_browser
        self.no_gui = no_gui

        self._server: Any = None
        self._server_thread: threading.Thread | None = None
        self._window: Any = None
        self._tray: TalosTrayIcon | None = None
        self._managed_ollama_pid: int | None = None
        self._exiting = threading.Event()

    def _start_uvicorn(self) -> None:
        if uvicorn is None:
            raise RuntimeError(
                "Modulo 'uvicorn' non trovato. Esegui prima Install_TalosGuard.bat per creare l'ambiente .venv."
            )

        class _ThreadedUvicornServer(uvicorn.Server):
            def install_signal_handlers(self) -> None:
                # Signal handlers cannot be installed from a background thread on Windows
                return

        config = uvicorn.Config(
            fastapi_app,
            host=self.host,
            port=self.port,
            log_level="warning",
            access_log=False,
            log_config=None,
        )
        self._server = _ThreadedUvicornServer(config)
        self._server_thread = threading.Thread(target=self._server.run, name="TalosUvicorn", daemon=True)
        self._server_thread.start()

    def _get_sentinel_state(self) -> str:
        try:
            snap = sentinel_engine.get_telemetry_snapshot(include_ollama=False)
            return str(snap.get("sentinel_state") or "active")
        except Exception:
            return "active"

    def open_ui(self) -> None:
        if self._window is not None:
            try:
                self._window.show()
                self._window.restore()
                return
            except Exception:
                pass
        webbrowser.open(self.url)

    def trigger_simulation(self) -> None:
        threading.Thread(
            target=sentinel_engine.simulate_event,
            kwargs={"scenario": "infostealer"},
            daemon=True,
        ).start()

    def shutdown(self) -> None:
        if self._exiting.is_set():
            return
        self._exiting.set()
        if self._tray is not None:
            self._tray.stop()
        if self._window is not None:
            try:
                self._window.destroy()
            except Exception:
                pass
        if self._server is not None:
            self._server.should_exit = True
        sentinel_engine.stop()
        if self._managed_ollama_pid:
            stopped = OllamaClient.stop_managed_server(self._managed_ollama_pid)
            logger.info("Ollama gestito (PID %s) arrestato -> %s", self._managed_ollama_pid, stopped)
            self._managed_ollama_pid = None

    def run(self) -> int:
        _configure_logging()

        # Register HKCU sysmonai:// custom URI protocol silently on startup
        proto_res = register_protocol()
        logger.info("Protocollo sysmonai:// -> %s", proto_res)

        # If an instance is already running on the same port, simply focus/open the UI
        if _is_server_up(self.url):
            logger.info("Istanza TalosGuard gia attiva su %s; apertura interfaccia.", self.url)
            webbrowser.open(self.url)
            return 0

        self._start_uvicorn()
        if not _wait_for_server(self.url, timeout=15.0):
            logger.error("Timeout avvio server FastAPI su %s", self.url)
            return 1

        def _ensure_ollama_bg() -> None:
            res = OllamaClient().ensure_server_running()
            if not self._exiting.is_set() and res.get("started_by_us") and res.get("pid"):
                self._managed_ollama_pid = int(res["pid"])
            logger.info("Avvio automatico Ollama -> %s", res)

        threading.Thread(target=_ensure_ollama_bg, name="TalosOllamaBoot", daemon=True).start()

        self._tray = TalosTrayIcon(
            get_state_fn=self._get_sentinel_state,
            on_open_ui=self.open_ui,
            on_simulate=self.trigger_simulation,
            on_exit=self.shutdown,
        )
        tray_started = self._tray.start_background()

        if self.no_gui:
            logger.info("Modalita headless (--no-gui) attiva su %s", self.url)
            try:
                while not self._exiting.is_set():
                    time.sleep(0.5)
            except KeyboardInterrupt:
                self.shutdown()
            return 0

        if not self.use_browser and webview is not None:
            try:
                self._window = webview.create_window(
                    title="TalosGuard — Sentinella AI Anti-Infostealer",
                    url=self.url,
                    width=1280,
                    height=820,
                    min_size=(960, 640),
                    background_color="#080c14",
                )

                def _hide_to_tray() -> None:
                    if self._window is not None:
                        try:
                            self._window.hide()
                        except Exception:
                            pass

                def _on_minimized() -> None:
                    desktop_cfg = load_config().get("desktop") or {}
                    minimize_to_tray = bool(desktop_cfg.get("minimize_to_tray", True))
                    if tray_started and minimize_to_tray and not self._exiting.is_set():
                        _hide_to_tray()

                def _on_closing() -> bool:
                    # Hide to System Tray when user closes the window, if close_to_tray is enabled
                    desktop_cfg = load_config().get("desktop") or {}
                    close_to_tray = bool(desktop_cfg.get("close_to_tray", True))
                    if tray_started and close_to_tray and not self._exiting.is_set():
                        _hide_to_tray()
                        return False
                    return True

                if self._window is not None:
                    self._window.events.minimized += _on_minimized
                    self._window.events.closing += _on_closing
                webview.start(debug=False)
                self.shutdown()
                return 0
            except Exception as exc:
                logger.warning("pywebview non disponibile o errore WebView2 (%s): fallback al browser.", exc)
                self._window = None

        # Automatic fallback to default system browser while keeping server & tray alive
        webbrowser.open(self.url)
        try:
            while not self._exiting.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.shutdown()
        return 0


def main() -> int:
    multiprocessing.freeze_support()
    parser = argparse.ArgumentParser(description="TalosGuard Desktop Launcher")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--browser", action="store_true", help="Apri nel browser predefinito invece di pywebview")
    parser.add_argument("--no-gui", action="store_true", help="Avvia solo backend + System Tray")
    parser.add_argument("--toast-action", default=None, help="Esegue un URI sysmonai:// ed esce")
    args = parser.parse_args()

    if args.toast_action:
        res = handle_action_uri(args.toast_action)
        return 0 if res.get("ok") else 1

    app = TalosDesktopApp(
        host=args.host,
        port=args.port,
        use_browser=args.browser,
        no_gui=args.no_gui,
    )
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
