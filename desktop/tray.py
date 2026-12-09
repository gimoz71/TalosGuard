"""Dynamic Windows System Tray icon (Green / Yellow / Red) for TalosGuard."""

from __future__ import annotations

import logging
import threading
import webbrowser
from typing import Any, Callable

from backend.paths import ALERTS_REPORT_PATH
from backend.resource_governor import ResourceGovernor

try:
    import pystray
    from PIL import Image, ImageDraw
except ImportError:
    pystray = None  # type: ignore
    Image = None  # type: ignore
    ImageDraw = None  # type: ignore

logger = logging.getLogger("talosguard.tray")

STATE_COLORS = {
    "active": ("#10b981", "#064e3b", "TalosGuard — Sentinella Attiva (Zero-Idle)"),
    "paused": ("#f59e0b", "#78350f", "TalosGuard — In Pausa (Gaming / Carico Alto)"),
    "alert": ("#ef4444", "#7f1d1d", "TalosGuard — ALERT RILEVATO (Controlla Cruscotto)"),
}


def create_shield_icon(state: str = "active"):
    """Draw a crisp 64x64 shield icon colored according to sentinel state."""
    if Image is None or ImageDraw is None:
        return None

    fill_hex, border_hex, _ = STATE_COLORS.get(state, STATE_COLORS["active"])
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer shield polygon
    shield = [(32, 4), (56, 14), (52, 40), (32, 60), (12, 40), (8, 14)]
    draw.polygon(shield, fill=fill_hex, outline=border_hex)

    # Inner dark emblem + center indicator dot
    inner = [(32, 13), (47, 20), (44, 37), (32, 50), (20, 37), (17, 20)]
    draw.polygon(inner, fill="#0b1220")
    draw.ellipse((25, 24, 39, 38), fill=fill_hex)
    return img


class TalosTrayIcon:
    """Manages the System Tray icon, live status color polling, and quick actions."""

    def __init__(
        self,
        get_state_fn: Callable[[], str],
        on_open_ui: Callable[[], None],
        on_simulate: Callable[[], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._get_state = get_state_fn
        self._on_open_ui = on_open_ui
        self._on_simulate = on_simulate
        self._on_exit = on_exit

        self._icon: Any = None
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._tray_thread: threading.Thread | None = None
        self._current_state = "active"

    @property
    def available(self) -> bool:
        return pystray is not None and Image is not None

    def _open_report(self, _icon=None, _item=None) -> None:
        if ALERTS_REPORT_PATH.is_file():
            webbrowser.open(ALERTS_REPORT_PATH.as_uri())
        else:
            self._on_open_ui()

    def _set_profile(self, profile_name: str) -> None:
        try:
            ResourceGovernor.apply_profile(profile_name)
        except Exception as exc:
            logger.warning("Impossibile cambiare profilo da tray: %s", exc)

    def _handle_exit(self, _icon=None, _item=None) -> None:
        self.stop()
        self._on_exit()

    def _build_menu(self) -> Any:
        if pystray is None:
            return None
        return pystray.Menu(
            pystray.MenuItem("Apri Cruscotto TalosGuard", lambda _i, _m: self._on_open_ui(), default=True),
            pystray.MenuItem("Apri Report Storico HTML", self._open_report),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Simula Evento Test (Infostealer)", lambda _i, _m: self._on_simulate()),
            pystray.MenuItem(
                "Profilo Risorse",
                pystray.Menu(
                    pystray.MenuItem("Auto-Adattivo", lambda _i, _m: self._set_profile("Auto-Adattivo")),
                    pystray.MenuItem("Eco / Gaming", lambda _i, _m: self._set_profile("Eco / Gaming")),
                    pystray.MenuItem("Bilanciato", lambda _i, _m: self._set_profile("Bilanciato")),
                    pystray.MenuItem("Deep Audit", lambda _i, _m: self._set_profile("Deep Audit")),
                ),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Esci da TalosGuard", self._handle_exit),
        )

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                new_state = self._get_state() or "active"
                if (
                    new_state != self._current_state
                    and self._icon is not None
                    and getattr(self._icon, "visible", False)
                ):
                    self._current_state = new_state
                    _, _, title = STATE_COLORS.get(new_state, STATE_COLORS["active"])
                    self._icon.icon = create_shield_icon(new_state)
                    self._icon.title = title
            except Exception:
                pass
            self._stop_event.wait(3.0)

    def start_background(self) -> bool:
        if not self.available or pystray is None:
            logger.info("pystray/Pillow non disponibili: System Tray disabilitata.")
            return False

        self._stop_event.clear()
        _, _, title = STATE_COLORS["active"]
        self._icon = pystray.Icon(
            "TalosGuard",
            create_shield_icon("active"),
            title=title,
            menu=self._build_menu(),
        )
        self._tray_thread = threading.Thread(target=self._icon.run, name="TalosTray", daemon=True)
        self._tray_thread.start()

        self._poll_thread = threading.Thread(target=self._poll_loop, name="TalosTrayPoll", daemon=True)
        self._poll_thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None
