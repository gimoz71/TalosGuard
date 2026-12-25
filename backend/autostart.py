"""Windows logon auto-start management via elevated Scheduled Task."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from backend.paths import IS_FROZEN, ROOT_DIR

TASK_NAME = "TalosGuard_AutoStart"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _startup_command() -> str:
    """Return the executable command string used for the Scheduled Task."""
    if IS_FROZEN:
        return f'"{Path(sys.executable).resolve()}"'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = pythonw if pythonw.is_file() else Path(sys.executable)
    script = ROOT_DIR / "desktop" / "run_talosguard.py"
    return f'"{exe}" "{script}"'


def _run_schtasks(args: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    if os.name != "nt":
        return 1, "", "Non-Windows OS"
    try:
        proc = subprocess.run(
            ["schtasks.exe", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except Exception as exc:
        return 1, "", str(exc)


def is_autostart_enabled() -> bool:
    """Return True if the TalosGuard_AutoStart scheduled task exists."""
    rc, _, _ = _run_schtasks(["/query", "/tn", TASK_NAME])
    return rc == 0


def set_autostart_enabled(enabled: bool) -> dict[str, Any]:
    """Create or remove the TalosGuard_AutoStart scheduled task."""
    if enabled:
        cmd = _startup_command()
        rc, _, err = _run_schtasks(
            ["/create", "/tn", TASK_NAME, "/tr", cmd, "/sc", "onlogon", "/rl", "highest", "/f"]
        )
        if rc != 0:
            return {
                "ok": False,
                "enabled": is_autostart_enabled(),
                "error": err or f"Errore schtasks (codice {rc}). Verifica i privilegi amministratore.",
            }
        return {"ok": True, "enabled": True, "task_name": TASK_NAME}

    if not is_autostart_enabled():
        return {"ok": True, "enabled": False, "task_name": TASK_NAME}

    rc, _, err = _run_schtasks(["/delete", "/tn", TASK_NAME, "/f"])
    if rc != 0:
        return {
            "ok": False,
            "enabled": is_autostart_enabled(),
            "error": err or f"Impossibile rimuovere il task (codice {rc}). Verifica i privilegi amministratore.",
        }
    return {"ok": True, "enabled": False, "task_name": TASK_NAME}
