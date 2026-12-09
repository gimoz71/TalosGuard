"""On-demand manual launcher for external DFIR tools (e.g. Velociraptor GUI)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from backend.config import load_config, update_config
from backend.paths import TOOLS_DIR, ensure_runtime_dirs
from backend.rules_engine import WhitelistManager

DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
DFIR_DIR = TOOLS_DIR / "dfir"


def find_velociraptor_executable() -> Path | None:
    """Locate Velociraptor binary from config or tools/dfir/."""
    cfg = load_config().get("dfir") or {}
    configured = str(cfg.get("velociraptor_path") or "").strip()
    if configured:
        p = Path(configured)
        if p.is_file():
            return p

    if DFIR_DIR.is_dir():
        for item in sorted(DFIR_DIR.iterdir()):
            if item.is_file() and "velociraptor" in item.name.lower() and item.suffix.lower() == ".exe":
                return item
    return None


def get_dfir_status() -> dict[str, Any]:
    ensure_runtime_dirs()
    DFIR_DIR.mkdir(parents=True, exist_ok=True)
    exe = find_velociraptor_executable()
    cfg = load_config().get("dfir") or {}
    return {
        "available": exe is not None,
        "executable_path": str(exe) if exe else str(cfg.get("velociraptor_path") or ""),
        "dfir_dir": str(DFIR_DIR),
        "args": cfg.get("velociraptor_args") or ["gui"],
    }


def configure_dfir(velociraptor_path: str, args: list[str] | None = None) -> dict[str, Any]:
    patch: dict[str, Any] = {"velociraptor_path": velociraptor_path.strip()}
    if args is not None:
        patch["velociraptor_args"] = args
    update_config({"dfir": patch})
    if velociraptor_path.strip():
        WhitelistManager().add_entry(velociraptor_path.strip())
    return get_dfir_status()


def launch_velociraptor_gui() -> dict[str, Any]:
    """Launch Velociraptor manually on-demand in local GUI mode and ensure it is whitelisted."""
    exe = find_velociraptor_executable()
    if exe is None:
        return {
            "ok": False,
            "error": (
                f"Binario Velociraptor non trovato. Inserisci velociraptor*.exe in '{DFIR_DIR}' "
                "oppure imposta il percorso nelle impostazioni DFIR."
            ),
        }

    # Ensure Velociraptor path is whitelisted so forensic collection doesn't trigger self-alerts
    WhitelistManager().add_entry(str(exe))
    cfg = load_config().get("dfir") or {}
    args = cfg.get("velociraptor_args") or ["gui"]

    try:
        proc = subprocess.Popen(
            [str(exe), *[str(a) for a in args]],
            cwd=str(exe.parent),
            creationflags=DETACHED_PROCESS,
        )
        return {
            "ok": True,
            "pid": proc.pid,
            "executable_path": str(exe),
            "args": args,
            "message": "Velociraptor GUI avviato on-demand (percorso aggiunto in whitelist).",
        }
    except Exception as exc:
        return {"ok": False, "error": f"Errore avvio Velociraptor: {exc}"}
