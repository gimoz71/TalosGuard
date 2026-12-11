"""Dynamic path resolution for TalosGuard (zero hardcoded paths)."""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

# Frozen PyInstaller detection (--onefile / --onedir)
IS_FROZEN: bool = bool(getattr(sys, "frozen", False))

# Writable runtime root: next to TalosGuard.exe when frozen, or project root in dev mode
ROOT_DIR: Path = (
    Path(sys.executable).resolve().parent
    if IS_FROZEN
    else Path(__file__).resolve().parent.parent
)

# Read-only bundled assets directory (_MEIPASS in --onefile, or ROOT_DIR in dev)
BUNDLE_DIR: Path = Path(getattr(sys, "_MEIPASS", ROOT_DIR))

def get_machine_id() -> str:
    """Return a stable, filesystem-safe per-machine identifier (COMPUTERNAME + MachineGuid hash)."""
    comp = re.sub(r"[^A-Za-z0-9._-]+", "_", os.environ.get("COMPUTERNAME") or "PC").strip("_") or "PC"
    guid = ""
    if winreg is not None and os.name == "nt":
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "MachineGuid")
                guid = str(val).strip()
        except OSError:
            pass
    if not guid:
        guid = f"{comp}-{os.environ.get('PROCESSOR_IDENTIFIER', '')}"
    short_hash = hashlib.sha256(guid.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{comp[:24]}-{short_hash}"


MACHINE_ID: str = get_machine_id()

# Core project directories
BACKEND_DIR: Path = BUNDLE_DIR / "backend"
FRONTEND_DIR: Path = BUNDLE_DIR / "frontend"
DESKTOP_DIR: Path = BUNDLE_DIR / "desktop"
INSTALLER_DIR: Path = ROOT_DIR / "installer"
DATA_ROOT_DIR: Path = ROOT_DIR / "data"
MACHINES_DIR: Path = DATA_ROOT_DIR / "machines"
DATA_DIR: Path = MACHINES_DIR / MACHINE_ID
TOOLS_DIR: Path = ROOT_DIR / "tools"
SYSMON_DIR: Path = TOOLS_DIR / "sysmon"
RUNTIME_DIR: Path = ROOT_DIR / "runtime"
EMBED_PYTHON_DIR: Path = RUNTIME_DIR / "python"
VENV_DIR: Path = ROOT_DIR / ".venv"

# Runtime data & generated artifact files
HARDWARE_PROFILE_PATH: Path = DATA_DIR / "hardware_profile.json"
CONFIG_PATH: Path = DATA_DIR / "config.json"
DB_PATH: Path = DATA_DIR / "talosguard.db"
WHITELIST_PATH: Path = DATA_DIR / "whitelist.txt"
ALERTS_LOG_PATH: Path = DATA_DIR / "alerts_log.md"
ALERTS_REPORT_PATH: Path = DATA_DIR / "alerts_report.html"
SYSMON_CONFIG_PATH: Path = SYSMON_DIR / "talosguard_anti_infostealer.xml"


def ensure_runtime_dirs() -> None:
    """Create runtime directories if they do not yet exist."""
    for directory in (DATA_DIR, TOOLS_DIR, SYSMON_DIR, RUNTIME_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def get_venv_python(windowless: bool = False) -> Path:
    """Return the path to the isolated .venv Python executable, or current sys.executable."""
    exe_name = "pythonw.exe" if windowless else "python.exe"
    candidate = VENV_DIR / "Scripts" / exe_name
    if candidate.exists():
        return candidate
    if windowless:
        fallback = Path(sys.executable).with_name("pythonw.exe")
        if fallback.exists():
            return fallback
    return Path(sys.executable)
