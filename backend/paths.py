"""Dynamic path resolution for TalosGuard (zero hardcoded paths)."""

from __future__ import annotations

import sys
from pathlib import Path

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

# Core project directories
BACKEND_DIR: Path = BUNDLE_DIR / "backend"
FRONTEND_DIR: Path = BUNDLE_DIR / "frontend"
DESKTOP_DIR: Path = BUNDLE_DIR / "desktop"
INSTALLER_DIR: Path = ROOT_DIR / "installer"
DATA_DIR: Path = ROOT_DIR / "data"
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
