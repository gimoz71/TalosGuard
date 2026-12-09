"""Custom Windows URI protocol (sysmonai://) registrar and persistent CTA action handler."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import urllib.parse
import urllib.request
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

# Ensure project root is importable when invoked directly by Windows shell protocol handler
_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from backend.database import TalosDatabase
from backend.paths import ALERTS_REPORT_PATH, DATA_DIR, IS_FROZEN, ensure_runtime_dirs, get_venv_python
from backend.report_gen import clear_log_and_report
from backend.rules_engine import WhitelistManager

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

PROTOCOL_SCHEME = "sysmonai"
DASHBOARD_URL = "http://127.0.0.1:8765"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _get_logger() -> logging.Logger:
    logger = logging.getLogger("talosguard.toast_action")
    if not logger.handlers:
        ensure_runtime_dirs()
        handler = RotatingFileHandler(
            str(DATA_DIR / "toast_action.log"),
            maxBytes=1024 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
    return logger


# ------------------------------------------------------------------
# HKCU Registry Registration (No Admin Required)
# ------------------------------------------------------------------
def register_protocol(pythonw_path: Path | None = None) -> dict[str, Any]:
    """Register HKCU\\Software\\Classes\\sysmonai for both frozen EXE and Python modes."""
    if winreg is None or os.name != "nt":
        return {"ok": False, "error": "Registrazione protocollo supportata solo su Windows."}

    if IS_FROZEN and pythonw_path is None:
        exe = Path(sys.executable).resolve()
        command = f'"{exe}" --toast-action "%1"'
    else:
        exe = pythonw_path or get_venv_python(windowless=True)
        script = Path(__file__).resolve()
        command = f'"{exe}" "{script}" "%1"'

    try:
        base_key_path = rf"Software\Classes\{PROTOCOL_SCHEME}"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base_key_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "URL:TalosGuard Action Protocol")
            winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key_path}\DefaultIcon") as icon_key:
            winreg.SetValueEx(icon_key, "", 0, winreg.REG_SZ, f'"{exe}",0')

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key_path}\shell\open\command") as cmd_key:
            winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, command)

        return {
            "ok": True,
            "scheme": PROTOCOL_SCHEME,
            "command": command,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def is_protocol_registered() -> dict[str, Any]:
    """Check whether HKCU\\Software\\Classes\\sysmonai is registered."""
    if winreg is None or os.name != "nt":
        return {"registered": False, "command": None}
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            rf"Software\Classes\{PROTOCOL_SCHEME}\shell\open\command",
        ) as key:
            cmd, _ = winreg.QueryValueEx(key, "")
            return {"registered": True, "command": str(cmd)}
    except OSError:
        return {"registered": False, "command": None}


# ------------------------------------------------------------------
# URI Parsing & Execution
# ------------------------------------------------------------------
def parse_action_uri(uri: str) -> dict[str, Any]:
    """Parse a sysmonai://<action>?... URI into normalized action + params."""
    raw = (uri or "").strip().strip('"')
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    action = (parsed.netloc or parsed.path.lstrip("/")).strip("/").lower()
    query_map = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    params = {k.lower(): v[0] for k, v in query_map.items() if v}
    return {
        "scheme": scheme,
        "action": action,
        "params": params,
        "raw": raw,
    }


def _is_dashboard_reachable(url: str = DASHBOARD_URL) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=1.5) as resp:
            return resp.status == 200
    except Exception:
        return False


def _open_folder_target(path_str: str) -> dict[str, Any]:
    cleaned = path_str.strip().strip('"')
    if not cleaned:
        return {"ok": False, "error": "Percorso cartella vuoto."}

    target = Path(cleaned)
    if target.is_file():
        subprocess.Popen(["explorer.exe", f"/select,{target}"], creationflags=CREATE_NO_WINDOW)
        return {"ok": True, "opened": str(target), "mode": "select_file"}
    if target.is_dir():
        subprocess.Popen(["explorer.exe", str(target)], creationflags=CREATE_NO_WINDOW)
        return {"ok": True, "opened": str(target), "mode": "open_dir"}
    if target.parent.is_dir():
        subprocess.Popen(["explorer.exe", str(target.parent)], creationflags=CREATE_NO_WINDOW)
        return {"ok": True, "opened": str(target.parent), "mode": "open_parent"}
    return {"ok": False, "error": f"Percorso non trovato: {cleaned}"}


def handle_action_uri(
    uri: str,
    *,
    dry_run: bool = False,
    db: TalosDatabase | None = None,
    whitelist: WhitelistManager | None = None,
    log_path: Path | None = None,
    report_path: Path | None = None,
) -> dict[str, Any]:
    """Execute a sysmonai:// action (whitelist, folder, stato, clear)."""
    logger = _get_logger()
    parsed = parse_action_uri(uri)

    if parsed["scheme"] != PROTOCOL_SCHEME:
        return {"ok": False, "error": f"Schema URI non supportato: {parsed['scheme']}"}

    action = parsed["action"]
    params = parsed["params"]
    logger.info("URI ricevuto: action=%s params=%s dry_run=%s", action, params, dry_run)

    if action == "whitelist":
        entry = (params.get("entry") or params.get("target") or params.get("value") or "").strip()
        if not entry:
            return {"ok": False, "action": action, "error": "Parametro 'entry' mancante."}
        wl = whitelist or WhitelistManager()
        added = wl.add_entry(entry)
        logger.info("Whitelist aggiornata: entry=%s added=%s", entry, added)
        return {"ok": True, "action": action, "entry": entry, "added": added}

    if action == "folder":
        target_path = (params.get("path") or params.get("target") or "").strip()
        if not target_path:
            return {"ok": False, "action": action, "error": "Parametro 'path' mancante."}
        if dry_run:
            return {"ok": True, "action": action, "path": target_path, "dry_run": True}
        res = _open_folder_target(target_path)
        return {"action": action, **res}

    if action == "stato":
        if dry_run:
            return {"ok": True, "action": action, "url": DASHBOARD_URL, "dry_run": True}
        if _is_dashboard_reachable():
            webbrowser.open(DASHBOARD_URL)
            return {"ok": True, "action": action, "opened": DASHBOARD_URL}
        rep = report_path or ALERTS_REPORT_PATH
        if rep.is_file():
            webbrowser.open(rep.as_uri())
            return {"ok": True, "action": action, "opened": str(rep)}
        return {"ok": False, "action": action, "error": "Cruscotto non attivo e report HTML assente."}

    if action == "clear":
        database = db or TalosDatabase()
        deleted = database.clear_alerts()
        clear_log_and_report(log_path=log_path, report_path=report_path)
        logger.info("Storico alert azzerato via sysmonai://clear (%d righe DB).", deleted)
        return {"ok": True, "action": action, "deleted": deleted}

    return {"ok": False, "action": action, "error": f"Azione sconosciuta: {action}"}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("Uso: toast_action.py --register | sysmonai://<azione>")
        return 1

    if args[0] == "--register":
        res = register_protocol()
        print(res)
        return 0 if res.get("ok") else 1

    res = handle_action_uri(args[0])
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
