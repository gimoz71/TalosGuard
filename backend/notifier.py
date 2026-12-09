"""Native persistent Windows 10/11 Toast notifications with 3 sysmonai:// CTAs."""

from __future__ import annotations

import logging
import os
import subprocess
from typing import Any

from backend.report_gen import _build_cta_uris

try:
    import winsound
except ImportError:
    winsound = None  # type: ignore

logger = logging.getLogger("talosguard.notifier")
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
POWERSHELL_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

# PowerShell snippet reads title, body, and 3 CTA URIs from environment variables
# SYSAI_T, SYSAI_B, SYSAI_U1, SYSAI_U2, SYSAI_U3 and XML-escapes every value safely.
_PS_TOAST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null

$t  = [System.Security.SecurityElement]::Escape($env:SYSAI_T)
$b  = [System.Security.SecurityElement]::Escape($env:SYSAI_B)
$u1 = [System.Security.SecurityElement]::Escape($env:SYSAI_U1)
$u2 = [System.Security.SecurityElement]::Escape($env:SYSAI_U2)
$u3 = [System.Security.SecurityElement]::Escape($env:SYSAI_U3)

$xmlString = @"
<toast scenario="reminder" activationType="protocol" launch="sysmonai://stato">
  <visual>
    <binding template="ToastGeneric">
      <text>$t</text>
      <text>$b</text>
    </binding>
  </visual>
  <actions>
    <action content="Metti in Whitelist" activationType="protocol" arguments="$u1" />
    <action content="Stato Sentinella" activationType="protocol" arguments="$u2" />
    <action content="Apri Cartella" activationType="protocol" arguments="$u3" />
  </actions>
</toast>
"@

$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($xmlString)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:SYSAI_APPID)
$notifier.Show($toast)
"""


def _truncate(text: str, max_len: int = 240) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def build_toast_env(alert: dict[str, Any]) -> dict[str, str]:
    """Build environment variables SYSAI_T, SYSAI_B, SYSAI_U1..U3 for the Toast payload."""
    risk = str(alert.get("risk_level") or "MEDIUM").upper()
    proc_name = str(alert.get("process_name") or alert.get("process_image") or "Processo Sconosciuto")
    rule = str(alert.get("trigger_rule") or "RULE")
    sim_prefix = "[SIMULATO] " if alert.get("is_simulated") else ""

    title = f"TalosGuard [{risk}] {sim_prefix}{proc_name}"
    summary = str(alert.get("summary_it") or f"Rilevato trigger {rule}.")
    body = _truncate(f"[{rule}] {summary}", max_len=240)

    ctas = _build_cta_uris(alert)
    return {
        "SYSAI_T": title,
        "SYSAI_B": body,
        "SYSAI_U1": ctas["whitelist"],
        "SYSAI_U2": ctas["stato"],
        "SYSAI_U3": ctas["folder"],
        "SYSAI_APPID": POWERSHELL_APP_ID,
    }


def play_alert_beep(risk_level: str) -> None:
    """Play a native non-intrusive Windows alert tone for HIGH/MEDIUM alerts."""
    if winsound is None or os.name != "nt":
        return
    try:
        if risk_level.upper() == "HIGH":
            winsound.MessageBeep(winsound.MB_ICONHAND)
        else:
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
    except Exception:
        pass


def notify_alert(alert: dict[str, Any], *, force_dry_run: bool = False) -> dict[str, Any]:
    """Display a persistent Windows Toast (scenario='reminder') on HIGH/MEDIUM alerts."""
    risk = str(alert.get("risk_level") or "INFO").upper()
    if risk not in ("HIGH", "MEDIUM"):
        return {"sent": False, "reason": "risk_below_threshold", "risk_level": risk}

    toast_env = build_toast_env(alert)

    if force_dry_run or os.name != "nt":
        return {
            "sent": False,
            "dry_run": True,
            "risk_level": risk,
            "env": toast_env,
        }

    play_alert_beep(risk)

    env = os.environ.copy()
    env.update(toast_env)

    try:
        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-Command",
                _PS_TOAST_SCRIPT,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        return {"sent": True, "risk_level": risk, "env": toast_env}
    except Exception as exc:
        logger.warning("Errore invio Toast Windows: %s", exc)
        return {"sent": False, "error": str(exc), "risk_level": risk}
