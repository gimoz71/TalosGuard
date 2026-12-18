"""Deterministic & behavioral anti-infostealer / anti-beaconing rules engine."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import os
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.paths import WHITELIST_PATH, ensure_runtime_dirs

DEFAULT_WHITELIST_ENTRIES: list[str] = [
    "# TalosGuard Whitelist dinamica (ricaricata a caldo ad ogni modifica)",
    "# Una voce per riga (sottostringa case-insensitive su percorso immagine o riga di comando).",
    "# Evitare di inserire interi IDE come Code.exe: preferire sottocartelle specifiche.",
    "\\programdata\\microsoft\\windows defender\\",
    "\\programdata\\malwarebytes\\",
    "megasync",
    "3dxnlserver",
    "surfshark",
    "bitwarden",
    "signal-desktop",
    "\\gh.exe",
    "\\acrobat.exe",
    "\\globalstorage\\github.copilot-chat\\",
]

DEV_BUILD_PATH_MARKERS: tuple[str, ...] = (
    "\\bin\\debug\\",
    "\\bin\\release\\",
    "\\x64\\debug\\",
    "\\x64\\release\\",
)

BROWSER_SENSITIVE_FILES: tuple[str, ...] = (
    "\\login data",
    "\\local state",
    "\\network\\cookies",
    "\\cookies",
    "\\web data",
    "\\key4.db",
    "\\logins.json",
    "\\cookies.sqlite",
)

LEGIT_BROWSER_EXES: set[str] = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "vivaldi.exe",
    "opera.exe",
    "firefox.exe",
}

RUNDLL32_IMMEDIATE_MARKERS: tuple[str, ...] = (
    "javascript:",
    "vbscript:",
    "http://",
    "https://",
    "comsvcs.dll",
    "scrobj.dll",
    "mshtml",
    "\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
)

SUSPICIOUS_EXEC_DIRS: tuple[str, ...] = (
    "\\temp\\",
    "\\downloads\\",
    "\\programdata\\",
    "\\users\\public\\",
)

EXFIL_DOMAINS: tuple[str, ...] = (
    "api.telegram.org",
    "telegram.org",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "discord.com",
    "pastebin.com",
    "ngrok",
    "trycloudflare.com",
    "duckdns.org",
)

PERSISTENCE_REG_MARKERS: tuple[str, ...] = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\windows nt\\currentversion\\winlogon\\shell",
    "\\windows nt\\currentversion\\winlogon\\userinit",
    "\\windows nt\\currentversion\\winlogon\\notify",
    "\\image file execution options\\",
)

POWERSHELL_OBFUSCATION_RE = re.compile(
    r"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
    r"frombase64string\s*\(|"
    r"(?:invoke-expression|\biex\b).*?(?:downloadstring|webclient|net\.webclient)|"
    r"-(?:w|windowstyle)\s+hidden.*?(?:http://|https://|iex|encodedcommand)"
)


@dataclass
class RuleMatch:
    matched: bool
    trigger_rule: str = ""
    severity_hint: str = "LOW"
    details: str = ""


def _is_external_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


class WhitelistManager:
    """Hot-reloadable granular whitelist backed by data/whitelist.txt."""

    def __init__(self, path: Path | None = None) -> None:
        ensure_runtime_dirs()
        self.path = path or WHITELIST_PATH
        self._lock = threading.RLock()
        self._last_mtime: float = -1.0
        self._entries: list[str] = []
        self._ensure_file()
        self.reload_if_changed()

    def _ensure_file(self) -> None:
        if not self.path.is_file():
            self.path.write_text("\n".join(DEFAULT_WHITELIST_ENTRIES) + "\n", encoding="utf-8")

    def reload_if_changed(self) -> list[str]:
        with self._lock:
            self._ensure_file()
            try:
                mtime = self.path.stat().st_mtime
            except OSError:
                return list(self._entries)
            if mtime != self._last_mtime:
                lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
                self._entries = [
                    line.strip().lower()
                    for line in lines
                    if line.strip() and not line.strip().startswith("#")
                ]
                self._last_mtime = mtime
            return list(self._entries)

    def get_entries(self) -> list[str]:
        return self.reload_if_changed()

    def add_entry(self, entry: str) -> bool:
        cleaned = entry.strip()
        if not cleaned:
            return False
        with self._lock:
            current = self.reload_if_changed()
            if cleaned.lower() in current:
                return False
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(f"{cleaned}\n")
            self._last_mtime = -1.0
            self.reload_if_changed()
            return True

    def remove_entry(self, entry: str) -> bool:
        target = entry.strip().lower()
        if not target:
            return False
        with self._lock:
            self._ensure_file()
            raw_lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
            new_lines: list[str] = []
            removed = False
            for line in raw_lines:
                if line.strip().lower() == target and not line.strip().startswith("#"):
                    removed = True
                    continue
                new_lines.append(line)
            if removed:
                self.path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                self._last_mtime = -1.0
                self.reload_if_changed()
            return removed

    def is_whitelisted(self, *candidates: str) -> bool:
        entries = self.reload_if_changed()
        joined = " ".join(c.lower() for c in candidates if c)
        if not joined:
            return False
        return any(rule in joined for rule in entries)


class RulesEngine:
    """Deterministic + sliding-window behavioral pre-filter for Sysmon & Security events."""

    BEACON_WINDOW_SECONDS = 300.0
    BEACON_MIN_CONNECTIONS = 4
    BEACON_COOLDOWN_SECONDS = 600.0
    ARCHIVE_CORRELATION_WINDOW_SECONDS = 180.0
    ALERT_DEDUP_COOLDOWN_SECONDS = 180.0

    # Core Windows binaries in System32/Windows that routinely touch \Run or \Winlogon keys
    SYSTEM_REG_NOISE_PROCS: set[str] = {
        "sihost.exe",
        "explorer.exe",
        "svchost.exe",
        "taskhostw.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "logonui.exe",
        "lsass.exe",
        "ctfmon.exe",
        "backgroundtaskhost.exe",
        "runtimebroker.exe",
        "searchindexer.exe",
        "consent.exe",
    }

    def __init__(self, whitelist: WhitelistManager | None = None) -> None:
        self.whitelist = whitelist or WhitelistManager()
        self._lock = threading.RLock()
        # ProcessGuid -> deque[float] of external 80/443 connection timestamps
        self._rundll32_beacons: dict[str, deque[float]] = {}
        # ProcessGuid -> last alert timestamp (cooldown)
        self._rundll32_cooldowns: dict[str, float] = {}
        # ProcessGuid / Image -> last archive creation timestamp for exfil correlation
        self._recent_archives: dict[str, tuple[float, str]] = {}
        # (image_low, trigger_rule, target) -> last matched timestamp (anti-spam dedup)
        self._dedup_cache: dict[tuple[str, str, str], float] = {}

    def _prune_old_state(self, now: float) -> None:
        for guid in list(self._rundll32_beacons.keys()):
            dq = self._rundll32_beacons[guid]
            while dq and (now - dq[0]) > self.BEACON_WINDOW_SECONDS:
                dq.popleft()
            if not dq:
                self._rundll32_beacons.pop(guid, None)

        for guid in list(self._rundll32_cooldowns.keys()):
            if (now - self._rundll32_cooldowns[guid]) > self.BEACON_COOLDOWN_SECONDS:
                self._rundll32_cooldowns.pop(guid, None)

        for key in list(self._recent_archives.keys()):
            if (now - self._recent_archives[key][0]) > self.ARCHIVE_CORRELATION_WINDOW_SECONDS:
                self._recent_archives.pop(key, None)

        for dkey in list(self._dedup_cache.keys()):
            if (now - self._dedup_cache[dkey]) > self.ALERT_DEDUP_COOLDOWN_SECONDS:
                self._dedup_cache.pop(dkey, None)

    def _apply_dedup(self, match: RuleMatch, event: dict[str, Any], ts: float) -> RuleMatch:
        """Prevent identical non-simulated alerts from spamming Toast/Ollama every few seconds."""
        if not match.matched or bool(event.get("is_simulated")):
            return match
        image_low = str(event.get("image") or "").lower()
        target_sig = str(
            event.get("target_object")
            or event.get("object_name")
            or event.get("target_filename")
            or event.get("destination_ip")
            or event.get("query_name")
            or ""
        ).lower()
        dkey = (image_low, match.trigger_rule, target_sig)
        with self._lock:
            last_ts = self._dedup_cache.get(dkey)
            if last_ts is not None and (ts - last_ts) < self.ALERT_DEDUP_COOLDOWN_SECONDS:
                return RuleMatch(matched=False)
            self._dedup_cache[dkey] = ts
        return match

    def evaluate(self, event: dict[str, Any], now: float | None = None) -> RuleMatch:
        """Evaluate a normalized event. Returns RuleMatch(matched=True) if suspicious."""
        ts = now if now is not None else time.monotonic()
        match = self._evaluate_raw(event, ts)
        return self._apply_dedup(match, event, ts)

    def _evaluate_raw(self, event: dict[str, Any], ts: float) -> RuleMatch:
        eid = int(event.get("event_id") or 0)
        image = str(event.get("image") or "")
        image_low = image.lower()
        proc_name = Path(image).name.lower() if image else ""
        cmdline = str(event.get("command_line") or "")
        cmd_low = cmdline.lower()
        target_file = str(event.get("target_filename") or "").lower()
        target_obj = str(event.get("target_object") or "").lower()
        obj_name = str(event.get("object_name") or "").lower()
        query_name = str(event.get("query_name") or "").lower()
        dest_host = str(event.get("destination_hostname") or "").lower()
        dest_ip = str(event.get("destination_ip") or "")
        dest_port = int(event.get("destination_port") or 0)
        proc_guid = str(event.get("process_guid") or f"pid:{event.get('process_id', 0)}")

        # 1. Dynamic granular whitelist check (hot-reloaded) - never block explicit test simulations
        if not bool(event.get("is_simulated")) and self.whitelist.is_whitelisted(image, cmdline):
            return RuleMatch(matched=False)

        with self._lock:
            self._prune_old_state(ts)

        # --------------------------------------------------------------
        # Event ID 4663: Browser Profile SACL Read Access (Anti-Infostealer)
        # --------------------------------------------------------------
        if eid == 4663:
            if any(marker in obj_name for marker in BROWSER_SENSITIVE_FILES):
                if proc_name not in LEGIT_BROWSER_EXES:
                    return RuleMatch(
                        matched=True,
                        trigger_rule="BROWSER_CREDENTIAL_ACCESS_4663",
                        severity_hint="HIGH",
                        details=f"Processo esterno '{proc_name or image}' ha letto file sensibile browser: {event.get('object_name')}",
                    )
            return RuleMatch(matched=False)

        # --------------------------------------------------------------
        # Event ID 1: ProcessCreate
        # --------------------------------------------------------------
        if eid == 1:
            # Dev Build & Test Exclusion (ONLY on EventID=1; EventID 3 and 4663 stay active)
            if any(marker in image_low for marker in DEV_BUILD_PATH_MARKERS):
                return RuleMatch(matched=False)

            # Hybrid rundll32.exe immediate trigger (threshold=1)
            if proc_name == "rundll32.exe":
                if any(m in cmd_low for m in RUNDLL32_IMMEDIATE_MARKERS):
                    return RuleMatch(
                        matched=True,
                        trigger_rule="RUNDLL32_LOLBIN_IMMEDIATE",
                        severity_hint="HIGH",
                        details=f"rundll32.exe avviato con argomenti/percorsi LOLBin sospetti: {cmdline[:220]}",
                    )

            # Browser remote debugging / headless hijacking
            if "--remote-debugging-port" in cmd_low or (
                "--headless" in cmd_low and proc_name in LEGIT_BROWSER_EXES
            ):
                return RuleMatch(
                    matched=True,
                    trigger_rule="BROWSER_DEBUGGING_OR_HEADLESS_HIJACK",
                    severity_hint="HIGH",
                    details=f"Flag di controllo/estrazione browser rilevato: {cmdline[:220]}",
                )

            # Obfuscated / Base64 PowerShell
            if proc_name in {"powershell.exe", "pwsh.exe"} and POWERSHELL_OBFUSCATION_RE.search(cmdline):
                return RuleMatch(
                    matched=True,
                    trigger_rule="POWERSHELL_OBFUSCATED_EXEC",
                    severity_hint="HIGH",
                    details=f"PowerShell offuscato/Base64 rilevato: {cmdline[:220]}",
                )

            # High-risk LOLBin abuse
            if proc_name == "mshta.exe" and ("http://" in cmd_low or "https://" in cmd_low or "javascript:" in cmd_low):
                return RuleMatch(
                    matched=True,
                    trigger_rule="LOLBIN_MSHTA_REMOTE",
                    severity_hint="HIGH",
                    details=f"mshta.exe con payload remoto/script: {cmdline[:220]}",
                )
            if proc_name == "certutil.exe" and ("-urlcache" in cmd_low or "-decode" in cmd_low):
                return RuleMatch(
                    matched=True,
                    trigger_rule="LOLBIN_CERTUTIL_ABUSE",
                    severity_hint="HIGH",
                    details=f"certutil.exe usato per download/decodifica: {cmdline[:220]}",
                )
            if proc_name == "regsvr32.exe" and ("/i:http" in cmd_low or "scrobj.dll" in cmd_low):
                return RuleMatch(
                    matched=True,
                    trigger_rule="LOLBIN_REGSVR32_SQUIBBLYDOO",
                    severity_hint="HIGH",
                    details=f"regsvr32.exe con scriptlet remoto: {cmdline[:220]}",
                )

            # Execution from Temp / Downloads / ProgramData / Users\Public
            if any(d in image_low for d in SUSPICIOUS_EXEC_DIRS):
                return RuleMatch(
                    matched=True,
                    trigger_rule="EXEC_FROM_SUSPICIOUS_USER_DIR",
                    severity_hint="MEDIUM",
                    details=f"Eseguibile avviato da cartella utente/temporanea non standard: {image}",
                )

            return RuleMatch(matched=False)

        # --------------------------------------------------------------
        # Event ID 3: NetworkConnect
        # --------------------------------------------------------------
        if eid == 3:
            is_ext = _is_external_ip(dest_ip) or bool(event.get("is_simulated"))

            # Hybrid rundll32.exe Anti-Beaconing C2
            if proc_name == "rundll32.exe" and is_ext:
                # Immediate trigger on non-HTTP(S) ports
                if dest_port not in (80, 443):
                    return RuleMatch(
                        matched=True,
                        trigger_rule="RUNDLL32_NON_STANDARD_PORT_C2",
                        severity_hint="HIGH",
                        details=f"rundll32.exe connessione esterna su porta anomala {dest_ip}:{dest_port}",
                    )

                # Sliding window on 80/443 per ProcessGuid (>= 4 in 300s, cooldown 600s)
                with self._lock:
                    dq = self._rundll32_beacons.setdefault(proc_guid, deque())
                    dq.append(ts)
                    while dq and (ts - dq[0]) > self.BEACON_WINDOW_SECONDS:
                        dq.popleft()

                    count = len(dq)
                    last_alert = self._rundll32_cooldowns.get(proc_guid, -1e9)
                    if count >= self.BEACON_MIN_CONNECTIONS and (ts - last_alert) >= self.BEACON_COOLDOWN_SECONDS:
                        self._rundll32_cooldowns[proc_guid] = ts
                        event["beacon_count_window"] = count
                        event["beacon_window_seconds"] = int(self.BEACON_WINDOW_SECONDS)
                        return RuleMatch(
                            matched=True,
                            trigger_rule="RUNDLL32_C2_BEACONING_WINDOW",
                            severity_hint="HIGH",
                            details=(
                                f"Beaconing C2 sospetto su rundll32.exe ({proc_guid}): "
                                f"{count} connessioni esterne su porta {dest_port} in 300s (ultimo target {dest_ip}:{dest_port})"
                            ),
                        )
                return RuleMatch(matched=False)

            # Exfiltration after archive creation
            with self._lock:
                arch = self._recent_archives.get(proc_guid) or self._recent_archives.get(image_low)
            if is_ext and arch and (any(d in dest_host for d in EXFIL_DOMAINS) or proc_name not in LEGIT_BROWSER_EXES):
                return RuleMatch(
                    matched=True,
                    trigger_rule="ARCHIVE_FOLLOWED_BY_EXFILTRATION",
                    severity_hint="HIGH",
                    details=f"Connessione esterna ({dest_ip}:{dest_port}) dopo creazione archivio {arch[1]} da {proc_name}",
                )

            # Suspicious outbound connection from Temp/Downloads/Public or script engines
            if is_ext and (
                any(d in image_low for d in SUSPICIOUS_EXEC_DIRS)
                or proc_name in {"powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe"}
            ):
                return RuleMatch(
                    matched=True,
                    trigger_rule="SUSPICIOUS_OUTBOUND_CONNECTION",
                    severity_hint="MEDIUM",
                    details=f"Connessione esterna da processo sospetto {proc_name} verso {dest_ip}:{dest_port}",
                )

            return RuleMatch(matched=False)

        # --------------------------------------------------------------
        # Event ID 11: FileCreate
        # --------------------------------------------------------------
        if eid == 11:
            if "\\startup\\" in target_file:
                if (
                    target_file.endswith("\\desktop.ini")
                    or "\\$winreagent\\" in target_file
                    or "\\windows\\uus\\" in image_low
                ):
                    return RuleMatch(matched=False)
                return RuleMatch(
                    matched=True,
                    trigger_rule="STARTUP_FOLDER_PERSISTENCE",
                    severity_hint="HIGH",
                    details=f"File creato nella cartella Esecuzione Automatica (Startup): {event.get('target_filename')}",
                )
            if target_file.endswith((".zip", ".7z", ".rar")) and any(
                d in target_file for d in ("\\temp\\", "\\appdata\\", "\\users\\public\\")
            ):
                with self._lock:
                    self._recent_archives[proc_guid] = (ts, str(event.get("target_filename") or ""))
                    if image_low:
                        self._recent_archives[image_low] = (ts, str(event.get("target_filename") or ""))
            return RuleMatch(matched=False)

        # --------------------------------------------------------------
        # Event ID 12, 13, 14: Registry Persistence
        # --------------------------------------------------------------
        if eid in (12, 13, 14):
            if any(m in target_obj for m in PERSISTENCE_REG_MARKERS):
                is_system_shell = proc_name in self.SYSTEM_REG_NOISE_PROCS and (
                    "\\windows\\system32\\" in image_low or "\\windows\\explorer.exe" in image_low
                )
                if is_system_shell:
                    return RuleMatch(matched=False)

                # EventID 12 (CreateKey/OpenKey) on a bare container key does not write any startup value.
                if eid == 12:
                    stripped = target_obj.rstrip("\\")
                    is_bare_container = any(
                        stripped.endswith(k) for k in ("\\run", "\\runonce", "\\runservices", "\\winlogon")
                    )
                    if is_bare_container:
                        return RuleMatch(matched=False)

                return RuleMatch(
                    matched=True,
                    trigger_rule="REGISTRY_RUN_PERSISTENCE",
                    severity_hint="MEDIUM",
                    details=f"Modifica chiave di persistenza Registro ({event.get('target_object')}) da {proc_name}",
                )
            return RuleMatch(matched=False)

        # --------------------------------------------------------------
        # Event ID 22: DNSQuery (Webhook / Telegram / Tunnel exfil)
        # --------------------------------------------------------------
        if eid == 22:
            if any(d in query_name for d in EXFIL_DOMAINS) and proc_name not in LEGIT_BROWSER_EXES:
                with self._lock:
                    arch = self._recent_archives.get(proc_guid) or self._recent_archives.get(image_low)
                if arch:
                    return RuleMatch(
                        matched=True,
                        trigger_rule="EXFIL_DNS_AFTER_ARCHIVE",
                        severity_hint="HIGH",
                        details=f"Query DNS verso canale esfiltrazione ({query_name}) dopo archivio {arch[1]} da {proc_name}",
                    )
                if any(d in image_low for d in SUSPICIOUS_EXEC_DIRS) or proc_name in {
                    "powershell.exe",
                    "pwsh.exe",
                    "rundll32.exe",
                    "curl.exe",
                    "wscript.exe",
                }:
                    return RuleMatch(
                        matched=True,
                        trigger_rule="SUSPICIOUS_EXFIL_DNS_QUERY",
                        severity_hint="MEDIUM",
                        details=f"Query DNS sospetta verso {query_name} da {proc_name}",
                    )
            return RuleMatch(matched=False)

        return RuleMatch(matched=False)


_SIGNATURE_CACHE: dict[tuple[str, int], dict[str, str]] = {}
_SIGNATURE_LOCK = threading.RLock()


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _CRYPTOAPI_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _CERT_INFO_HEADER(ctypes.Structure):
    _fields_ = [
        ("dwVersion", wintypes.DWORD),
        ("SerialNumber", _CRYPTOAPI_BLOB),
        ("SignatureAlgorithm", _CRYPTOAPI_BLOB),
        ("Issuer", _CRYPTOAPI_BLOB),
    ]


class _CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", wintypes.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wintypes.DWORD),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", wintypes.HANDLE),
    ]


def _extract_signer_name(file_path: str) -> str:
    """Extract the Authenticode signer display name via crypt32.dll (zero subprocesses)."""
    if os.name != "nt":
        return ""
    try:
        crypt32 = ctypes.windll.crypt32
        CERT_QUERY_OBJECT_FILE = 1
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
        CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1
        X509_ASN_ENCODING = 0x00000001
        PKCS_7_ASN_ENCODING = 0x00010000
        CMSG_SIGNER_INFO_PARAM = 6
        CERT_FIND_SUBJECT_CERT = (11 << 16) | 0
        CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

        crypt32.CryptQueryObject.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p,
        ]
        crypt32.CryptQueryObject.restype = wintypes.BOOL
        crypt32.CryptMsgGetParam.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
        ]
        crypt32.CryptMsgGetParam.restype = wintypes.BOOL
        crypt32.CertFindCertificateInStore.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ]
        crypt32.CertFindCertificateInStore.restype = ctypes.c_void_p
        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD
        crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
        crypt32.CryptMsgClose.argtypes = [wintypes.HANDLE]
        crypt32.CertCloseStore.argtypes = [wintypes.HANDLE, wintypes.DWORD]

        h_store = wintypes.HANDLE()
        h_msg = wintypes.HANDLE()
        ok = crypt32.CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wintypes.LPCWSTR(file_path),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if not ok or not h_store:
            return ""
        try:
            signer_name = ""
            if h_msg:
                sz = wintypes.DWORD(0)
                if crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(sz)) and sz.value > 0:
                    buf = (ctypes.c_ubyte * sz.value)()
                    if crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(sz)):
                        # CMSG_SIGNER_INFO: dwVersion(4), pad(4 on x64), Issuer(BLOB), SerialNumber(BLOB)
                        # Offset of Issuer on 64-bit: 8 bytes; SerialNumber: 24 bytes
                        ptr_size = ctypes.sizeof(ctypes.c_void_p)
                        issuer_off = 8 if ptr_size == 8 else 4
                        serial_off = issuer_off + ctypes.sizeof(_CRYPTOAPI_BLOB)
                        issuer_blob = _CRYPTOAPI_BLOB.from_buffer(buf, issuer_off)
                        serial_blob = _CRYPTOAPI_BLOB.from_buffer(buf, serial_off)

                        # Build minimal CERT_INFO-compatible buffer with Issuer at offset 48 (x64) / 28 (x86)
                        # Simpler & safer: iterate store certs and match Issuer+Serial or use first leaf cert
                        class _CERT_INFO_LOOKUP(ctypes.Structure):
                            _fields_ = [
                                ("dwVersion", wintypes.DWORD),
                                ("SerialNumber", _CRYPTOAPI_BLOB),
                                ("SignatureAlgorithm_oid", ctypes.c_char_p),
                                ("SignatureAlgorithm_param", _CRYPTOAPI_BLOB),
                                ("Issuer", _CRYPTOAPI_BLOB),
                            ]

                        lookup = _CERT_INFO_LOOKUP()
                        lookup.Issuer = issuer_blob
                        lookup.SerialNumber = serial_blob
                        cert_ptr = crypt32.CertFindCertificateInStore(
                            h_store,
                            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                            0,
                            CERT_FIND_SUBJECT_CERT,
                            ctypes.byref(lookup),
                            None,
                        )
                        if cert_ptr:
                            try:
                                name_buf = ctypes.create_unicode_buffer(256)
                                nlen = crypt32.CertGetNameStringW(
                                    cert_ptr,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    0,
                                    None,
                                    name_buf,
                                    256,
                                )
                                if nlen > 1:
                                    signer_name = name_buf.value.strip()
                            finally:
                                crypt32.CertFreeCertificateContext(cert_ptr)
            return signer_name
        finally:
            if h_msg:
                crypt32.CryptMsgClose(h_msg)
            if h_store:
                crypt32.CertCloseStore(h_store, 0)
    except Exception:
        return ""


def get_authenticode_signature(image_path: str) -> dict[str, str]:
    """Verify Windows Authenticode signature with (path, mtime_ns) in-memory cache."""
    cleaned = (image_path or "").strip().strip('"')
    if not cleaned:
        return {"signature_status": "Unknown", "signature_signer": ""}

    p = Path(cleaned)
    try:
        st = p.stat()
    except OSError:
        return {"signature_status": "Unknown", "signature_signer": ""}

    cache_key = (cleaned.lower(), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))
    with _SIGNATURE_LOCK:
        cached = _SIGNATURE_CACHE.get(cache_key)
        if cached is not None:
            return dict(cached)

    if os.name != "nt":
        result = {"signature_status": "Unknown", "signature_signer": ""}
    else:
        status = "Unsigned"
        signer = ""
        try:
            wintrust = ctypes.windll.wintrust
            wintrust.WinVerifyTrust.argtypes = [
                wintypes.HWND,
                ctypes.POINTER(_GUID),
                ctypes.POINTER(_WINTRUST_DATA),
            ]
            wintrust.WinVerifyTrust.restype = wintypes.LONG

            # WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
            action_guid = _GUID(
                0x00AAC56B,
                0xCD44,
                0x11D0,
                (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
            )
            file_info = _WINTRUST_FILE_INFO()
            file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
            file_info.pcwszFilePath = cleaned

            wt_data = _WINTRUST_DATA()
            wt_data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
            wt_data.dwUIChoice = 2  # WTD_UI_NONE
            wt_data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE (fast, offline-safe)
            wt_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
            wt_data.pFile = ctypes.pointer(file_info)
            wt_data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
            wt_data.dwProvFlags = 0x00000010 | 0x00000080  # SAFER_FLAGS | CACHE_ONLY_URL_RETRIEVAL

            rc = wintrust.WinVerifyTrust(
                wintypes.HWND(-1),
                ctypes.byref(action_guid),
                ctypes.byref(wt_data),
            )
            # Release WVT state
            wt_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
            wintrust.WinVerifyTrust(wintypes.HWND(-1), ctypes.byref(action_guid), ctypes.byref(wt_data))

            if rc == 0:
                status = "Signed"
                signer = _extract_signer_name(cleaned)
                if not signer and "\\windows\\" in cleaned.lower():
                    signer = "Microsoft Windows (Catalog)"
            elif any(
                d in cleaned.lower()
                for d in ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\")
            ):
                # Core Windows binaries are catalog-signed (.cat) rather than embedded-signed.
                status = "Signed"
                signer = "Microsoft Windows (Catalog)"
            else:
                status = "Unsigned"
        except Exception:
            status = "Unknown"

        result = {"signature_status": status, "signature_signer": signer}

    with _SIGNATURE_LOCK:
        if len(_SIGNATURE_CACHE) >= 2048:
            _SIGNATURE_CACHE.clear()
        _SIGNATURE_CACHE[cache_key] = result
    return dict(result)


def enrich_event_context(event: dict[str, Any]) -> dict[str, Any]:
    """Attach cached Authenticode signature metadata without overwriting explicit test values."""
    if "signature_status" not in event or not event.get("signature_status"):
        sig = get_authenticode_signature(str(event.get("image") or ""))
        event["signature_status"] = sig["signature_status"]
        if sig["signature_signer"] and not event.get("signature_signer"):
            event["signature_signer"] = sig["signature_signer"]
    return event


def create_simulated_event(scenario: str = "infostealer") -> dict[str, Any]:
    """Generate a completely safe simulated telemetry event for testing the full pipeline."""
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sim_guid = "{" + str(uuid.uuid4()).upper() + "}"

    if scenario == "beaconing":
        return {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "event_id": 3,
            "record_id": int(time.time()),
            "utc_time": now_iso,
            "image": r"C:\Windows\System32\rundll32.exe",
            "process_id": 0,
            "process_guid": sim_guid,
            "command_line": r"C:\Windows\System32\rundll32.exe C:\Users\Public\update_helper.dll,DllRegisterServer",
            "parent_image": r"C:\Windows\System32\cmd.exe",
            "user": "SIMULATED\\TestUser",
            "destination_ip": "93.184.216.34",
            "destination_port": 4444,
            "destination_hostname": "c2-sim.example.invalid",
            "is_simulated": True,
        }

    # Default: Browser Credential Theft (Security Event ID 4663)
    return {
        "channel": "Security",
        "event_id": 4663,
        "record_id": int(time.time()),
        "utc_time": now_iso,
        "image": r"C:\Users\Public\Downloads\invoice_viewer_sim.exe",
        "process_id": 0,
        "process_guid": sim_guid,
        "command_line": r"C:\Users\Public\Downloads\invoice_viewer_sim.exe --silent",
        "parent_image": r"C:\Windows\explorer.exe",
        "user": "SIMULATED\\TestUser",
        "object_name": r"C:\Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        "access_mask": "0x1",
        "is_simulated": True,
    }
