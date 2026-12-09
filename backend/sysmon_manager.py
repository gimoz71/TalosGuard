"""Microsoft Sysmon lifecycle manager and Browser SACL hardening (Event ID 4663)."""

from __future__ import annotations

import ctypes
import os
import subprocess
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from backend.config import load_config, update_config
from backend.paths import SYSMON_CONFIG_PATH, SYSMON_DIR, ensure_runtime_dirs

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
SYSMON_ZIP_URL = "https://download.sysinternals.com/files/Sysmon.zip"

# Low-noise Anti-Infostealer Sysmon configuration (Schema 4.90)
SYSMON_ANTI_INFOSTEALER_XML = """<Sysmon schemaversion="4.90">
  <HashAlgorithms>sha256</HashAlgorithms>
  <CheckRevocation />
  <EventFiltering>
    <!-- Event ID 1: ProcessCreate (low-noise: user-writable dirs, LOLBins, browsers) -->
    <RuleGroup name="TalosGuard_ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="include">
        <Image condition="contains">\\AppData\\</Image>
        <Image condition="contains">\\Temp\\</Image>
        <Image condition="contains">\\Downloads\\</Image>
        <Image condition="contains">\\ProgramData\\</Image>
        <Image condition="contains">\\Users\\Public\\</Image>
        <Image condition="end with">\\powershell.exe</Image>
        <Image condition="end with">\\pwsh.exe</Image>
        <Image condition="end with">\\cmd.exe</Image>
        <Image condition="end with">\\rundll32.exe</Image>
        <Image condition="end with">\\regsvr32.exe</Image>
        <Image condition="end with">\\mshta.exe</Image>
        <Image condition="end with">\\wscript.exe</Image>
        <Image condition="end with">\\cscript.exe</Image>
        <Image condition="end with">\\certutil.exe</Image>
        <Image condition="end with">\\bitsadmin.exe</Image>
        <Image condition="end with">\\curl.exe</Image>
        <Image condition="end with">\\tar.exe</Image>
        <CommandLine condition="contains">--remote-debugging-port</CommandLine>
        <CommandLine condition="contains">--headless</CommandLine>
        <CommandLine condition="contains">-EncodedCommand</CommandLine>
        <CommandLine condition="contains">-enc </CommandLine>
      </ProcessCreate>
    </RuleGroup>

    <!-- Event ID 3: NetworkConnect (LOLBins and user-writable executables) -->
    <RuleGroup name="TalosGuard_NetworkConnect" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="end with">\\rundll32.exe</Image>
        <Image condition="end with">\\powershell.exe</Image>
        <Image condition="end with">\\pwsh.exe</Image>
        <Image condition="end with">\\mshta.exe</Image>
        <Image condition="end with">\\wscript.exe</Image>
        <Image condition="end with">\\cscript.exe</Image>
        <Image condition="end with">\\regsvr32.exe</Image>
        <Image condition="end with">\\curl.exe</Image>
        <Image condition="contains">\\Temp\\</Image>
        <Image condition="contains">\\Downloads\\</Image>
        <Image condition="contains">\\ProgramData\\</Image>
        <Image condition="contains">\\Users\\Public\\</Image>
      </NetworkConnect>
    </RuleGroup>

    <!-- Event ID 11: FileCreate (drop/staging in user/Temp/Startup folders) -->
    <RuleGroup name="TalosGuard_FileCreate" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="contains">\\Startup\\</TargetFilename>
        <TargetFilename condition="end with">.zip</TargetFilename>
        <TargetFilename condition="end with">.7z</TargetFilename>
        <TargetFilename condition="end with">.rar</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.exe</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup name="TalosGuard_FileCreate_Exclude" groupRelation="or">
      <FileCreate onmatch="exclude">
        <TargetFilename condition="begin with">C:\\Windows\\WinSxS\\</TargetFilename>
        <TargetFilename condition="begin with">C:\\Windows\\SoftwareDistribution\\</TargetFilename>
        <TargetFilename condition="begin with">C:\\Windows\\Assembly\\</TargetFilename>
      </FileCreate>
    </RuleGroup>

    <!-- Event ID 12, 13, 14: Registry Persistence -->
    <RuleGroup name="TalosGuard_RegistryPersistence" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">\\CurrentVersion\\Run</TargetObject>
        <TargetObject condition="contains">\\CurrentVersion\\RunOnce</TargetObject>
        <TargetObject condition="contains">\\Windows NT\\CurrentVersion\\Winlogon\\</TargetObject>
        <TargetObject condition="contains">\\Image File Execution Options\\</TargetObject>
      </RegistryEvent>
    </RuleGroup>

    <!-- Event ID 22: DNSQuery (exfiltration/C2 channels & suspicious initiators) -->
    <RuleGroup name="TalosGuard_DNSQuery" groupRelation="or">
      <DnsQuery onmatch="include">
        <QueryName condition="contains">telegram.org</QueryName>
        <QueryName condition="contains">discord.com</QueryName>
        <QueryName condition="contains">discordapp.com</QueryName>
        <QueryName condition="contains">pastebin.com</QueryName>
        <QueryName condition="contains">ngrok</QueryName>
        <QueryName condition="contains">trycloudflare.com</QueryName>
        <QueryName condition="contains">duckdns.org</QueryName>
        <Image condition="end with">\\rundll32.exe</Image>
        <Image condition="end with">\\powershell.exe</Image>
        <Image condition="end with">\\pwsh.exe</Image>
        <Image condition="contains">\\Temp\\</Image>
        <Image condition="contains">\\Downloads\\</Image>
        <Image condition="contains">\\Users\\Public\\</Image>
      </DnsQuery>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"""


def _query_service_registry(service_name: str) -> str | None:
    if winreg is None or os.name != "nt":
        return None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SYSTEM\CurrentControlSet\Services\{service_name}",
        ) as key:
            img_path, _ = winreg.QueryValueEx(key, "ImagePath")
            cleaned = str(img_path).strip().strip('"')
            if cleaned.lower().startswith(r"\??\\"):
                cleaned = cleaned[4:]
            return cleaned
    except OSError:
        return None


def _query_service_state(service_name: str) -> str:
    """Return 'running', 'stopped', or 'absent' using sc.exe query (no admin required)."""
    try:
        proc = subprocess.run(
            ["sc.exe", "query", service_name],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            return "absent"
        out = proc.stdout.upper()
        if "RUNNING" in out:
            return "running"
        return "stopped"
    except Exception:
        return "absent"


def get_sysmon_status() -> dict[str, Any]:
    """Detect whether Sysmon64 / Sysmon service is already registered and active."""
    service_name: str | None = None
    state = "absent"
    binary_path: str | None = None

    for candidate in ("Sysmon64", "Sysmon"):
        st = _query_service_state(candidate)
        if st != "absent":
            service_name = candidate
            state = st
            binary_path = _query_service_registry(candidate)
            break

    local_bin = SYSMON_DIR / "Sysmon64.exe"
    cfg = load_config().get("sysmon") or {}
    return {
        "installed": service_name is not None,
        "running": state == "running",
        "state": state,
        "service_name": service_name,
        "binary_path": binary_path,
        "local_binary_exists": local_bin.is_file(),
        "config_path": str(SYSMON_CONFIG_PATH),
        "config_exists": SYSMON_CONFIG_PATH.is_file(),
        "configured_mode": cfg.get("mode", "unconfigured"),
    }


def generate_sysmon_config(output_path: Path | None = None) -> Path:
    """Generate and XML-validate talosguard_anti_infostealer.xml."""
    ensure_runtime_dirs()
    target = output_path or SYSMON_CONFIG_PATH
    ET.fromstring(SYSMON_ANTI_INFOSTEALER_XML)
    target.write_text(SYSMON_ANTI_INFOSTEALER_XML, encoding="utf-8")
    return target


def ensure_sysmon_binary() -> Path:
    """Download official Microsoft Sysinternals Sysmon64.exe into tools/sysmon/ if missing."""
    ensure_runtime_dirs()
    exe_path = SYSMON_DIR / "Sysmon64.exe"
    if exe_path.is_file():
        return exe_path

    zip_path = SYSMON_DIR / "Sysmon.zip"
    req = urllib.request.Request(SYSMON_ZIP_URL, headers={"User-Agent": "TalosGuard/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        zip_path.write_bytes(resp.read())

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            if member.lower().endswith("sysmon64.exe"):
                exe_path.write_bytes(zf.read(member))
                break

    zip_path.unlink(missing_ok=True)
    if not exe_path.is_file():
        raise RuntimeError("Sysmon64.exe non trovato nell'archivio Sysinternals scaricato.")
    return exe_path


def _run_elevated_powershell(script_content: str, timeout_wait: float = 20.0) -> dict[str, Any]:
    """Execute a short PowerShell script with UAC elevation (ShellExecuteW 'runas')."""
    if os.name != "nt":
        return {"ok": False, "error": "Elevazione UAC supportata solo su Windows."}

    fd, tmp_script = tempfile.mkstemp(prefix="talosguard_uac_", suffix=".ps1")
    os.close(fd)
    marker = f"{tmp_script}.done"
    wrapped = (
        "$ErrorActionPreference = 'Stop'\n"
        "try {\n"
        f"{script_content}\n"
        f"  Set-Content -LiteralPath '{marker}' -Value 'OK' -Encoding UTF8\n"
        "} catch {\n"
        f"  Set-Content -LiteralPath '{marker}' -Value ('ERR: ' + $_.Exception.Message) -Encoding UTF8\n"
        "}\n"
    )
    Path(tmp_script).write_text(wrapped, encoding="utf-8")

    params = f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{tmp_script}"'
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", params, None, 0)
    if ret <= 32:
        Path(tmp_script).unlink(missing_ok=True)
        return {"ok": False, "error": f"Elevazione UAC annullata o fallita (codice {ret})."}

    deadline = time.monotonic() + timeout_wait
    result_text = None
    while time.monotonic() < deadline:
        if Path(marker).is_file():
            result_text = Path(marker).read_text(encoding="utf-8", errors="replace").strip()
            break
        time.sleep(0.4)

    Path(tmp_script).unlink(missing_ok=True)
    Path(marker).unlink(missing_ok=True)

    if result_text is None:
        return {"ok": False, "error": "Timeout in attesa del completamento dell'operazione UAC."}
    if result_text.startswith("ERR:"):
        return {"ok": False, "error": result_text}
    return {"ok": True, "error": None}


def install_sysmon() -> dict[str, Any]:
    """Install Sysmon64 with TalosGuard XML via UAC ONLY if Sysmon is currently absent."""
    status = get_sysmon_status()
    if status["installed"]:
        return {
            "ok": False,
            "error": (
                f"Il servizio {status['service_name']} e gia presente. "
                "Usa update_sysmon_config (-c) oppure keep_existing_sysmon_config."
            ),
            "status": status,
        }

    exe_path = ensure_sysmon_binary()
    xml_path = generate_sysmon_config()
    ps = f'& "{exe_path}" -accepteula -i "{xml_path}"\nif ($LASTEXITCODE -ne 0) {{ throw "Sysmon -i exit code $LASTEXITCODE" }}'
    res = _run_elevated_powershell(ps, timeout_wait=30.0)
    new_status = get_sysmon_status()
    if res["ok"] and new_status["installed"]:
        update_config({
            "sysmon": {
                "mode": "installed",
                "service_name": new_status["service_name"],
                "config_path": str(xml_path),
            }
        })
    return {"ok": res["ok"] and new_status["installed"], "error": res["error"], "status": new_status}


def update_sysmon_config() -> dict[str, Any]:
    """Update rules of an already installed Sysmon service using `-c` (never `-i`)."""
    status = get_sysmon_status()
    if not status["installed"]:
        return {
            "ok": False,
            "error": "Sysmon non e installato. Esegui prima l'installazione (-i).",
            "status": status,
        }

    # Prefer the binary registered by the existing service, fallback to tools/sysmon/Sysmon64.exe
    exe_candidate = Path(status["binary_path"]) if status["binary_path"] else None
    if exe_candidate is None or not exe_candidate.is_file():
        exe_candidate = ensure_sysmon_binary()

    xml_path = generate_sysmon_config()
    svc_name = status["service_name"] or "Sysmon64"
    ps_lines = []
    if not status["running"]:
        ps_lines.append(f'Start-Service -Name "{svc_name}" -ErrorAction SilentlyContinue')
    ps_lines.append(f'& "{exe_candidate}" -accepteula -c "{xml_path}"')
    ps_lines.append('if ($LASTEXITCODE -ne 0) { throw "Sysmon -c exit code $LASTEXITCODE" }')

    res = _run_elevated_powershell("\n".join(ps_lines), timeout_wait=25.0)
    new_status = get_sysmon_status()
    if res["ok"]:
        update_config({
            "sysmon": {
                "mode": "update_config",
                "service_name": new_status["service_name"],
                "config_path": str(xml_path),
            }
        })
    return {"ok": res["ok"], "error": res["error"], "status": new_status}


def keep_existing_sysmon_config() -> dict[str, Any]:
    """Keep the existing Sysmon configuration untouched and record the user's choice."""
    status = get_sysmon_status()
    if not status["installed"]:
        return {"ok": False, "error": "Sysmon non risulta installato.", "status": status}

    update_config({
        "sysmon": {
            "mode": "keep_existing",
            "service_name": status["service_name"],
        }
    })
    return {"ok": True, "error": None, "status": get_sysmon_status()}


# ==============================================================================
# Step 4 Wizard: Browser Hardening (SACL Read Auditing -> Security Event ID 4663)
# ==============================================================================

def detect_browser_profiles() -> list[dict[str, Any]]:
    """Dynamically locate installed Chromium User Data and Firefox Profiles directories."""
    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    roaming_app = Path(os.environ.get("APPDATA", ""))

    candidates: list[tuple[str, str, Path]] = [
        ("Google Chrome", "chromium", local_app / "Google" / "Chrome" / "User Data"),
        ("Microsoft Edge", "chromium", local_app / "Microsoft" / "Edge" / "User Data"),
        ("Brave", "chromium", local_app / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ("Vivaldi", "chromium", local_app / "Vivaldi" / "User Data"),
        ("Opera", "chromium", roaming_app / "Opera Software" / "Opera Stable"),
        ("Opera GX", "chromium", roaming_app / "Opera Software" / "Opera GX Stable"),
        ("Mozilla Firefox", "firefox", roaming_app / "Mozilla" / "Firefox" / "Profiles"),
    ]

    found: list[dict[str, Any]] = []
    for browser_name, engine, path in candidates:
        if path.is_dir():
            sensitive_targets: list[str] = []
            if engine == "chromium":
                for rel in ("Local State", "Default\\Login Data", "Default\\Network\\Cookies", "Default\\Cookies"):
                    p = path / rel
                    if p.exists():
                        sensitive_targets.append(str(p))
            else:
                for prof in path.iterdir():
                    if prof.is_dir():
                        for fname in ("key4.db", "logins.json", "cookies.sqlite"):
                            p = prof / fname
                            if p.exists():
                                sensitive_targets.append(str(p))
            found.append({
                "browser": browser_name,
                "engine": engine,
                "path": str(path),
                "sensitive_files_found": len(sensitive_targets),
            })
    return found


def apply_browser_hardening(selected_paths: list[str] | None = None) -> dict[str, Any]:
    """Enable File System Object Access auditing and apply ReadData SACL on browser profiles via UAC."""
    detected = detect_browser_profiles()
    targets = selected_paths if selected_paths else [item["path"] for item in detected]
    targets = [p for p in targets if Path(p).exists()]

    if not targets:
        return {"ok": False, "error": "Nessuna cartella profilo browser rilevata su questo utente.", "protected_paths": []}

    escaped_paths = ", ".join("'" + p.replace("'", "''") + "'" for p in targets)
    ps_script = f"""
& auditpol.exe /set /subcategory:"File System" /success:enable /failure:enable | Out-Null
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    "Everyone",
    [System.Security.AccessControl.FileSystemRights]::ReadData,
    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AuditFlags]::Success
)
$paths = @({escaped_paths})
foreach ($p in $paths) {{
    if (Test-Path -LiteralPath $p) {{
        $acl = Get-Acl -LiteralPath $p -Audit
        $acl.AddAuditRule($rule)
        Set-Acl -LiteralPath $p -AclObject $acl
    }}
}}
"""
    res = _run_elevated_powershell(ps_script, timeout_wait=30.0)
    if res["ok"]:
        update_config({
            "browser_hardening": {
                "enabled": True,
                "protected_paths": targets,
            }
        })
    return {
        "ok": res["ok"],
        "error": res["error"],
        "protected_paths": targets if res["ok"] else [],
    }
