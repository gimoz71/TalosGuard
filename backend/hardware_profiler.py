"""TalosGuard Hardware Profiler & Pre-Flight Gatekeeper.

Dynamically inspects the host Windows 10/11 (x64) machine, validates minimum
requirements, assigns an auto-tuned AI tier (TIER_1..TIER_4), and writes
data/hardware_profile.json. Zero hardcoded paths or GPU assumptions.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Support running both as `python -m backend.hardware_profiler` and directly as a script
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.paths import HARDWARE_PROFILE_PATH, ROOT_DIR, ensure_runtime_dirs

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None  # Fallback to Win32 APIs / stdlib if invoked before venv

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore


# Minimum system requirements from SPEC.md
MIN_WIN10_BUILD = 19041
MIN_RAM_TOTAL_GB = 8.0
MIN_RAM_TOTAL_USABLE_TOLERANCE_GB = 7.4  # Accounts for hardware-reserved RAM on 8 GB systems
MIN_RAM_AVAILABLE_GB = 4.0
MIN_DISK_FREE_GB = 12.0
MIN_GPU_VRAM_GB = 4.0

# Win32 constant for IsProcessorFeaturePresent
PF_AVX2_INSTRUCTIONS_AVAILABLE = 40

# Subprocess flag to avoid console window flashes
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _check_dll_available(dll_name: str) -> bool:
    """Return True if a Windows system DLL can be loaded without error."""
    if os.name != "nt":
        return False
    try:
        ctypes.WinDLL(dll_name)
        return True
    except OSError:
        return False


def _is_user_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _inspect_os() -> dict[str, Any]:
    is_windows = platform.system() == "Windows"
    machine = platform.machine().lower()
    arch_env = os.environ.get("PROCESSOR_ARCHITEW6432", os.environ.get("PROCESSOR_ARCHITECTURE", "")).lower()
    is_64bit = ("64" in machine) or ("64" in arch_env) or (struct.calcsize("P") * 8 == 64)

    major = minor = build = 0
    ubr = 0
    display_version = ""
    product_name = platform.platform()

    if is_windows:
        ver = sys.getwindowsversion()
        major, minor, build = ver.major, ver.minor, ver.build
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                ) as key:
                    product_name, _ = winreg.QueryValueEx(key, "ProductName")
                    try:
                        display_version, _ = winreg.QueryValueEx(key, "DisplayVersion")
                    except FileNotFoundError:
                        display_version = ""
                    try:
                        ubr, _ = winreg.QueryValueEx(key, "UBR")
                    except FileNotFoundError:
                        ubr = 0
            except OSError:
                pass
        # Windows 11 keeps ProductName="Windows 10 ..." in registry; normalize via build >= 22000
        if build >= 22000 and "Windows 10" in product_name:
            product_name = product_name.replace("Windows 10", "Windows 11")

    return {
        "system": platform.system(),
        "product_name": product_name,
        "display_version": display_version,
        "major": major,
        "minor": minor,
        "build": build,
        "ubr": ubr,
        "architecture": platform.machine(),
        "is_windows": is_windows,
        "is_64bit": is_64bit,
        "is_admin": _is_user_admin(),
    }


def _detect_avx2() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.kernel32.IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE))
        except Exception:
            pass
    return False


def _inspect_cpu() -> dict[str, Any]:
    model = platform.processor() or "Unknown CPU"
    if winreg is not None and os.name == "nt":
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                reg_name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if reg_name:
                    model = str(reg_name).strip()
        except OSError:
            pass

    if psutil is not None:
        physical = psutil.cpu_count(logical=False) or os.cpu_count() or 1
        logical = psutil.cpu_count(logical=True) or physical
    else:
        logical = os.cpu_count() or 1
        physical = max(1, logical // 2)

    return {
        "model": model,
        "physical_cores": int(physical),
        "logical_cores": int(logical),
        "avx2": _detect_avx2(),
    }


def _inspect_ram() -> dict[str, Any]:
    if psutil is not None:
        vm = psutil.virtual_memory()
        total_bytes = vm.total
        avail_bytes = vm.available
        percent = float(vm.percent)
    else:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        total_bytes = mem.ullTotalPhys
        avail_bytes = mem.ullAvailPhys
        percent = float(mem.dwMemoryLoad)

    return {
        "total_gb": round(total_bytes / (1024**3), 2),
        "available_gb": round(avail_bytes / (1024**3), 2),
        "used_percent": round(percent, 1),
    }


def _resolve_existing_parent(path: Path) -> Path:
    current = path
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def _inspect_storage() -> dict[str, Any]:
    install_target = _resolve_existing_parent(ROOT_DIR)
    install_usage = shutil.disk_usage(install_target)

    ollama_env = os.environ.get("OLLAMA_MODELS")
    ollama_dir = Path(ollama_env) if ollama_env else (Path.home() / ".ollama" / "models")
    ollama_target = _resolve_existing_parent(ollama_dir)
    ollama_usage = shutil.disk_usage(ollama_target)

    install_drive = install_target.drive or str(install_target)
    ollama_drive = ollama_target.drive or str(ollama_target)

    return {
        "install_path": str(ROOT_DIR),
        "install_drive": install_drive,
        "install_free_gb": round(install_usage.free / (1024**3), 2),
        "install_total_gb": round(install_usage.total / (1024**3), 2),
        "ollama_models_path": str(ollama_dir),
        "ollama_drive": ollama_drive,
        "ollama_free_gb": round(ollama_usage.free / (1024**3), 2),
        "same_volume": install_drive.lower() == ollama_drive.lower(),
    }


def _query_nvidia_smi() -> list[dict[str, Any]]:
    """Query NVIDIA GPUs via nvidia-smi for exact dedicated VRAM and driver version."""
    candidates: list[str] = []
    which_smi = shutil.which("nvidia-smi")
    if which_smi:
        candidates.append(which_smi)
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    candidates.extend([
        str(Path(sys_root) / "System32" / "nvidia-smi.exe"),
        str(Path(prog_files) / "NVIDIA Corporation" / "NVSMI" / "nvidia-smi.exe"),
    ])

    smi_path = next((p for p in candidates if Path(p).is_file()), None)
    if not smi_path:
        return []

    try:
        proc = subprocess.run(
            [
                smi_path,
                "--query-gpu=name,memory.total,memory.free,driver_version",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            return []
        gpus: list[dict[str, Any]] = []
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 4:
                continue
            name, mem_total_mb, mem_free_mb, driver = parts[0], parts[1], parts[2], parts[3]
            try:
                vram_gb = round(float(mem_total_mb) / 1024.0, 2)
                vram_free_gb = round(float(mem_free_mb) / 1024.0, 2)
            except ValueError:
                vram_gb = 0.0
                vram_free_gb = 0.0
            gpus.append({
                "name": name,
                "vendor": "NVIDIA",
                "vram_gb": vram_gb,
                "vram_free_gb": vram_free_gb,
                "driver_version": driver,
                "is_dedicated": True,
                "source": "nvidia-smi",
            })
        return gpus
    except Exception:
        return []


def _read_registry_gpu_vram() -> dict[str, float]:
    """Read 64-bit HardwareInformation.qwMemorySize from Windows Display class registry."""
    vram_map: dict[str, float] = {}
    if winreg is None or os.name != "nt":
        return vram_map

    base_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as base_key:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(base_key, idx)
                    idx += 1
                except OSError:
                    break
                if not sub_name.isdigit():
                    continue
                try:
                    with winreg.OpenKey(base_key, sub_name) as sub_key:
                        desc, _ = winreg.QueryValueEx(sub_key, "DriverDesc")
                        qw_mem = None
                        for val_name in ("HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize"):
                            try:
                                raw_val, _ = winreg.QueryValueEx(sub_key, val_name)
                                if isinstance(raw_val, int):
                                    qw_mem = raw_val
                                elif isinstance(raw_val, bytes) and len(raw_val) in (4, 8):
                                    qw_mem = int.from_bytes(raw_val, "little")
                                if qw_mem:
                                    break
                            except FileNotFoundError:
                                continue
                        if desc and qw_mem and qw_mem > 0:
                            vram_map[str(desc).strip().lower()] = round(qw_mem / (1024**3), 2)
                except OSError:
                    continue
    except OSError:
        pass
    return vram_map


def _classify_vendor(name: str) -> str:
    low = name.lower()
    if "nvidia" in low or "geforce" in low or "quadro" in low or "rtx" in low or "gtx" in low:
        return "NVIDIA"
    if "amd" in low or "radeon" in low or "firepro" in low:
        return "AMD"
    if "intel" in low:
        return "Intel"
    return "Other"


def _is_dedicated_gpu(name: str, vendor: str, vram_gb: float) -> bool:
    low = name.lower()
    # Virtual / basic display adapters are never compute GPUs
    if any(k in low for k in ("microsoft basic", "vmware", "virtualbox", "parsec", "meta virtual", "citrix")):
        return False
    if vendor == "NVIDIA":
        return True
    if vendor == "Intel":
        # Intel Arc discrete GPUs vs integrated UHD/HD/Iris
        return "arc" in low and vram_gb >= 4.0
    if vendor == "AMD":
        # Integrated AMD APUs typically report <= 2 GB dedicated VRAM and generic "Radeon(TM) Graphics"
        if vram_gb >= 3.5:
            return True
        if any(k in low for k in ("rx ", "xt", "pro w", "vega 56", "vega 64", "radeon vii")):
            return True
        return False
    return vram_gb >= 4.0


def _query_cim_gpus() -> list[dict[str, Any]]:
    """Query Win32_VideoController via PowerShell CIM and enrich with 64-bit registry VRAM."""
    if os.name != "nt":
        return []
    ps_cmd = (
        "Get-CimInstance Win32_VideoController | "
        "Select-Object Name, AdapterRAM, DriverVersion, Status | "
        "ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        raw = json.loads(proc.stdout)
        items = raw if isinstance(raw, list) else [raw]
    except Exception:
        return []

    reg_vram = _read_registry_gpu_vram()
    gpus: list[dict[str, Any]] = []
    for item in items:
        name = str(item.get("Name") or "").strip()
        if not name:
            continue
        vendor = _classify_vendor(name)
        adapter_ram = item.get("AdapterRAM") or 0
        try:
            cim_vram_gb = round(float(adapter_ram) / (1024**3), 2) if adapter_ram else 0.0
        except (TypeError, ValueError):
            cim_vram_gb = 0.0

        # Prefer 64-bit registry value (fixes 4 GB cap of Win32_VideoController.AdapterRAM)
        vram_gb = reg_vram.get(name.lower(), cim_vram_gb)
        if cim_vram_gb > vram_gb:
            vram_gb = cim_vram_gb

        gpus.append({
            "name": name,
            "vendor": vendor,
            "vram_gb": vram_gb,
            "vram_free_gb": None,
            "driver_version": str(item.get("DriverVersion") or "unknown"),
            "is_dedicated": _is_dedicated_gpu(name, vendor, vram_gb),
            "source": "cim+registry",
        })
    return gpus


def _inspect_gpus() -> dict[str, Any]:
    nvidia_gpus = _query_nvidia_smi()
    cim_gpus = _query_cim_gpus()

    merged: list[dict[str, Any]] = list(nvidia_gpus)
    existing_names = {g["name"].lower() for g in merged}

    for gpu in cim_gpus:
        low = gpu["name"].lower()
        # Avoid duplicating NVIDIA cards already returned with exact VRAM by nvidia-smi
        if gpu["vendor"] == "NVIDIA" and any(low in n or n in low for n in existing_names):
            continue
        merged.append(gpu)
        existing_names.add(low)

    cuda_available = _check_dll_available("nvcuda.dll") or len(nvidia_gpus) > 0
    rocm_available = _check_dll_available("amdhip64.dll") or (shutil.which("rocminfo") is not None)
    vulkan_available = _check_dll_available("vulkan-1.dll")

    # Select best compute-capable GPU (>= 4 GB dedicated VRAM and at least one compute API)
    eligible = [
        g
        for g in merged
        if g["is_dedicated"]
        and g["vram_gb"] >= MIN_GPU_VRAM_GB
        and (
            (g["vendor"] == "NVIDIA" and (cuda_available or vulkan_available))
            or (g["vendor"] == "AMD" and (rocm_available or vulkan_available))
            or (g["vendor"] == "Intel" and vulkan_available)
        )
    ]
    best_gpu = max(eligible, key=lambda g: g["vram_gb"]) if eligible else None

    return {
        "devices": merged,
        "count": len(merged),
        "backends": {
            "cuda": cuda_available,
            "rocm": rocm_available,
            "vulkan": vulkan_available,
        },
        "has_compatible_gpu": best_gpu is not None,
        "primary_gpu": best_gpu,
    }


def _evaluate_requirements(
    os_info: dict[str, Any],
    cpu_info: dict[str, Any],
    ram_info: dict[str, Any],
    storage_info: dict[str, Any],
    gpu_info: dict[str, Any],
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    blocking: list[str] = []
    warnings: list[str] = []

    # 1. OS check
    os_ok = os_info["is_windows"] and os_info["is_64bit"] and os_info["build"] >= MIN_WIN10_BUILD
    checks.append({
        "id": "os",
        "label": "Sistema Operativo (Windows 10 build 19041+ / Windows 11 x64)",
        "passed": os_ok,
        "actual": f"{os_info['product_name']} (Build {os_info['build']}, {os_info['architecture']})",
        "required": f"Windows 10 Build >= {MIN_WIN10_BUILD} (64-bit)",
    })
    if not os_ok:
        blocking.append(
            f"OS non supportato: rilevato {os_info['product_name']} (Build {os_info['build']}, "
            f"64-bit={os_info['is_64bit']}). Richiesto Windows 10 build {MIN_WIN10_BUILD}+ o Windows 11 x64."
        )

    # 2. RAM check
    ram_total_ok = ram_info["total_gb"] >= MIN_RAM_TOTAL_USABLE_TOLERANCE_GB
    ram_avail_ok = ram_info["available_gb"] >= MIN_RAM_AVAILABLE_GB
    ram_ok = ram_total_ok and ram_avail_ok
    checks.append({
        "id": "ram",
        "label": "Memoria RAM (>= 8 GB totali e >= 4 GB disponibili)",
        "passed": ram_ok,
        "actual": f"{ram_info['total_gb']} GB totali / {ram_info['available_gb']} GB disponibili",
        "required": f">= {MIN_RAM_TOTAL_GB:.0f} GB totali e >= {MIN_RAM_AVAILABLE_GB:.0f} GB disponibili",
    })
    if not ram_total_ok:
        blocking.append(
            f"RAM totale insufficiente: {ram_info['total_gb']} GB rilevati (minimo richiesto: 8 GB)."
        )
    elif not ram_avail_ok:
        blocking.append(
            f"RAM disponibile insufficiente: {ram_info['available_gb']} GB liberi "
            f"(minimo richiesto: 4 GB disponibili; chiudi applicazioni pesanti e riprova)."
        )

    # 3. Storage check
    install_disk_ok = storage_info["install_free_gb"] >= MIN_DISK_FREE_GB
    ollama_disk_ok = storage_info["ollama_free_gb"] >= MIN_DISK_FREE_GB
    disk_ok = install_disk_ok and ollama_disk_ok
    checks.append({
        "id": "storage",
        "label": "Spazio su Disco (>= 12 GB liberi)",
        "passed": disk_ok,
        "actual": (
            f"Installazione ({storage_info['install_drive']}): {storage_info['install_free_gb']} GB liberi | "
            f"Modelli Ollama ({storage_info['ollama_drive']}): {storage_info['ollama_free_gb']} GB liberi"
        ),
        "required": f">= {MIN_DISK_FREE_GB:.0f} GB liberi",
    })
    if not install_disk_ok:
        blocking.append(
            f"Spazio libero insufficiente sul volume di installazione ({storage_info['install_drive']}): "
            f"{storage_info['install_free_gb']} GB (minimo: 12 GB)."
        )
    if not ollama_disk_ok and not storage_info["same_volume"]:
        blocking.append(
            f"Spazio libero insufficiente sul volume modelli Ollama ({storage_info['ollama_drive']}): "
            f"{storage_info['ollama_free_gb']} GB (minimo: 12 GB)."
        )

    # 4. Compute capability (Compatible GPU OR CPU AVX2)
    compute_ok = gpu_info["has_compatible_gpu"] or cpu_info["avx2"]
    gpu_summary = (
        f"{gpu_info['primary_gpu']['name']} ({gpu_info['primary_gpu']['vram_gb']} GB VRAM)"
        if gpu_info["primary_gpu"]
        else "Nessuna GPU dedicata >= 4 GB"
    )
    checks.append({
        "id": "compute",
        "label": "Accelerazione AI (GPU compatibile >= 4 GB VRAM oppure CPU con AVX2)",
        "passed": compute_ok,
        "actual": f"GPU: {gpu_summary} | CPU AVX2: {'Si' if cpu_info['avx2'] else 'No'}",
        "required": "GPU dedicata compatibile (>= 4 GB VRAM) oppure CPU x64 con supporto AVX2",
    })
    if not compute_ok:
        blocking.append(
            "Nessuna GPU compatibile rilevata e CPU priva di supporto istruzioni AVX2: "
            "l'inferenza AI locale non puo essere eseguita su questo hardware."
        )

    if not os_info["is_admin"]:
        warnings.append(
            "Sessione non elevata (non amministratore): l'installazione di Sysmon e l'hardening SACL "
            "richiederanno conferma UAC nello Step 3/4 del Wizard."
        )

    return {
        "passed": len(blocking) == 0,
        "checks": checks,
        "blocking_reasons": blocking,
        "warnings": warnings,
    }


def _assign_tier(
    cpu_info: dict[str, Any],
    ram_info: dict[str, Any],
    gpu_info: dict[str, Any],
    passed: bool,
) -> dict[str, Any]:
    if not passed:
        return {
            "id": "UNSUPPORTED",
            "label": "Hardware non compatibile",
            "mode": "none",
            "recommended_model": None,
            "alternative_models": [],
            "num_ctx": 0,
            "num_gpu": 0,
            "num_thread": 0,
            "keep_alive": "0",
            "pause_thresholds": {},
        }

    primary_gpu = gpu_info["primary_gpu"]
    half_cores = max(2, cpu_info["physical_cores"] // 2)

    if primary_gpu is not None and primary_gpu["vram_gb"] >= 7.5:
        return {
            "id": "TIER_1_GPU_HIGH",
            "label": "Tier 1 — GPU Dedicata Alta (>= 8 GB VRAM)",
            "mode": "gpu",
            "recommended_model": "qwen3:8b",
            "alternative_models": ["qwen2.5-coder:7b", "qwen3:4b"],
            "num_ctx": 8192,
            "num_gpu": -1,
            "num_thread": half_cores,
            "keep_alive": "0",
            "pause_thresholds": {
                "vram_percent": 80,
                "cpu_percent": 85,
                "ram_percent": 88,
            },
        }

    if primary_gpu is not None and primary_gpu["vram_gb"] >= MIN_GPU_VRAM_GB:
        return {
            "id": "TIER_2_GPU_MID",
            "label": "Tier 2 — GPU Dedicata Media (4–7 GB VRAM)",
            "mode": "gpu",
            "recommended_model": "qwen3:4b",
            "alternative_models": ["qwen2.5:3b"],
            "num_ctx": 4096,
            "num_gpu": -1,
            "num_thread": half_cores,
            "keep_alive": "0",
            "pause_thresholds": {
                "vram_percent": 75,
                "cpu_percent": 85,
                "ram_percent": 85,
            },
        }

    if ram_info["total_gb"] >= 15.0:
        return {
            "id": "TIER_3_CPU_STANDARD",
            "label": "Tier 3 — CPU Standard (RAM >= 16 GB, AVX2)",
            "mode": "cpu",
            "recommended_model": "qwen2.5:3b",
            "alternative_models": ["qwen3:4b"],
            "num_ctx": 4096,
            "num_gpu": 0,
            "num_thread": half_cores,
            "keep_alive": "0",
            "pause_thresholds": {
                "vram_percent": 100,
                "cpu_percent": 50,
                "ram_percent": 82,
            },
        }

    return {
        "id": "TIER_4_MINIMAL",
        "label": "Tier 4 — Profilo Minimale (RAM 8–15 GB, Batch/Idle)",
        "mode": "cpu_batch",
        "recommended_model": "qwen3:1.7b",
        "alternative_models": ["qwen2.5:1.5b"],
        "num_ctx": 2048,
        "num_gpu": 0,
        "num_thread": max(1, cpu_info["physical_cores"] // 2),
        "keep_alive": "0",
        "pause_thresholds": {
            "vram_percent": 100,
            "cpu_percent": 45,
            "ram_percent": 80,
        },
    }


def collect_hardware_profile(save: bool = True) -> dict[str, Any]:
    """Run full host inspection, evaluate requirements, assign Tier, and optionally save JSON."""
    os_info = _inspect_os()
    cpu_info = _inspect_cpu()
    ram_info = _inspect_ram()
    storage_info = _inspect_storage()
    gpu_info = _inspect_gpus()
    requirements = _evaluate_requirements(os_info, cpu_info, ram_info, storage_info, gpu_info)
    tier = _assign_tier(cpu_info, ram_info, gpu_info, requirements["passed"])

    profile: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "os": os_info,
        "cpu": cpu_info,
        "ram": ram_info,
        "storage": storage_info,
        "gpu": gpu_info,
        "requirements": requirements,
        "tier": tier,
    }

    if save:
        ensure_runtime_dirs()
        HARDWARE_PROFILE_PATH.write_text(
            json.dumps(profile, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    return profile


def _print_preflight_report(profile: dict[str, Any]) -> None:
    os_i = profile["os"]
    cpu_i = profile["cpu"]
    ram_i = profile["ram"]
    sto_i = profile["storage"]
    gpu_i = profile["gpu"]
    req = profile["requirements"]
    tier = profile["tier"]

    print("=" * 64)
    print("  TalosGuard - Report Diagnostico Hardware (Pre-Flight)")
    print("=" * 64)
    print(f"  OS      : {os_i['product_name']} {os_i['display_version']} (Build {os_i['build']}.{os_i['ubr']}, {os_i['architecture']})")
    print(f"  UAC     : {'Amministratore' if os_i['is_admin'] else 'Utente Standard (UAC su richiesta)'}")
    print(f"  CPU     : {cpu_i['model']} ({cpu_i['physical_cores']}C / {cpu_i['logical_cores']}T, AVX2={'Si' if cpu_i['avx2'] else 'No'})")
    print(f"  RAM     : {ram_i['total_gb']} GB totali ({ram_i['available_gb']} GB disponibili)")
    print(f"  Disco   : {sto_i['install_drive']} {sto_i['install_free_gb']} GB liberi | Ollama ({sto_i['ollama_drive']}): {sto_i['ollama_free_gb']} GB liberi")
    if gpu_i["devices"]:
        for idx, g in enumerate(gpu_i["devices"], 1):
            kind = "Dedicata" if g["is_dedicated"] else "Integrata/Altra"
            print(f"  GPU #{idx}  : {g['name']} [{g['vendor']}, {kind}] - {g['vram_gb']} GB VRAM (Driver {g['driver_version']})")
    else:
        print("  GPU     : Nessuna GPU rilevata")
    backends = gpu_i["backends"]
    print(f"  API GPU : CUDA={'Si' if backends['cuda'] else 'No'} | ROCm={'Si' if backends['rocm'] else 'No'} | Vulkan={'Si' if backends['vulkan'] else 'No'}")
    print("-" * 64)
    print("  VERIFICA REQUISITI MINIMI:")
    for chk in req["checks"]:
        tag = "[PASS]" if chk["passed"] else "[FAIL]"
        print(f"   {tag} {chk['label']}")
    print("-" * 64)

    if req["passed"]:
        print(f"  ESITO   : PASS — Requisiti minimi soddisfatti")
        print(f"  PROFILO : {tier['id']} ({tier['label']})")
        print(f"  MODELLO : {tier['recommended_model']} (num_ctx={tier['num_ctx']}, keep_alive={tier['keep_alive']})")
        print(f"  SALVATO : {HARDWARE_PROFILE_PATH}")
    else:
        print("  ESITO   : BLOCCO — Requisiti minimi NON soddisfatti:")
        for reason in req["blocking_reasons"]:
            print(f"   * {reason}")

    if req["warnings"]:
        print("  NOTE:")
        for warn in req["warnings"]:
            print(f"   ! {warn}")
    print("=" * 64)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TalosGuard Hardware Profiler & Pre-Flight Gatekeeper")
    parser.add_argument("--preflight", action="store_true", help="Stampa report diagnostico e ritorna exit code 2 su blocco.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Stampa il profilo JSON su stdout.")
    parser.add_argument("--no-save", action="store_true", help="Non scrivere data/hardware_profile.json.")
    args = parser.parse_args(argv)

    profile = collect_hardware_profile(save=not args.no_save)

    if args.as_json:
        print(json.dumps(profile, indent=2, ensure_ascii=False))
    else:
        _print_preflight_report(profile)

    if args.preflight and not profile["requirements"]["passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
