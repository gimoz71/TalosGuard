"""Dynamic Resource Governor ("Zero-Idle" & Gaming/3D Auto-Pause)."""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import time
from typing import Any

from backend.config import load_config, update_config

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

GOVERNOR_PROFILES: dict[str, dict[str, Any]] = {
    "Auto-Adattivo": {
        "vram_pause_percent": 80,
        "cpu_pause_percent": 85,
        "ram_pause_percent": 88,
        "pause_on_heavy_process": True,
        "description": "Adatta automaticamente le soglie al Tier hardware rilevato.",
    },
    "Eco / Gaming": {
        "vram_pause_percent": 60,
        "cpu_pause_percent": 65,
        "ram_pause_percent": 78,
        "pause_on_heavy_process": True,
        "description": "Massima priorita a giochi, 3D e fluidita: sospende l'AI al minimo carico.",
    },
    "Bilanciato": {
        "vram_pause_percent": 80,
        "cpu_pause_percent": 85,
        "ram_pause_percent": 88,
        "pause_on_heavy_process": True,
        "description": "Equilibrio tra reattivita degli alert e comfort di lavoro.",
    },
    "Deep Audit": {
        "vram_pause_percent": 92,
        "cpu_pause_percent": 95,
        "ram_pause_percent": 94,
        "pause_on_heavy_process": False,
        "description": "Priorita all'analisi immediata degli eventi, pausa solo su saturazione critica.",
    },
}


class _MEMORYSTATUSEX(ctypes.Structure):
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


class ResourceGovernor:
    """Monitors CPU, RAM, GPU/VRAM and heavy processes to govern AI inference."""

    def __init__(self) -> None:
        self._has_nvidia_smi = shutil.which("nvidia-smi") is not None
        self._last_gpu_poll: float = 0.0
        self._cached_gpu: dict[str, Any] = {
            "gpu_util_percent": None,
            "vram_used_mb": 0.0,
            "vram_total_mb": 0.0,
            "vram_percent": None,
        }
        if psutil is not None:
            # Prime CPU percent measurement so subsequent calls are non-blocking
            psutil.cpu_percent(interval=None)

    def _read_ram(self) -> tuple[float, float, float]:
        if psutil is not None:
            vm = psutil.virtual_memory()
            total_gb = round(vm.total / (1024 ** 3), 2)
            used_gb = round((vm.total - vm.available) / (1024 ** 3), 2)
            return float(vm.percent), used_gb, total_gb

        if os.name == "nt":
            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_gb = round(stat.ullTotalPhys / (1024 ** 3), 2)
                used_gb = round((stat.ullTotalPhys - stat.ullAvailPhys) / (1024 ** 3), 2)
                return float(stat.dwMemoryLoad), used_gb, total_gb
        return 0.0, 0.0, 0.0

    def _read_cpu(self) -> float:
        if psutil is not None:
            return round(float(psutil.cpu_percent(interval=None)), 1)
        return 0.0

    def _read_gpu(self) -> dict[str, Any]:
        now = time.monotonic()
        if not self._has_nvidia_smi or (now - self._last_gpu_poll) < 2.0:
            return dict(self._cached_gpu)

        self._last_gpu_poll = now
        try:
            proc = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=utilization.gpu,memory.used,memory.total",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=2.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first_line = proc.stdout.strip().splitlines()[0]
                parts = [p.strip() for p in first_line.split(",")]
                if len(parts) >= 3:
                    gpu_util = float(parts[0])
                    vram_used = float(parts[1])
                    vram_total = float(parts[2])
                    vram_pct = round((vram_used / vram_total) * 100.0, 1) if vram_total > 0 else 0.0
                    self._cached_gpu = {
                        "gpu_util_percent": gpu_util,
                        "vram_used_mb": round(vram_used, 1),
                        "vram_total_mb": round(vram_total, 1),
                        "vram_percent": vram_pct,
                    }
        except Exception:
            pass
        return dict(self._cached_gpu)

    def _detect_heavy_process(self, heavy_names: list[str]) -> str | None:
        if psutil is None or not heavy_names:
            return None
        targets = {n.strip().lower() for n in heavy_names if n.strip()}
        try:
            for proc in psutil.process_iter(["name"]):
                name = (proc.info.get("name") or "").lower()
                if name in targets:
                    return proc.info.get("name")
        except Exception:
            pass
        return None

    def evaluate(self) -> dict[str, Any]:
        """Return current telemetry and whether AI inference should be paused."""
        cfg = load_config()["governor"]
        profile_name = str(cfg.get("profile") or "Auto-Adattivo")
        profile_meta = GOVERNOR_PROFILES.get(profile_name, GOVERNOR_PROFILES["Auto-Adattivo"])

        cpu_pct = self._read_cpu()
        ram_pct, ram_used_gb, ram_total_gb = self._read_ram()
        gpu = self._read_gpu()
        heavy_proc = self._detect_heavy_process(cfg.get("heavy_processes") or [])

        vram_thresh = int(cfg.get("vram_pause_percent") or profile_meta["vram_pause_percent"])
        cpu_thresh = int(cfg.get("cpu_pause_percent") or profile_meta["cpu_pause_percent"])
        ram_thresh = int(cfg.get("ram_pause_percent") or profile_meta["ram_pause_percent"])
        pause_on_heavy = bool(profile_meta.get("pause_on_heavy_process", True))

        paused = False
        reasons: list[str] = []

        if heavy_proc and pause_on_heavy:
            paused = True
            reasons.append(f"Processo pesante attivo ({heavy_proc})")
        if gpu["vram_percent"] is not None and gpu["vram_percent"] >= vram_thresh:
            paused = True
            reasons.append(f"VRAM {gpu['vram_percent']:.0f}% >= {vram_thresh}%")
        if cpu_pct >= cpu_thresh:
            paused = True
            reasons.append(f"CPU {cpu_pct:.0f}% >= {cpu_thresh}%")
        if ram_pct >= ram_thresh:
            paused = True
            reasons.append(f"RAM {ram_pct:.0f}% >= {ram_thresh}%")

        return {
            "paused": paused,
            "pause_reason": "; ".join(reasons) if reasons else None,
            "state": "paused" if paused else "active",
            "profile": profile_name,
            "thresholds": {
                "vram_pause_percent": vram_thresh,
                "cpu_pause_percent": cpu_thresh,
                "ram_pause_percent": ram_thresh,
                "max_cpu_threads": int(cfg.get("max_cpu_threads") or 4),
            },
            "metrics": {
                "cpu_percent": cpu_pct,
                "ram_percent": round(ram_pct, 1),
                "ram_used_gb": ram_used_gb,
                "ram_total_gb": ram_total_gb,
                "gpu_util_percent": gpu["gpu_util_percent"],
                "vram_used_mb": gpu["vram_used_mb"],
                "vram_total_mb": gpu["vram_total_mb"],
                "vram_percent": gpu["vram_percent"],
                "heavy_process_detected": heavy_proc,
            },
        }

    @staticmethod
    def apply_profile(profile_name: str) -> dict[str, Any]:
        if profile_name not in GOVERNOR_PROFILES:
            raise ValueError(f"Profilo non valido: {profile_name}")
        preset = GOVERNOR_PROFILES[profile_name]
        return update_config(
            {
                "governor": {
                    "profile": profile_name,
                    "vram_pause_percent": preset["vram_pause_percent"],
                    "cpu_pause_percent": preset["cpu_pause_percent"],
                    "ram_pause_percent": preset["ram_pause_percent"],
                }
            }
        )["governor"]

    @staticmethod
    def update_quotas(
        vram_pause_percent: int | None = None,
        cpu_pause_percent: int | None = None,
        ram_pause_percent: int | None = None,
        max_cpu_threads: int | None = None,
    ) -> dict[str, Any]:
        patch: dict[str, Any] = {}
        if vram_pause_percent is not None:
            patch["vram_pause_percent"] = max(30, min(98, int(vram_pause_percent)))
        if cpu_pause_percent is not None:
            patch["cpu_pause_percent"] = max(30, min(98, int(cpu_pause_percent)))
        if ram_pause_percent is not None:
            patch["ram_pause_percent"] = max(40, min(98, int(ram_pause_percent)))
        if max_cpu_threads is not None:
            patch["max_cpu_threads"] = max(1, min(64, int(max_cpu_threads)))
            update_config({"ollama": {"num_thread": patch["max_cpu_threads"]}})
        return update_config({"governor": patch})["governor"]
