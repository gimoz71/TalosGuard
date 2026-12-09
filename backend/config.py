"""Thread-safe configuration management for TalosGuard (data/config.json)."""

from __future__ import annotations

import copy
import json
import threading
from typing import Any

from backend.paths import (
    CONFIG_PATH,
    HARDWARE_PROFILE_PATH,
    SYSMON_CONFIG_PATH,
    ensure_runtime_dirs,
)

_CONFIG_LOCK = threading.RLock()

DEFAULT_HEAVY_PROCESSES: list[str] = [
    "blender.exe",
    "unrealengine.exe",
    "unrealeditor.exe",
    "unity.exe",
    "maya.exe",
    "3dsmax.exe",
    "cinema 4d.exe",
    "houdinifx.exe",
    "resolve.exe",
    "adobe premiere pro.exe",
    "afterfx.exe",
    "obs64.exe",
    "cyberpunk2077.exe",
    "eldenring.exe",
    "cs2.exe",
    "valorant-win64-shipping.exe",
    "gta5.exe",
    "rdr2.exe",
    "starfield.exe",
    "cl.exe",
    "link.exe",
    "msbuild.exe",
    "rustc.exe",
]


def _load_hardware_profile() -> dict[str, Any]:
    if HARDWARE_PROFILE_PATH.is_file():
        try:
            return json.loads(HARDWARE_PROFILE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def build_default_config() -> dict[str, Any]:
    """Build hardware-aware default configuration from hardware_profile.json if available."""
    hw = _load_hardware_profile()
    tier = hw.get("tier") or {}
    pause = tier.get("pause_thresholds") or {}

    return {
        "wizard_completed": False,
        "ollama": {
            "host": "http://127.0.0.1:11434",
            "model": tier.get("recommended_model") or "qwen3:4b",
            "backend": "auto",  # auto | native | vulkan | cpu
            "env_overrides": {},
            "num_ctx": int(tier.get("num_ctx") or 4096),
            "num_gpu": int(tier.get("num_gpu") if tier.get("num_gpu") is not None else -1),
            "num_thread": int(tier.get("num_thread") or 4),
            "keep_alive": str(tier.get("keep_alive") or "0"),
            "think": False,
            "self_test_passed": False,
        },
        "sysmon": {
            "mode": "unconfigured",  # unconfigured | installed | update_config | keep_existing
            "service_name": None,
            "config_path": str(SYSMON_CONFIG_PATH),
        },
        "browser_hardening": {
            "enabled": False,
            "protected_paths": [],
        },
        "governor": {
            "profile": "Auto-Adattivo",  # Auto-Adattivo | Eco / Gaming | Bilanciato | Deep Audit
            "vram_pause_percent": int(pause.get("vram_percent") or 80),
            "cpu_pause_percent": int(pause.get("cpu_percent") or 85),
            "ram_pause_percent": int(pause.get("ram_percent") or 88),
            "max_cpu_threads": int(tier.get("num_thread") or 4),
            "poll_interval_seconds": 2,
            "heavy_processes": list(DEFAULT_HEAVY_PROCESSES),
        },
        "dfir": {
            "velociraptor_path": "",
            "velociraptor_args": ["gui"],
        },
        "notifications": {
            "toast_enabled": True,
            "sound_enabled": True,
        },
        "desktop": {
            "minimize_to_tray": True,
            "close_to_tray": True,
        },
    }


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config() -> dict[str, Any]:
    """Load config.json merged over hardware-aware defaults."""
    with _CONFIG_LOCK:
        defaults = build_default_config()
        if not CONFIG_PATH.is_file():
            return defaults
        try:
            stored = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(stored, dict):
                return _deep_merge(defaults, stored)
        except Exception:
            pass
        return defaults


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Persist configuration atomically to data/config.json."""
    with _CONFIG_LOCK:
        ensure_runtime_dirs()
        tmp_path = CONFIG_PATH.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp_path.replace(CONFIG_PATH)
        return copy.deepcopy(cfg)


def update_config(patch: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge a partial update into data/config.json and persist it."""
    with _CONFIG_LOCK:
        current = load_config()
        merged = _deep_merge(current, patch)
        return save_config(merged)
