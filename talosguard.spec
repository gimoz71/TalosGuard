# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for TalosGuard --onefile Windows executable (UAC Admin)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve()

datas = [
    (str(ROOT / "frontend"), "frontend"),
]
binaries = []
hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.websockets_impl",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "websockets",
    "pystray._win32",
    "PIL._tkinter_finder",
    "backend.main",
    "backend.paths",
    "backend.config",
    "backend.hardware_profiler",
    "backend.ollama_client",
    "backend.sysmon_manager",
    "backend.database",
    "backend.resource_governor",
    "backend.collector",
    "backend.rules_engine",
    "backend.ai_analyst",
    "backend.dfir_launcher",
    "backend.sentinel_core",
    "backend.report_gen",
    "backend.notifier",
    "backend.toast_action",
    "desktop.tray",
]

# Collect pywebview (including WebView2/pythonnet DLLs if installed)
for pkg in ("webview", "clr_loader", "pythonnet"):
    try:
        p_datas, p_bins, p_hidden = collect_all(pkg)
        datas += p_datas
        binaries += p_bins
        hiddenimports += p_hidden
    except Exception:
        pass

hiddenimports += collect_submodules("uvicorn")

block_cipher = None

a = Analysis(
    [str(ROOT / "desktop" / "run_talosguard.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=list(dict.fromkeys(hiddenimports)),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "scipy", "pandas"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="TalosGuard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon=str(ROOT / "desktop" / "talosguard.ico"),
)
