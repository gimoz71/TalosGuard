"""FastAPI REST & WebSocket backend for TalosGuard."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.autostart import is_autostart_enabled, set_autostart_enabled
from backend.config import load_config, update_config
from backend.dfir_launcher import configure_dfir, get_dfir_status, launch_velociraptor_gui
from backend.hardware_profiler import collect_hardware_profile
from backend.ollama_client import OllamaClient
from backend.paths import (
    ALERTS_REPORT_PATH,
    FRONTEND_DIR,
    HARDWARE_PROFILE_PATH,
    MACHINE_ID,
    MACHINES_DIR,
)
from backend.resource_governor import GOVERNOR_PROFILES, ResourceGovernor
from backend.sentinel_core import SentinelEngine, terminate_process_safe
from backend.sysmon_manager import (
    apply_browser_hardening,
    detect_browser_profiles,
    get_sysmon_status,
    install_sysmon,
    keep_existing_sysmon_config,
    update_sysmon_config,
)

engine = SentinelEngine()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine.start()
    try:
        yield
    finally:
        engine.stop()


app = FastAPI(title="TalosGuard API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------
# Pydantic request schemas
# ------------------------------------------------------------------
class OllamaPullRequest(BaseModel):
    model: str


class OllamaSelfTestRequest(BaseModel):
    model: str | None = None


class BrowserHardenRequest(BaseModel):
    paths: list[str] | None = None


class GovernorProfileRequest(BaseModel):
    profile: str


class GovernorQuotasRequest(BaseModel):
    vram_pause_percent: int | None = None
    cpu_pause_percent: int | None = None
    ram_pause_percent: int | None = None
    max_cpu_threads: int | None = None


class WhitelistEntryRequest(BaseModel):
    entry: str


class KillProcessRequest(BaseModel):
    pid: int


class SimulateRequest(BaseModel):
    scenario: str = "infostealer"


class AutoStartRequest(BaseModel):
    enabled: bool


class DfirConfigRequest(BaseModel):
    velociraptor_path: str
    args: list[str] | None = None


# ------------------------------------------------------------------
# Health, Hardware & Config
# ------------------------------------------------------------------
@app.get("/api/health")
def api_health() -> dict[str, Any]:
    return {"status": "ok", "sentinel_running": engine._running}


@app.get("/api/hardware")
def api_hardware(refresh: bool = False) -> dict[str, Any]:
    if not refresh and HARDWARE_PROFILE_PATH.is_file():
        try:
            return json.loads(HARDWARE_PROFILE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return collect_hardware_profile(save=True)


@app.get("/api/config")
def api_get_config() -> dict[str, Any]:
    return load_config()


@app.patch("/api/config")
def api_patch_config(patch: dict[str, Any]) -> dict[str, Any]:
    return update_config(patch)


@app.post("/api/wizard/complete")
def api_wizard_complete() -> dict[str, Any]:
    return update_config({"wizard_completed": True})


# ------------------------------------------------------------------
# Ollama Management
# ------------------------------------------------------------------
@app.get("/api/ollama/status")
def api_ollama_status() -> dict[str, Any]:
    return OllamaClient().check_status()


@app.post("/api/ollama/install")
def api_ollama_install() -> dict[str, Any]:
    return OllamaClient().launch_installer()


@app.post("/api/ollama/pull")
def api_ollama_pull(req: OllamaPullRequest):
    client = OllamaClient()

    def _stream():
        try:
            for chunk in client.pull_model_stream(req.model):
                yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'error': str(exc), 'done': False}, ensure_ascii=False)}\n\n"

    return StreamingResponse(_stream(), media_type="text/event-stream")


@app.post("/api/ollama/selftest")
def api_ollama_selftest(req: OllamaSelfTestRequest) -> dict[str, Any]:
    return OllamaClient().run_self_test_with_fallback(model=req.model)


# ------------------------------------------------------------------
# Sysmon & Browser Hardening
# ------------------------------------------------------------------
@app.get("/api/sysmon/status")
def api_sysmon_status() -> dict[str, Any]:
    return get_sysmon_status()


@app.post("/api/sysmon/install")
def api_sysmon_install() -> dict[str, Any]:
    return install_sysmon()


@app.post("/api/sysmon/update")
def api_sysmon_update() -> dict[str, Any]:
    return update_sysmon_config()


@app.post("/api/sysmon/keep")
def api_sysmon_keep() -> dict[str, Any]:
    return keep_existing_sysmon_config()


@app.get("/api/browsers")
def api_browsers() -> dict[str, Any]:
    return {
        "detected": detect_browser_profiles(),
        "hardening": load_config().get("browser_hardening") or {},
    }


@app.post("/api/browsers/harden")
def api_browsers_harden(req: BrowserHardenRequest) -> dict[str, Any]:
    return apply_browser_hardening(selected_paths=req.paths)


# ------------------------------------------------------------------
# Resource Governor
# ------------------------------------------------------------------
@app.get("/api/governor")
def api_governor() -> dict[str, Any]:
    return {
        "current": engine.governor.evaluate(),
        "profiles": GOVERNOR_PROFILES,
    }


@app.post("/api/governor/profile")
def api_governor_profile(req: GovernorProfileRequest) -> dict[str, Any]:
    try:
        updated = ResourceGovernor.apply_profile(req.profile)
        return {"ok": True, "governor": updated}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.patch("/api/governor/quotas")
def api_governor_quotas(req: GovernorQuotasRequest) -> dict[str, Any]:
    updated = ResourceGovernor.update_quotas(
        vram_pause_percent=req.vram_pause_percent,
        cpu_pause_percent=req.cpu_pause_percent,
        ram_pause_percent=req.ram_pause_percent,
        max_cpu_threads=req.max_cpu_threads,
    )
    return {"ok": True, "governor": updated}


# ------------------------------------------------------------------
# Alerts, Whitelist, Kill Process, Simulator & DFIR
# ------------------------------------------------------------------
@app.get("/api/alerts")
def api_list_alerts(limit: int = 100, risk_level: str | None = None) -> dict[str, Any]:
    return {
        "alerts": engine.db.list_alerts(limit=limit, risk_level=risk_level),
        "counts": engine.db.get_alert_counts(),
        "report_available": ALERTS_REPORT_PATH.is_file(),
    }


@app.post("/api/alerts/{alert_id}/whitelist")
def api_whitelist_alert(alert_id: int) -> dict[str, Any]:
    alert = engine.db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert non trovato.")
    target = alert.get("process_image") or alert.get("process_name") or ""
    if target:
        engine.whitelist.add_entry(target)
    engine.db.mark_alert_whitelisted(alert_id)
    return {"ok": True, "whitelisted_entry": target, "alert_id": alert_id}


@app.delete("/api/alerts")
def api_clear_alerts() -> dict[str, Any]:
    deleted = engine.db.clear_alerts()
    try:
        from backend import report_gen  # type: ignore

        if hasattr(report_gen, "clear_log_and_report"):
            report_gen.clear_log_and_report()
    except ImportError:
        pass
    return {"ok": True, "deleted": deleted}


@app.get("/api/whitelist")
def api_get_whitelist() -> dict[str, Any]:
    return {"entries": engine.whitelist.get_entries()}


@app.post("/api/whitelist")
def api_add_whitelist(req: WhitelistEntryRequest) -> dict[str, Any]:
    added = engine.whitelist.add_entry(req.entry)
    return {"ok": True, "added": added, "entries": engine.whitelist.get_entries()}


@app.delete("/api/whitelist")
def api_remove_whitelist(req: WhitelistEntryRequest) -> dict[str, Any]:
    removed = engine.whitelist.remove_entry(req.entry)
    return {"ok": True, "removed": removed, "entries": engine.whitelist.get_entries()}


@app.post("/api/process/kill")
def api_kill_process(req: KillProcessRequest) -> dict[str, Any]:
    return terminate_process_safe(req.pid)


@app.post("/api/simulate")
def api_simulate(req: SimulateRequest) -> dict[str, Any]:
    result = engine.simulate_event(scenario=req.scenario)
    return {"ok": True, "result": result}


@app.get("/api/autostart")
def api_get_autostart() -> dict[str, Any]:
    return {"ok": True, "enabled": is_autostart_enabled()}


@app.post("/api/autostart")
def api_set_autostart(req: AutoStartRequest) -> dict[str, Any]:
    return set_autostart_enabled(req.enabled)


@app.get("/api/dfir/status")
def api_dfir_status() -> dict[str, Any]:
    return get_dfir_status()


@app.patch("/api/dfir/config")
def api_dfir_config(req: DfirConfigRequest) -> dict[str, Any]:
    return configure_dfir(req.velociraptor_path, req.args)


@app.post("/api/dfir/launch")
def api_dfir_launch() -> dict[str, Any]:
    return launch_velociraptor_gui()


@app.get("/api/report/html")
def api_report_html():
    if ALERTS_REPORT_PATH.is_file():
        return FileResponse(str(ALERTS_REPORT_PATH), media_type="text/html")
    return JSONResponse({"error": "Report HTML non ancora generato."}, status_code=404)


@app.get("/api/machines")
def api_list_machines() -> dict[str, Any]:
    machines: list[dict[str, Any]] = []
    if MACHINES_DIR.is_dir():
        for entry in sorted(MACHINES_DIR.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir():
                continue
            db_file = entry / "talosguard.db"
            rep_file = entry / "alerts_report.html"
            machines.append({
                "machine_id": entry.name,
                "is_current": entry.name == MACHINE_ID,
                "has_db": db_file.is_file(),
                "has_report": rep_file.is_file(),
            })
    return {"current_machine_id": MACHINE_ID, "machines": machines}


@app.get("/api/machines/{machine_id}/alerts")
def api_machine_alerts(machine_id: str, limit: int = 50) -> dict[str, Any]:
    safe_dir = (MACHINES_DIR / machine_id).resolve()
    if safe_dir.parent != MACHINES_DIR.resolve() or not safe_dir.is_dir():
        raise HTTPException(status_code=404, detail="Macchina non trovata.")
    db_file = safe_dir / "talosguard.db"
    if not db_file.is_file():
        return {"machine_id": machine_id, "alerts": []}
    from backend.database import TalosDatabase
    return {"machine_id": machine_id, "alerts": TalosDatabase(db_path=db_file).list_alerts(limit=limit)}


@app.get("/api/machines/{machine_id}/report/html")
def api_machine_report_html(machine_id: str):
    safe_dir = (MACHINES_DIR / machine_id).resolve()
    if safe_dir.parent != MACHINES_DIR.resolve() or not safe_dir.is_dir():
        raise HTTPException(status_code=404, detail="Macchina non trovata.")
    rep_file = safe_dir / "alerts_report.html"
    if rep_file.is_file():
        return FileResponse(str(rep_file), media_type="text/html")
    return JSONResponse({"error": "Report HTML non presente per questa macchina."}, status_code=404)


# ------------------------------------------------------------------
# Live Telemetry WebSocket
# ------------------------------------------------------------------
@app.websocket("/ws/telemetry")
async def ws_telemetry(websocket: WebSocket):
    await websocket.accept()
    tick = 0
    try:
        while True:
            include_ollama = (tick % 5 == 0)  # Poll Ollama tags/ps every ~10s to stay lightweight
            snapshot = await asyncio.to_thread(engine.get_telemetry_snapshot, include_ollama)
            snapshot["recent_alerts"] = await asyncio.to_thread(engine.db.list_alerts, 15)
            await websocket.send_json(snapshot)
            tick += 1
            await asyncio.sleep(2.0)
    except WebSocketDisconnect:
        return
    except Exception:
        return


# ------------------------------------------------------------------
# Frontend SPA Static Mount (Step 5)
# ------------------------------------------------------------------
if (FRONTEND_DIR / "css").is_dir():
    app.mount("/css", StaticFiles(directory=str(FRONTEND_DIR / "css")), name="css")
if (FRONTEND_DIR / "js").is_dir():
    app.mount("/js", StaticFiles(directory=str(FRONTEND_DIR / "js")), name="js")


@app.get("/")
def serve_index():
    index_file = FRONTEND_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return JSONResponse(
        {"service": "TalosGuard Backend", "status": "running", "frontend": "pending_step_5"}
    )
