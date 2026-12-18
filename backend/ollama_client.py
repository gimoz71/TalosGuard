"""Local Ollama integration with CUDA -> Vulkan -> CPU auto-fallback and keep_alive=0."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Callable, Iterator

from backend.config import load_config, update_config
from backend.paths import HARDWARE_PROFILE_PATH, TOOLS_DIR, ensure_runtime_dirs

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
OLLAMA_SETUP_URL = "https://ollama.com/download/OllamaSetup.exe"

CUDA_ERROR_MARKERS = (
    "cuda",
    "ptx",
    "cublas",
    "ggml_cuda",
    "llama runner process has terminated",
    "llama-server process has terminated",
    "0xc0000409",
    "unsupported gpu",
    "out of memory",
    "exit status 2",
)


class OllamaClient:
    """Manages local Ollama server lifecycle, model pulls, backend self-test, and inference."""

    def __init__(self, host: str | None = None) -> None:
        cfg = load_config()
        self.host = (host or cfg["ollama"].get("host") or "http://127.0.0.1:11434").rstrip("/")
        self._active_inferences: int = 0
        self._inference_timestamps: deque[float] = deque(maxlen=500)
        self._last_inference_ms: float = 0.0

    def get_activity_snapshot(self) -> dict[str, Any]:
        """Return lightweight real-time Ollama inference activity and VRAM usage."""
        now = time.monotonic()
        recent = sum(1 for ts in self._inference_timestamps if now - ts <= 60.0)
        ollama_vram_mb = 0.0
        code, ps_body = self._http_json("GET", "/api/ps", timeout=0.8)
        if code == 200 and isinstance(ps_body, dict):
            for m in ps_body.get("models") or []:
                try:
                    ollama_vram_mb += float(m.get("size_vram") or 0) / (1024.0 * 1024.0)
                except (TypeError, ValueError):
                    pass
        return {
            "active_inferences": self._active_inferences,
            "inferences_per_min": recent,
            "last_inference_ms": self._last_inference_ms,
            "ollama_vram_mb": round(ollama_vram_mb, 1),
        }

    # ------------------------------------------------------------------
    # Discovery & Status
    # ------------------------------------------------------------------
    @staticmethod
    def find_executable() -> Path | None:
        which = shutil.which("ollama")
        if which:
            return Path(which)
        candidates = [
            Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe",
            Path(os.environ.get("ProgramFiles", "")) / "Ollama" / "ollama.exe",
        ]
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _http_json(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, Any] | str]:
        url = f"{self.host}{endpoint}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                try:
                    return resp.status, json.loads(body) if body else {}
                except json.JSONDecodeError:
                    return resp.status, body
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(err_body)
            except json.JSONDecodeError:
                return exc.code, err_body
        except Exception as exc:
            return 0, str(exc)

    def check_status(self) -> dict[str, Any]:
        exe = self.find_executable()
        status_code, tags_data = self._http_json("GET", "/api/tags", timeout=3.0)
        reachable = status_code == 200 and isinstance(tags_data, dict)

        models: list[str] = []
        version = None
        running_models: list[dict[str, Any]] = []

        if reachable:
            models = [m.get("name", "") for m in tags_data.get("models", []) if m.get("name")]
            v_code, v_data = self._http_json("GET", "/api/version", timeout=2.5)
            if v_code == 200 and isinstance(v_data, dict):
                version = v_data.get("version")
            ps_code, ps_data = self._http_json("GET", "/api/ps", timeout=2.5)
            if ps_code == 200 and isinstance(ps_data, dict):
                running_models = ps_data.get("models", [])

        cfg = load_config()["ollama"]
        return {
            "host": self.host,
            "reachable": reachable,
            "installed": exe is not None or reachable,
            "executable_path": str(exe) if exe else None,
            "version": version,
            "models": models,
            "running_models": running_models,
            "active_model": cfg.get("model"),
            "backend": cfg.get("backend", "auto"),
            "keep_alive": cfg.get("keep_alive", "0"),
            "self_test_passed": bool(cfg.get("self_test_passed", False)),
        }

    # ------------------------------------------------------------------
    # 1-Click Installer
    # ------------------------------------------------------------------
    def download_installer(
        self,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> Path:
        ensure_runtime_dirs()
        target = TOOLS_DIR / "OllamaSetup.exe"
        req = urllib.request.Request(OLLAMA_SETUP_URL, headers={"User-Agent": "TalosGuard/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            total = int(resp.headers.get("Content-Length") or 0)
            downloaded = 0
            with target.open("wb") as out:
                while True:
                    chunk = resp.read(1024 * 256)
                    if not chunk:
                        break
                    out.write(chunk)
                    downloaded += len(chunk)
                    if progress_cb:
                        progress_cb(downloaded, total)
        return target

    def launch_installer(self) -> dict[str, Any]:
        installer = TOOLS_DIR / "OllamaSetup.exe"
        if not installer.is_file():
            installer = self.download_installer()
        subprocess.Popen([str(installer)], creationflags=DETACHED_PROCESS)
        return {
            "started": True,
            "installer_path": str(installer),
            "message": "OllamaSetup.exe avviato. Completa la procedura guidata e poi clicca Verifica.",
        }

    # ------------------------------------------------------------------
    # Model Pull (Streaming)
    # ------------------------------------------------------------------
    def pull_model_stream(self, model: str) -> Iterator[dict[str, Any]]:
        url = f"{self.host}/api/pull"
        payload = json.dumps({"name": model, "stream": True}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=600) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    evt = json.loads(line)
                except json.JSONDecodeError:
                    continue
                completed = int(evt.get("completed") or 0)
                total = int(evt.get("total") or 0)
                pct = round((completed / total) * 100.0, 1) if total > 0 else None
                yield {
                    "status": evt.get("status", ""),
                    "completed": completed,
                    "total": total,
                    "percent": pct,
                    "done": evt.get("status") == "success",
                    "error": evt.get("error"),
                }

    # ------------------------------------------------------------------
    # Server Restart & Auto-Fallback (CUDA -> Vulkan -> CPU)
    # ------------------------------------------------------------------
    def _has_gpu_in_profile(self) -> bool:
        if HARDWARE_PROFILE_PATH.is_file():
            try:
                hw = json.loads(HARDWARE_PROFILE_PATH.read_text(encoding="utf-8"))
                return bool((hw.get("gpu") or {}).get("has_compatible_gpu", False))
            except Exception:
                pass
        return False

    def restart_server(self, env_overrides: dict[str, str] | None = None) -> bool:
        """Stop running Ollama worker processes and start `ollama serve` with env overrides."""
        exe = self.find_executable()
        if exe is None:
            return False

        # Terminate existing ollama processes cleanly
        for proc_name in ("ollama.exe", "ollama_llama_server.exe", "ollama app.exe"):
            subprocess.run(
                ["taskkill", "/F", "/IM", proc_name],
                capture_output=True,
                creationflags=CREATE_NO_WINDOW,
            )
        time.sleep(1.0)

        env = os.environ.copy()
        # Clear previous backend overrides before applying new ones
        for var in ("OLLAMA_VULKAN", "CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES"):
            env.pop(var, None)
        if env_overrides:
            env.update(env_overrides)

        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE

        subprocess.Popen(
            [str(exe), "serve"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            startupinfo=si,
            creationflags=CREATE_NO_WINDOW,
        )

        # Wait up to 15s for the server to become reachable
        for _ in range(30):
            code, _ = self._http_json("GET", "/api/tags", timeout=1.5)
            if code == 200:
                return True
            time.sleep(0.5)
        return False

    def micro_test(
        self,
        model: str,
        num_gpu: int | None = None,
        timeout: float = 90.0,
    ) -> dict[str, Any]:
        """Run a 1-token micro-inference with keep_alive=0 to validate backend stability."""
        options: dict[str, Any] = {"num_predict": 1, "num_ctx": 512}
        if num_gpu is not None:
            options["num_gpu"] = num_gpu

        payload: dict[str, Any] = {
            "model": model,
            "prompt": "Rispondi solo OK.",
            "stream": False,
            "keep_alive": "0",
            "options": options,
        }
        if "qwen3" in model.lower():
            payload["think"] = False

        t0 = time.perf_counter()
        status_code, body = self._http_json("POST", "/api/generate", payload=payload, timeout=timeout)
        elapsed_ms = round((time.perf_counter() - t0) * 1000)

        if status_code == 200 and isinstance(body, dict) and "error" not in body:
            return {
                "ok": True,
                "status_code": 200,
                "elapsed_ms": elapsed_ms,
                "response": str(body.get("response", "")).strip(),
                "error": None,
                "is_cuda_error": False,
            }

        err_text = body.get("error", str(body)) if isinstance(body, dict) else str(body)
        low_err = err_text.lower()
        is_cuda_err = status_code == 500 or any(m in low_err for m in CUDA_ERROR_MARKERS)
        return {
            "ok": False,
            "status_code": status_code,
            "elapsed_ms": elapsed_ms,
            "response": "",
            "error": err_text,
            "is_cuda_error": is_cuda_err,
        }

    def run_self_test_with_fallback(self, model: str | None = None) -> dict[str, Any]:
        """Execute SPEC 1.D: Native -> Vulkan (if GPU/CUDA error) -> CPU auto-fallback."""
        cfg = load_config()["ollama"]
        target_model = model or cfg.get("model") or "qwen3:4b"
        has_gpu = self._has_gpu_in_profile()
        attempts: list[dict[str, Any]] = []

        # Ensure server is running
        status = self.check_status()
        if not status["reachable"]:
            if not self.restart_server(cfg.get("env_overrides") or {}):
                return {
                    "ok": False,
                    "selected_backend": None,
                    "model": target_model,
                    "attempts": attempts,
                    "error": "Server Ollama non raggiungibile su 127.0.0.1:11434.",
                }

        # Step 1: Native configuration micro-test
        native_num_gpu = -1 if has_gpu else 0
        res_native = self.micro_test(target_model, num_gpu=native_num_gpu)
        attempts.append({"backend": "native", **res_native})
        if res_native["ok"]:
            backend_name = "native" if has_gpu else "cpu"
            update_config({
                "ollama": {
                    "model": target_model,
                    "backend": backend_name,
                    "env_overrides": {},
                    "num_gpu": native_num_gpu,
                    "keep_alive": "0",
                    "self_test_passed": True,
                }
            })
            return {
                "ok": True,
                "selected_backend": backend_name,
                "model": target_model,
                "attempts": attempts,
                "error": None,
            }

        # Step 2: If GPU present and native failed (HTTP 500 / CUDA / PTX), try Vulkan fallback
        if has_gpu and res_native["is_cuda_error"]:
            vulkan_env = {"OLLAMA_VULKAN": "1", "CUDA_VISIBLE_DEVICES": "-1"}
            if self.restart_server(vulkan_env):
                res_vulkan = self.micro_test(target_model, num_gpu=-1)
                attempts.append({"backend": "vulkan", **res_vulkan})
                if res_vulkan["ok"]:
                    update_config({
                        "ollama": {
                            "model": target_model,
                            "backend": "vulkan",
                            "env_overrides": vulkan_env,
                            "num_gpu": -1,
                            "keep_alive": "0",
                            "self_test_passed": True,
                        }
                    })
                    return {
                        "ok": True,
                        "selected_backend": "vulkan",
                        "model": target_model,
                        "attempts": attempts,
                        "error": None,
                    }

        # Step 3: Final fallback to CPU
        cpu_env = {"CUDA_VISIBLE_DEVICES": "-1"}
        self.restart_server(cpu_env)
        res_cpu = self.micro_test(target_model, num_gpu=0)
        attempts.append({"backend": "cpu", **res_cpu})
        if res_cpu["ok"]:
            update_config({
                "ollama": {
                    "model": target_model,
                    "backend": "cpu",
                    "env_overrides": cpu_env,
                    "num_gpu": 0,
                    "keep_alive": "0",
                    "self_test_passed": True,
                }
            })
            return {
                "ok": True,
                "selected_backend": "cpu",
                "model": target_model,
                "attempts": attempts,
                "error": None,
            }

        return {
            "ok": False,
            "selected_backend": None,
            "model": target_model,
            "attempts": attempts,
            "error": res_cpu.get("error") or "Tutti i backend (Native, Vulkan, CPU) hanno fallito il micro-test.",
        }

    # ------------------------------------------------------------------
    # Managed Lifecycle (Auto-start silent server & stop only if started by us)
    # ------------------------------------------------------------------
    def ensure_server_running(self, timeout: float = 12.0) -> dict[str, Any]:
        """Start `ollama serve` silently if not already reachable; never kills existing instances."""
        code, _ = self._http_json("GET", "/api/tags", timeout=1.5)
        if code == 200:
            return {"ok": True, "started_by_us": False, "pid": None, "error": None}

        exe = self.find_executable()
        if exe is None:
            return {"ok": False, "started_by_us": False, "pid": None, "error": "Ollama non installato."}

        cfg = load_config()["ollama"]
        env_overrides = cfg.get("env_overrides") or {}
        env = os.environ.copy()
        for var in ("OLLAMA_VULKAN", "CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES"):
            env.pop(var, None)
        if isinstance(env_overrides, dict):
            env.update({str(k): str(v) for k, v in env_overrides.items()})

        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE

        try:
            proc = subprocess.Popen(
                [str(exe), "serve"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                startupinfo=si,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception as exc:
            return {"ok": False, "started_by_us": False, "pid": None, "error": str(exc)}

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                # Another Ollama instance may have bound the port concurrently
                c2, _ = self._http_json("GET", "/api/tags", timeout=1.5)
                if c2 == 200:
                    return {"ok": True, "started_by_us": False, "pid": None, "error": None}
                return {"ok": False, "started_by_us": False, "pid": None, "error": f"ollama serve terminato (rc={proc.returncode})."}
            c2, _ = self._http_json("GET", "/api/tags", timeout=1.5)
            if c2 == 200:
                return {"ok": True, "started_by_us": True, "pid": proc.pid, "error": None}
            time.sleep(0.35)

        return {"ok": True, "started_by_us": True, "pid": proc.pid, "error": None}

    @staticmethod
    def stop_managed_server(pid: int | None) -> bool:
        """Stop only the Ollama process tree spawned by TalosGuard."""
        if not pid or pid <= 4:
            return False
        try:
            proc = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=5.0,
                creationflags=CREATE_NO_WINDOW,
            )
            return proc.returncode == 0
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Inference Helper (Zero-Idle keep_alive="0")
    # ------------------------------------------------------------------
    def generate(
        self,
        prompt: str,
        system: str = "",
        model: str | None = None,
        format_json: bool = True,
        format_schema: dict[str, Any] | None = None,
        keep_alive: str | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        """Run inference against local Ollama and immediately release VRAM/RAM (keep_alive='0')."""
        cfg = load_config()["ollama"]
        target_model = model or cfg.get("model") or "qwen3:4b"
        ka = keep_alive if keep_alive is not None else str(cfg.get("keep_alive", "0"))

        options: dict[str, Any] = {
            "num_ctx": int(cfg.get("num_ctx") or 4096),
            "num_gpu": int(cfg.get("num_gpu") if cfg.get("num_gpu") is not None else -1),
            "temperature": 0.1,
        }
        if options["num_gpu"] == 0 and cfg.get("num_thread"):
            options["num_thread"] = int(cfg["num_thread"])

        payload: dict[str, Any] = {
            "model": target_model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "keep_alive": ka,
            "options": options,
        }
        if format_schema is not None:
            payload["format"] = format_schema
        elif format_json:
            payload["format"] = "json"
        if "qwen3" in target_model.lower() and not cfg.get("think", False):
            payload["think"] = False

        self._active_inferences += 1
        try:
            status_code, body = self._http_json("POST", "/api/generate", payload=payload, timeout=timeout)
        finally:
            self._active_inferences = max(0, self._active_inferences - 1)
        if status_code == 200 and isinstance(body, dict) and "error" not in body:
            eval_ms = round(float(body.get("eval_duration", 0)) / 1e6, 1)
            self._inference_timestamps.append(time.monotonic())
            self._last_inference_ms = eval_ms
            return {
                "ok": True,
                "model": target_model,
                "response": str(body.get("response", "")),
                "eval_duration_ms": eval_ms,
            }

        err = body.get("error", str(body)) if isinstance(body, dict) else str(body)
        low_err = err.lower()
        is_cuda_err = status_code == 500 or any(m in low_err for m in CUDA_ERROR_MARKERS)

        # Runtime self-healing: if CUDA/PTX crashed in production, switch to Vulkan/CPU and retry once
        if is_cuda_err and cfg.get("backend") != "cpu":
            fb = self.run_self_test_with_fallback(model=target_model)
            if fb.get("ok"):
                new_cfg = load_config()["ollama"]
                payload["options"]["num_gpu"] = int(
                    new_cfg.get("num_gpu") if new_cfg.get("num_gpu") is not None else -1
                )
                if payload["options"]["num_gpu"] == 0 and new_cfg.get("num_thread"):
                    payload["options"]["num_thread"] = int(new_cfg["num_thread"])
                s2, b2 = self._http_json("POST", "/api/generate", payload=payload, timeout=timeout)
                if s2 == 200 and isinstance(b2, dict) and "error" not in b2:
                    return {
                        "ok": True,
                        "model": target_model,
                        "response": str(b2.get("response", "")),
                        "eval_duration_ms": round(float(b2.get("eval_duration", 0)) / 1e6, 1),
                    }
                err = b2.get("error", str(b2)) if isinstance(b2, dict) else str(b2)

        return {"ok": False, "model": target_model, "response": "", "error": err}
