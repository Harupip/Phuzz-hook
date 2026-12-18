"""Static-only candidates: fuzz v0 until DHRM sees the hook registered (spec 2026-12-18 section 5)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path
from hook_energy.seed_generation.online_common import config_hash
from online_linked.coordination.runtime_discovery import merge_registry_callback
from online_linked.coordination.worker import remove_container, worker_container_name, worker_start_command
from online_linked.evidence import read_runtime_batch
from seed_generation.config.config_exporter import build_config_for_seed_item


NOT_REGISTERED = {"registration": "never_registered", "terminal_status": "NOT_VERIFIED",
                  "terminal_reason": "STATIC_HOOK_NOT_REGISTERED"}


def find_registration(request_payload: Mapping, hook_name: str) -> dict | None:
    """The callback a request registered for hook_name (any parent), with its callback_id; else None."""
    coverage = request_payload.get("hook_coverage") if isinstance(request_payload, Mapping) else None
    registered = coverage.get("registered_callbacks") if isinstance(coverage, Mapping) else None
    if not isinstance(registered, Mapping):
        return None
    for fallback_id, raw in registered.items():
        if isinstance(raw, Mapping) and str(raw.get("hook_name") or "") == hook_name:
            callback = dict(raw)
            callback["callback_id"] = str(callback.get("callback_id") or fallback_id)
            return callback
    return None


def static_worker_run_id(run_id: str) -> str:
    # Its own run ID: requests sent before the registry sync must not count as reads of the normal v0 worker.
    return f"{run_id}-static-v0"


def run_static_only_candidate(item: Mapping, *, run_id: str, config_root: Path, output_root: Path,
                              plugin_slug: str, service: str, max_seconds: int, registry: dict,
                              run_command: Callable[..., Any] = subprocess.run,
                              clock: Callable[[], float] = time.monotonic,
                              read_batch: Callable[..., Mapping] = read_runtime_batch,
                              poll_seconds: float = 5.0,
                              sleep: Callable[[float], None] = time.sleep) -> dict:
    """Fuzz the static v0 config for at most max_seconds; stop at the first request that registers the hook.

    A registration found is merged into ``registry`` (the caller writes and syncs it). output_root is unused
    here and kept for the caller's interface.
    """
    hook_name = str(item.get("hook_name") or "")
    started = clock()
    deadline = started + max(0, int(max_seconds))
    _, config = build_config_for_seed_item(item, target_base="http://web")
    # Same short storage folder as the coordinator: long candidate run IDs would pass Windows' path limit.
    storage_id = hashlib.sha256(f"{run_id}:static".encode("utf-8")).hexdigest()[:16]
    config_path = Path(config_root) / "online-linked" / plugin_slug / storage_id / "versions" / "v0" / "v0-config.json"
    filesystem_path(config_path.parent).mkdir(parents=True, exist_ok=True)
    filesystem_path(config_path).write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    runtime_slug = config_path.relative_to(Path(config_root)).with_suffix("").as_posix()
    worker_run_id = static_worker_run_id(run_id)
    version = {"version": "v0", "worker_run_id": worker_run_id, "handoff_key": f"v0-{uuid.uuid4().hex}",
               "config_hash": config_hash(config)}
    container = worker_container_name(run_id, "v0")
    command = worker_start_command(version, container_name=container, runtime_slug=runtime_slug,
                                   service=service, priority_seed=None)
    try:
        result = run_command(command, timeout=30, check=False, capture_output=True, text=True)
        start_error = "" if int(getattr(result, "returncode", 1)) == 0 else (
            str(getattr(result, "stderr", "") or "").strip() or "exit code")
    except Exception as exc:  # docker missing or timed out
        start_error = str(exc) or type(exc).__name__
    if start_error:
        return {"registration": "not_checked", "terminal_status": "NOT_VERIFIED",
                "terminal_reason": f"STATIC_WORKER_START_FAILED: {start_error}"}

    def stop() -> None:
        remove_container(container, clock=clock, sleeper=sleep, run_command=run_command)

    try:
        while clock() < deadline:
            try:
                batch = read_batch(run_id=worker_run_id, plugin_slug=plugin_slug,
                                   timeout=max(1.0, min(30.0, deadline - clock())), run_command=run_command)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                batch = {}
            for pair in batch.get("pairs") or [] if isinstance(batch, Mapping) else []:
                request = pair.get("request") if isinstance(pair, Mapping) else None
                callback = find_registration(request or {}, hook_name)
                if callback is None:
                    continue
                stop()
                merge_registry_callback(registry, callback)
                return {"registration": "registered_during_run", "callback": callback, "version": "v0",
                        "request_id": str((request or {}).get("request_id") or ""), "phase": "fuzz"}
            if clock() < deadline:
                sleep(poll_seconds)
        stop()
        return dict(NOT_REGISTERED)
    except BaseException:
        stop()
        raise
