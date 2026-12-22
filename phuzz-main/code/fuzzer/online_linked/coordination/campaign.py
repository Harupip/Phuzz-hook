"""Run the online-linked candidate campaign and export its results."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from core.online_handoff import DEFAULT_PRIORITY_ENERGY_MODE, priority_energy_mode as _priority_energy_mode
from filesystem_paths import check_directory_io, filesystem_path
from hook_energy.seed_generation.generated_config_runner import load_finding_artifact
from hook_energy.seed_generation.online_common import _write_json
from online_linked.coordinator import OnlineLinkedCoordinator, _budget_pair
from online_linked.coordination.candidate_identity import (
    _CANDIDATE_CONTEXT_KEY_VERSION,
    _batch_candidate_identity,
    _candidate_context_key,
    _candidate_slug,
)
from online_linked.coordination.parallel_runner import (
    checkpoint_leftover_workers,
    checkpoint_parallel_cleanup_pending,
)
from core.finding_artifact import is_finding_run_token
from online_linked.coordination.static_only import run_static_only_candidate
from online_linked.coordination.timeline import append_timeline_row, render_timeline_markdown
from online_linked.evidence import collect_finding_artifacts, purge_runtime_artifacts
from online_linked.export import export_online_linked_batch
from online_linked.static_params import write_static_params_report
from online_linked.evaluation import read_run_environment, run_validity, write_evaluation
from online_linked.static_primary import export_static_fallback, load_static_result, merge_sources, static_configs_hash
from online_linked.summary import write_run_summary


def _sync_callback_registry_to_web(registry_path: Path) -> None:
    """Reload callback targets in the running web container before child replay."""
    result = subprocess.run(
        ["docker", "compose", "ps", "-q", "web"],
        timeout=30,
        check=False,
        capture_output=True,
        text=True,
    )
    container_id = str(result.stdout or "").strip()
    if result.returncode != 0 or not container_id:
        raise RuntimeError("CALLBACK_REGISTRY_REFRESH_FAILED: web container is unavailable")
    result = subprocess.run(
        ["docker", "cp", str(registry_path), f"{container_id}:/shared/hookphuzz-callback-registry.json"],
        timeout=30,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = str(result.stderr or "").strip()
        raise RuntimeError(f"CALLBACK_REGISTRY_REFRESH_FAILED: {detail or 'docker cp failed'}")


def write_experiment_results(args: argparse.Namespace, batch_state: dict[str, Any], batch_state_path: Path,
                             *, started_utc: str, checkpoint: Callable[[], None]) -> Path:
    """--experiment: batch_state["experiment"] (run validity + run_conditions), then evaluation.json."""
    conditions_path = Path(args.run_conditions) if getattr(args, "run_conditions", "") else None
    conditions = (json.loads(filesystem_path(conditions_path).read_text(encoding="utf-8-sig"))
                  if conditions_path is not None else {})
    # The campaign's own arguments are the budget it ran with.
    conditions.setdefault("budget", {
        "max_seconds": args.max_seconds, "max_versions": args.max_versions,
        "campaign_seconds": getattr(args, "campaign_seconds", None),
        "parallel": bool(getattr(args, "parallel", False)), "parallel_nodes": getattr(args, "parallel_nodes", None),
    })
    agt_path = Path(args.agt_report) if getattr(args, "agt_report", "") else None
    agt_report = None
    if agt_path is not None:
        # A gateway run whose report is missing cannot show its gateways answered.
        agt_report = (json.loads(filesystem_path(agt_path).read_text(encoding="utf-8-sig"))
                      if filesystem_path(agt_path).is_file()
                      else {"probes": [{"probe_id": "agt_report", "status_code": None, "error": "report missing (timeout?)"}]})
    php_log, tmpfs_end = read_run_environment(since=started_utc)
    batch_state["experiment"] = {
        **run_validity(batch_state, php_log_text=php_log, tmpfs_percent=(conditions.get("tmpfs_percent_start"), tmpfs_end),
                       agt_report=agt_report, environment_reset=bool(conditions.get("environment_reset"))),
        "run_conditions": conditions,
    }
    checkpoint()
    return write_evaluation(batch_state_path, run_conditions=conditions, agt_report=agt_path)


def run_online_linked(args: argparse.Namespace) -> int:
    started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for name in ("max_seconds", "max_versions", "max_candidates", "campaign_seconds"):
        value = getattr(args, name, 1)
        if type(value) is not int or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    max_seconds, hard_seconds = args.max_seconds, getattr(args, "hard_candidate_seconds", None)
    if hard_seconds is not None:
        max_seconds, hard_seconds = _budget_pair("candidate seconds", max_seconds,
            hard_seconds, max_seconds, max_seconds)
    max_versions, hard_versions = _budget_pair("versions", args.max_versions,
        getattr(args, "hard_max_versions", None), max(20, args.max_versions * 4), 20)
    initial_candidates = getattr(args, "max_candidates", 32)
    initial_campaign_seconds = getattr(args, "campaign_seconds", 3600)
    max_candidates, hard_max_candidates = _budget_pair("candidates", initial_candidates,
        getattr(args, "hard_max_candidates", None), max(128, initial_candidates), 128)
    campaign_seconds, hard_campaign_seconds = _budget_pair("campaign seconds", initial_campaign_seconds,
        getattr(args, "hard_campaign_seconds", None), max(86400, initial_campaign_seconds), 86400)
    suggested_path = Path(args.suggested_seeds)
    payload = json.loads(filesystem_path(suggested_path).read_text(encoding="utf-8-sig"))
    items = payload.get("suggested_seeds") if isinstance(payload, Mapping) else None
    if not isinstance(items, list):
        raise ValueError("suggested_seeds.json must contain a suggested_seeds array")
    static_params_zip = Path(args.static_params_zip) if getattr(args, "static_params_zip", "") else None
    if static_params_zip is not None and not filesystem_path(static_params_zip).is_file():
        raise ValueError(f"--static-params-zip not found: {static_params_zip}")
    if getattr(args, "experiment", False):
        # Evidence redaction keeps only the ZIP's literals; without it the run cannot be evaluated as planned.
        plugin_zip = str(getattr(args, "plugin_zip", "") or "")
        if not plugin_zip:
            raise ValueError("--plugin-zip is required with --experiment")
        if not filesystem_path(Path(plugin_zip)).is_file():
            raise ValueError(f"--plugin-zip not found: {plugin_zip}")

    registry_source = Path(args.callback_registry)
    static_primary_dir = Path(args.static_primary_configs) if getattr(args, "static_primary_configs", "") else None
    static_primary: dict[str, Any] | None = None
    runtime_items = items
    if static_primary_dir is not None:
        static_result = load_static_result(static_primary_dir)
        static_primary = {"status": static_result.status, "reason": static_result.reason,
                          "static_endpoints": len(static_result.endpoints), "lost_runtime_candidates": []}
        if static_result.status in ("failed", "no_input"):
            # The run goes on with AGT+DHRM only; without a finished static step no endpoint can be called runtime.
            print(f"STATIC_PRIMARY_UNAVAILABLE: {static_result.status}: {static_result.reason}".rstrip(": "),
                  file=sys.stderr)
        else:
            registry_payload = json.loads(filesystem_path(registry_source).read_text(encoding="utf-8-sig"))
            items = merge_sources(static_result.endpoints, items, registry_payload,
                                  plugin_slug=args.plugin_slug).items

    batch_dir = Path(args.output_root) / "online-linked" / args.legacy_run_id
    check_directory_io(batch_dir)
    check_directory_io(Path(args.config_root) / "online-linked")
    candidate_input_dir = batch_dir / "candidates"
    filesystem_path(candidate_input_dir).mkdir(parents=True, exist_ok=True)
    batch_registry = batch_dir / "callback-registry.json"
    context = {
        "budget_policy": "progress_idle_v1",
        "plugin_slug": args.plugin_slug, "legacy_run_id": args.legacy_run_id, "service": args.service,
        "input_hash": hashlib.sha256(filesystem_path(suggested_path).read_bytes()).hexdigest(),
        "registry_hash": hashlib.sha256(filesystem_path(registry_source).read_bytes()).hexdigest(),
        "bootstrap_hash": hashlib.sha256(filesystem_path(Path(args.bootstrap_config)).read_bytes()).hexdigest()
                          if args.bootstrap_config else None,
        "config_root": str(Path(args.config_root).resolve()),
        "runtime_cookie_probes": bool(getattr(args, "runtime_cookie_probes", False)),
        "budgets": [max_seconds, hard_seconds, max_versions, hard_versions,
                    max_candidates, hard_max_candidates, campaign_seconds, hard_campaign_seconds],
    }
    if static_params_zip is not None:
        # Only when on, so checkpoints from before the option still resume with it off.
        context["static_params_zip_hash"] = hashlib.sha256(filesystem_path(static_params_zip).read_bytes()).hexdigest()
    if static_primary_dir is not None:
        context["static_primary_configs_hash"] = static_configs_hash(static_primary_dir)
    resume = bool(getattr(args, "resume", False))
    include_tokened_flat = False  # set on resume, from the saved checkpoint
    purge_only = bool(getattr(args, "purge_only", False))
    if purge_only and (not resume or getattr(args, "keep_runtime_artifacts", True)):
        raise SystemExit("--purge-only needs --resume and cannot be combined with --keep-runtime-artifacts")
    saved_findings = filesystem_path(batch_dir / "findings")
    if not resume and getattr(args, "collect_findings", False) and (
            filesystem_path(batch_dir / "batch-state.json").is_file()
            or (saved_findings.is_dir() and any(saved_findings.glob("*.json")))):
        # A fresh batch would otherwise report the earlier batch's findings (saved, or still in tmpfs) as its own.
        raise SystemExit(f"run {args.legacy_run_id} already has a checkpoint or findings in {batch_dir}: "
                         "use --resume or a new --legacy-run-id")
    if not resume:
        filesystem_path(batch_registry).write_text(filesystem_path(registry_source).read_text(encoding="utf-8-sig"), encoding="utf-8")
    batch_state: dict[str, Any] = {
        "schema_version": 1,
        "context_key_version": _CANDIDATE_CONTEXT_KEY_VERSION,
        "mode": "online-linked-batch",
        "plugin_slug": args.plugin_slug,
        "legacy_run_id": args.legacy_run_id,
        "max_seconds_per_candidate": args.max_seconds,
        "max_versions_per_candidate": args.max_versions,
        "max_candidates": max_candidates,
        "campaign_seconds": campaign_seconds,
        "hard_max_candidates": hard_max_candidates,
        "hard_campaign_seconds": hard_campaign_seconds,
        "campaign_status": "running",
        "candidates": [],
        # tmpfs is shared by every output root of this Compose project and a run ID may be reused, so
        # workers write this batch's own token into their finding artifacts; collection counts only those.
        "finding_run_token": uuid.uuid4().hex,
        "non_http_skipped": [],
        "expansion_events": [],
        "resume_context": context,
        "priority_energy_mode": DEFAULT_PRIORITY_ENERGY_MODE if resume else _priority_energy_mode(
            os.environ.get("HOOKPHUZZ_PRIORITY_ENERGY_MODE")),
    }
    if static_primary is not None:
        batch_state["static_primary"] = static_primary
    skipped = False
    # Debug aid: HOOKPHUZZ_ONLY_HOOK=hook_a,hook_b runs only those hooks.
    only_hooks = {h.strip() for h in os.environ.get("HOOKPHUZZ_ONLY_HOOK", "").split(",") if h.strip()}

    def build_queue(source_items: Sequence[Any], non_http_skipped: list[dict[str, Any]]):
        built: list[tuple[int, Mapping[str, Any], str]] = []
        ids: set[str] = set()
        context_keys: set[str] = set()
        for index, raw_item in enumerate(source_items, start=1):
            if not isinstance(raw_item, Mapping):
                continue
            if only_hooks and str(raw_item.get("hook_name") or "") not in only_hooks:
                continue
            if not isinstance(raw_item.get("seed"), Mapping):
                # No HTTP seed: build_config_for_seed_item raises missing_seed and
                # bootstrap matching needs a seed, so v0 can never start.
                non_http_skipped.append({
                    "index": index, "hook_name": str(raw_item.get("hook_name") or ""),
                    "callback_id": str(raw_item.get("callback_id") or ""), "reason": "missing_seed",
                })
                continue
            identity = _batch_candidate_identity(raw_item, args.plugin_slug)
            context_key = _candidate_context_key(raw_item, args.plugin_slug)
            if context_key in context_keys:
                continue
            ids.add(identity)
            context_keys.add(context_key)
            built.append((index, dict(raw_item), "initial"))
        return built, ids, context_keys

    queue, queued_ids, queued_context_keys = build_queue(items, batch_state["non_http_skipped"])
    def queue_order(entry: tuple[int, Mapping[str, Any], str]) -> tuple[bool, bool, bool]:
        return (entry[0] not in cleanup_blockers, entry[1].get("discovery_source") == "static",
                not str(entry[1].get("hook_name") or "").startswith("wp_ajax_"))

    cleanup_blockers: set[int] = set()
    if not resume and static_primary is not None and static_primary["status"] in ("ok", "empty"):
        # Every candidate the baseline would queue must still be here after the merge (spec section 4).
        baseline_ids = build_queue(runtime_items, [])[1]
        kept = {str(entry[1].get("runtime_identity") or "") for entry in queue}
        static_primary["lost_runtime_candidates"] = sorted(baseline_ids - kept)
    if not resume and (static_primary is not None or getattr(args, "experiment", False)):
        queue.sort(key=queue_order)
        dropped = queue[hard_max_candidates:]
        del queue[hard_max_candidates:]
        for _, item, _ in dropped:
            queued_ids.discard(_batch_candidate_identity(item, args.plugin_slug))
            queued_context_keys.discard(_candidate_context_key(item, args.plugin_slug))
        batch_state["candidate_cap"] = {
            "cap": hard_max_candidates, "queued": len(queue),
            "dropped": [_batch_candidate_identity(item, args.plugin_slug) for _, item, _ in dropped],
        }
        if static_primary is not None and dropped:
            kept = {str(entry[1].get("runtime_identity") or "") for entry in queue}
            static_primary["lost_runtime_candidates"] = sorted(
                set(static_primary["lost_runtime_candidates"])
                | {str(item.get("runtime_identity")) for _, item, _ in dropped
                   if item.get("runtime_identity") and str(item.get("runtime_identity")) not in kept})
    # Known input needs slots, not progress credit or extra campaign time.
    max_candidates = min(hard_max_candidates, max(initial_candidates, len(queue)))
    started_at = time.monotonic()
    campaign_deadline = started_at + campaign_seconds
    hard_campaign_deadline = campaign_deadline + hard_campaign_seconds - campaign_seconds
    progress_keys: set[tuple[str, str]] = set()
    blocked_pending: list[tuple[int, Mapping[str, Any], str]] = []
    active_entry: tuple[int, Mapping[str, Any], str] | None = None
    batch_state_path = batch_dir / "batch-state.json"
    if resume:
        saved = json.loads(batch_state_path.read_text(encoding="utf-8-sig"))
        if (saved.get("resume_context") or {}).get("budget_policy") != "progress_idle_v1":
            raise ValueError("resume budget policy incompatible; create a new run")
        if saved.get("context_key_version") != _CANDIDATE_CONTEXT_KEY_VERSION:
            raise ValueError("resume batch context-key version missing or unsupported")
        if not isinstance(saved.get("queued_context_keys"), list):
            raise ValueError("resume batch context-key queue is missing")
        if saved.get("resume_context") != context:
            raise ValueError("resume campaign context or budgets changed")
        budget = saved["budget"]
        offline_seconds = max(0.0, time.time() - budget["saved_at"])
        campaign_deadline = started_at + max(0.0, budget["remaining_seconds"] - offline_seconds)
        hard_campaign_deadline = started_at + max(0.0, budget["hard_remaining_seconds"] - offline_seconds)
        max_candidates = saved["effective_max_candidates"]
        progress_keys = {tuple(key) for key in budget["progress_keys"]}
        batch_state = saved
        queue = [(row["index"], row["item"], row["source"]) for row in saved["pending_candidates"]]
        queued_ids = set(saved["queued_ids"])
        queued_context_keys = set(saved["queued_context_keys"])
        if not purge_only:  # cleanup alone must keep the saved verdict
            batch_state.update(campaign_status="running", terminal_reason=None)
        # The saved mode wins; a checkpoint from before the option uses the default.
        batch_state["priority_energy_mode"] = _priority_energy_mode(saved.get("priority_energy_mode"))
        # The same batch keeps its token. Its earlier workers may have written flat files with that
        # token (before token folders), so those are read too. A checkpoint from before tokens gets one,
        # saved before any worker starts; earlier workers' findings then count only from findings/.
        include_tokened_flat = is_finding_run_token(saved.get("finding_run_token"))
        if not include_tokened_flat:
            batch_state["finding_run_token"] = uuid.uuid4().hex
        skipped = any(row.get("terminal_status") == "NOT_VERIFIED" for row in saved["candidates"])

    def checkpoint(registry: Mapping[str, Any] | None = None) -> None:
        now = time.monotonic()
        records = {row["index"]: row for row in batch_state["candidates"]}
        batch_state["pending_candidates"] = [
            {"index": index, "item": dict(item), "source": source,
             "state_path": records.get(index, {}).get("state_path"),
             "terminal_reason": records.get(index, {}).get("terminal_reason")}
            for index, item, source in queue + ([active_entry] if active_entry else []) + blocked_pending
        ]
        registry_bytes = batch_registry.read_bytes()
        if registry is not None:
            batch_state["registry_previous_hash"] = hashlib.sha256(registry_bytes).hexdigest()
            # Match the existing atomic JSON writer, including Windows newlines.
            registry_text = json.dumps(registry, indent=2, ensure_ascii=False) + "\n"
            registry_bytes = registry_text.replace("\n", os.linesep).encode("utf-8")
            batch_state["registry_snapshot"] = registry_bytes.decode("utf-8")
        else:
            batch_state.pop("registry_previous_hash", None)
            batch_state.pop("registry_snapshot", None)
        batch_state.update(effective_max_candidates=max_candidates, queued_ids=sorted(queued_ids),
                           queued_context_keys=sorted(queued_context_keys),
                           campaign_deadline=campaign_deadline, hard_campaign_deadline=hard_campaign_deadline,
                           registry_snapshot_hash=hashlib.sha256(registry_bytes).hexdigest())
        batch_state["budget"] = {
            "remaining_seconds": max(0.0, campaign_deadline - now),
            "hard_remaining_seconds": max(0.0, hard_campaign_deadline - now),
            "progress_keys": sorted(progress_keys), "saved_at": time.time(),
        }
        _write_json(batch_state_path, batch_state)
        if registry is not None:
            # Commit the recoverable snapshot before publishing the mutable file.
            _write_json(batch_registry, registry)

    if resume and hashlib.sha256(batch_registry.read_bytes()).hexdigest() != batch_state["registry_snapshot_hash"]:
        snapshot = batch_state.get("registry_snapshot", "").encode("utf-8")
        if (hashlib.sha256(batch_registry.read_bytes()).hexdigest() != batch_state.get("registry_previous_hash")
                or hashlib.sha256(snapshot).hexdigest() != batch_state["registry_snapshot_hash"]):
            raise ValueError("resume campaign registry snapshot changed")
        _write_json(batch_registry, json.loads(snapshot))
    # --purge-only runs no candidate, so it has no reason to write the registry into the container.
    if resume and bool(getattr(args, "sync_registry", False)) and queue and not purge_only:
        _sync_callback_registry_to_web(batch_registry)

    initial_context_keys = {_candidate_context_key(item, args.plugin_slug)
                            for item in items if isinstance(item, Mapping)}

    def credit_progress(kind: str, key: str) -> float | None:
        nonlocal campaign_deadline, max_candidates
        identity = (kind, key)
        if identity in progress_keys:
            return None
        if time.monotonic() < campaign_deadline:
            if kind == "runtime_callback" and key in initial_context_keys:
                return None
            progress_keys.add(identity)
            campaign_deadline = min(hard_campaign_deadline,
                                    campaign_deadline + args.max_seconds)
            if kind == "runtime_callback":
                max_candidates = min(hard_max_candidates, max_candidates + 1)
            checkpoint()
        return campaign_deadline

    next_index = max([entry[0] for entry in queue] + [row["index"] for row in batch_state["candidates"]] + [0]) + 1
    cleanup_blockers |= {
        row["index"] for row in batch_state["candidates"]
        if row.get("terminal_status") == "PARTIAL" and row.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING"
    }
    if resume:
        for row in batch_state["candidates"]:
            if row.get("terminal_reason") != "CANDIDATE_INTERRUPTED" or not row.get("state_path"):
                continue
            state_path = filesystem_path(Path(row["state_path"]))
            try:
                interrupted = json.loads(state_path.read_text(encoding="utf-8-sig"))
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                if getattr(args, "parallel", False):
                    cleanup_blockers.add(row["index"])
                continue
            if checkpoint_parallel_cleanup_pending(interrupted) or checkpoint_leftover_workers(interrupted):
                cleanup_blockers.add(row["index"])

    def purge_candidate_artifacts(record: dict[str, Any], *, timeout: float = 60) -> None:
        try:
            stats = purge_runtime_artifacts(run_prefix=record["run_id"], plugin_slug=args.plugin_slug, timeout=timeout)
            # Files that could not be removed still occupy tmpfs: keep the purge retryable.
            record["runtime_artifact_purge"] = {**stats, "status": "failed" if stats.get("failed") else "done"}
        except (OSError, RuntimeError, ValueError) as exc:
            record["runtime_artifact_purge"] = {"status": "failed", "error": str(exc)}
        checkpoint()

    def collect_candidate_findings(record: dict[str, Any]) -> None:
        # Workers keep fuzzing after a finding (HOOKPHUZZ_STOP_ON_VULN=0) and the next worker on
        # the same node ID removes its output folder, so copy each worker's tmpfs artifact here.
        prefix = str(record["run_id"])
        findings_dir = batch_dir / "findings"

        def owned(run_id: str) -> bool:
            return run_id == prefix or run_id.startswith(prefix + "-")

        def file_name(run_id: str) -> str:
            return re.sub(r"[^A-Za-z0-9_.-]+", "-", run_id).strip(".-") or "worker"

        artifacts: dict[str, tuple[Mapping[str, Any], Path | None]] = {}
        errors: list[str] = []
        unreadable = 0
        # Findings saved by an earlier pass (resume) still count when the tmpfs no longer has them.
        # Only this candidate's file names are opened; the run_id inside still decides ownership.
        saved_dir = filesystem_path(findings_dir)
        for path in sorted(saved_dir.glob(f"{file_name(prefix)}*.json")) if saved_dir.is_dir() else []:
            try:
                saved = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                unreadable += 1
                continue
            run_id = saved.get("run_id") if isinstance(saved, Mapping) else None
            if not isinstance(run_id, str) or not isinstance(saved.get("findings"), list):
                unreadable += 1
                continue
            # A copy saved before tokens has none and stays; one with another batch's token does not.
            if owned(run_id) and saved.get("run_token", batch_state["finding_run_token"]) == batch_state["finding_run_token"]:
                artifacts[run_id] = (saved, findings_dir / path.name)
        # Collection is campaign work: it may only use the time the campaign has left.
        remaining = campaign_deadline - time.monotonic()
        if remaining <= 0:
            errors.append("FINDING_COLLECT_BUDGET_EXPIRED")
        else:
            try:
                collected = collect_finding_artifacts(run_prefix=prefix, timeout=min(60.0, remaining),
                                                      run_token=batch_state["finding_run_token"],
                                                      include_tokened_flat=include_tokened_flat)
            except (OSError, RuntimeError, ValueError) as exc:
                errors.append(str(exc))
            else:
                unreadable += int(collected.get("unreadable") or 0)
                for artifact in collected["artifacts"]:
                    if artifact.get("run_token") != batch_state["finding_run_token"]:
                        continue  # another batch's worker (possibly with the same run ID) wrote it
                    run_id = str(artifact.get("run_id") or "")
                    path = findings_dir / f"{file_name(run_id)}.json"
                    try:
                        _write_json(path, artifact)
                    except OSError as exc:
                        errors.append(f"FINDING_WRITE_FAILED: {exc}")
                        # The report keeps pointing at the copy on disk until a new one is written.
                        artifacts.setdefault(run_id, (artifact, None))
                        continue
                    artifacts[run_id] = (artifact, path)
        by_type: Counter = Counter()
        by_worker: Counter = Counter()  # extra parallel nodes are named <base run ID>-n<index>
        for run_id, (artifact, _) in artifacts.items():
            by_type.update(str(finding.get("vuln_type") or "unknown") if isinstance(finding, Mapping) else "unknown"
                           for finding in artifact.get("findings") or [])
            by_worker["parallel_nodes" if re.search(r"-n\d+$", run_id) else "base"] += len(artifact.get("findings") or [])
        record["vulnerability_findings"] = {
            "status": "failed" if errors or unreadable else "done", "count": sum(by_type.values()),
            "by_type": dict(sorted(by_type.items())),
            "by_worker": {"base": by_worker["base"], "parallel_nodes": by_worker["parallel_nodes"]},
            "by_run": {run_id: len(artifact.get("findings") or []) for run_id, (artifact, _) in artifacts.items()},
            "artifacts": [str(path) for _, (_, path) in sorted(artifacts.items()) if path is not None],
            "unreadable": unreadable, **({"error": "; ".join(errors)} if errors else {}),
        }

    if resume and not getattr(args, "keep_runtime_artifacts", True):
        for row in batch_state["candidates"]:
            if (row.get("runtime_artifact_purge") or {}).get("status") not in {"pending", "failed"}:
                continue
            if purge_only:
                # Cleanup is not campaign work: it still runs once the campaign budget is gone.
                purge_candidate_artifacts(row, timeout=60.0)
                continue
            # Retries run before the queue: they may only use campaign time that is left.
            # A skipped retry keeps its status for a later resume or --purge-only.
            remaining = campaign_deadline - time.monotonic()
            if remaining <= 0:
                break
            purge_candidate_artifacts(row, timeout=min(60.0, remaining))
    if purge_only:
        left = sum((row.get("runtime_artifact_purge") or {}).get("status") in {"pending", "failed"}
                   for row in batch_state["candidates"])
        print(f"Online-linked purge-only: {left} candidate purge(s) still pending or failed")
        return 1 if left else 0
    record_reach = bool(getattr(args, "experiment", False) or getattr(args, "static_primary_configs", ""))
    # Phase 1: one counter for the whole run (and its resumes) caps the contribution checks.
    contribution_budget = [int(batch_state.get("contribution_checks_used") or 0)] if record_reach else None
    while queue:
        queue.sort(key=queue_order)
        previous = next((row for row in batch_state["candidates"] if row["index"] == queue[0][0]), None)
        if previous is None and len(batch_state["candidates"]) >= max_candidates:
            reason = "HARD_CANDIDATE_COUNT_CAP" if max_candidates >= hard_max_candidates else "CANDIDATE_BUDGET_EXPIRED"
            batch_state["campaign_status"] = reason
            batch_state["expansion_events"].append({"reason": reason})
            break
        if time.monotonic() >= campaign_deadline:
            reason = "HARD_CAMPAIGN_TIME_CAP" if campaign_deadline >= hard_campaign_deadline else "CAMPAIGN_BUDGET_EXPIRED"
            batch_state["campaign_status"] = reason
            batch_state["expansion_events"].append({"reason": reason})
            break
        index, raw_item, source = queue.pop(0)
        previous = next((row for row in batch_state["candidates"] if row["index"] == index), None)
        if previous and previous.get("terminal_status") != "PARTIAL":
            continue
        if raw_item.get("discovery_source") == "static" and not raw_item.get("callback_id"):
            # Spec section 5: fuzz the static v0 on one version's budget until DHRM sees the hook registered.
            static_slug = _candidate_slug(raw_item, index)
            registry = json.loads(filesystem_path(batch_registry).read_text(encoding="utf-8-sig"))
            outcome = run_static_only_candidate(
                raw_item, run_id=f"{args.legacy_run_id}-candidate-{static_slug}",
                config_root=Path(args.config_root), output_root=Path(args.output_root),
                plugin_slug=args.plugin_slug, service=args.service, registry=registry,
                max_seconds=max(1, min(args.max_seconds, int(campaign_deadline - time.monotonic()))),
            )
            if outcome.get("registration") == "registered_during_run":
                callback = outcome["callback"]
                raw_item = {
                    **raw_item, "callback_id": str(callback["callback_id"]),
                    "callback_repr": str(callback.get("callback_repr") or raw_item.get("callback_repr") or ""),
                    "registration": "registered_during_run",
                    "registration_detail": {key: outcome.get(key) for key in ("version", "request_id", "phase")},
                }
                checkpoint(registry)
                if bool(getattr(args, "sync_registry", False)):
                    try:
                        _sync_callback_registry_to_web(batch_registry)
                    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                        skipped = True
                        batch_state["expansion_events"].append({
                            "reason": "CALLBACK_REGISTRY_REFRESH_FAILED", "hook_name": raw_item.get("hook_name"),
                            "callback_id": raw_item["callback_id"], "detail": str(exc)})
                identity = _batch_candidate_identity(raw_item, args.plugin_slug)
                # Review Focus 4: one candidate per endpoint and handler. A runtime candidate of this handler was
                # queued first (static items sort last), so it keeps the slot. Its AJAX method is only a default,
                # which matches any method, so the method and variant parts of the identity are not compared.
                handler_key = identity.rsplit("|", 2)[0]
                if identity in queued_ids or any(
                        queued.rsplit("|", 2)[0] == handler_key for queued in queued_ids):
                    batch_state["expansion_events"].append({
                        "reason": "STATIC_HOOK_ALREADY_QUEUED", "identity": identity,
                        "hook_name": str(raw_item.get("hook_name") or ""), "callback_id": raw_item["callback_id"],
                        "registration_detail": raw_item["registration_detail"]})
                    checkpoint()
                    continue
                queued_ids.add(identity)
                queued_context_keys.add(_candidate_context_key(raw_item, args.plugin_slug))
            else:
                skipped = skipped or outcome.get("registration") == "not_checked"
                record = {
                    "index": index, "hook_name": str(raw_item.get("hook_name") or ""), "callback_id": "",
                    "run_id": f"{args.legacy_run_id}-candidate-{static_slug}",
                    "identity": _batch_candidate_identity(raw_item, args.plugin_slug), "source": source,
                    "discovery_source": "static", "registration": outcome.get("registration"),
                    "terminal_status": outcome.get("terminal_status"),
                    "terminal_reason": outcome.get("terminal_reason"),
                    "exit_code": 0, "versions": 0, "item": dict(raw_item)}
                if previous is None:
                    batch_state["candidates"].append(record)
                else:
                    batch_state["candidates"][batch_state["candidates"].index(previous)] = record
                checkpoint()
                continue
        slug = _candidate_slug(raw_item, index)
        candidate_run_id = f"{args.legacy_run_id}-candidate-{slug}"
        candidate_input = candidate_input_dir / f"{slug}.json"
        candidate_record = {
            "index": index,
            "hook_name": str(raw_item.get("hook_name") or ""),
            "callback_id": str(raw_item.get("callback_id") or ""),
            "run_id": candidate_run_id,
            "identity": _batch_candidate_identity(raw_item, args.plugin_slug),
            "context_key": _candidate_context_key(raw_item, args.plugin_slug),
            "source": source,
            "item": dict(raw_item),
            "input_path": str(candidate_input),
        }
        if isinstance(raw_item.get("lineage"), Mapping):
            candidate_record["lineage"] = dict(raw_item["lineage"])
        # Only a finished static step may call an endpoint runtime; failed/no_input items never carry the key.
        if raw_item.get("discovery_source"):
            candidate_record["discovery_source"] = str(raw_item["discovery_source"])
        if raw_item.get("registration"):
            candidate_record["registration"] = str(raw_item["registration"])
        coordinator = None
        try:
            filesystem_path(candidate_input).write_text(
                json.dumps({**payload, "suggested_seeds": [dict(raw_item)]}, indent=2) + "\n",
                encoding="utf-8",
            )
            if previous is None:
                batch_state["candidates"].append(candidate_record)
            else:
                batch_state["candidates"][batch_state["candidates"].index(previous)] = candidate_record
            candidate_record.update(
                terminal_status="PARTIAL",
                terminal_reason="PARALLEL_CLEANUP_PENDING" if index in cleanup_blockers else "CANDIDATE_INTERRUPTED",
                state_path=(previous or {}).get("state_path"),
            )
            active_entry = (index, raw_item, source)
            checkpoint()
            resume_candidate = bool(previous and previous.get("state_path")
                                    and filesystem_path(Path(previous["state_path"])).is_file())
            if index in cleanup_blockers and not resume_candidate:
                raise ValueError("parallel cleanup checkpoint missing")
            coordinator = OnlineLinkedCoordinator(
                suggested_seeds=candidate_input,
                bootstrap_config=Path(args.bootstrap_config) if args.bootstrap_config else None,
                config_root=Path(args.config_root),
                output_root=Path(args.output_root),
                plugin_slug=args.plugin_slug,
                legacy_run_id=candidate_run_id,
                max_seconds=args.max_seconds,
                max_versions=args.max_versions,
                runtime_cookie_probes=bool(getattr(args, "runtime_cookie_probes", False)),
                registry_path=batch_registry,
                service=args.service,
                load_finding_artifact=load_finding_artifact,
                campaign_deadline=campaign_deadline,
                campaign_dir=batch_dir,
                hard_seconds=hard_seconds,
                hard_versions=hard_versions,
                resume=resume_candidate,
                progress_callback=lambda kind, key, identity=candidate_record["identity"]:
                    credit_progress(kind, key if kind == "runtime_callback" else identity + ":" + key),
                registry_checkpoint_callback=checkpoint,
                priority_energy_mode=batch_state["priority_energy_mode"],
                parallel=bool(getattr(args, "parallel", False)),
                parallel_nodes=getattr(args, "parallel_nodes", 10),
                parallel_seconds=getattr(args, "parallel_seconds", 240),
                finding_run_token=batch_state["finding_run_token"],
                include_tokened_flat=include_tokened_flat,
                static_params_zip=static_params_zip,
                record_reach=record_reach,
                plugin_zip=Path(args.plugin_zip) if getattr(args, "plugin_zip", "") else None,
                contribution_budget=contribution_budget,
            )
            candidate_record["state_path"] = str(coordinator.state_path)
            checkpoint()
            result = coordinator.run()
            if contribution_budget is not None:
                batch_state["contribution_checks_used"] = contribution_budget[0]
            skipped = skipped or result != 0 or coordinator.state.get("terminal_status") in {"NOT_VERIFIED", "PARTIAL"}
            candidate_record.update({
                "exit_code": result,
                "state_path": str(coordinator.state_path),
                "terminal_status": coordinator.state.get("terminal_status"),
                "terminal_reason": coordinator.state.get("terminal_reason"),
                "versions": len(coordinator.state.get("versions", [])),
            })
            # A confirmed resume cleanup says nothing about workers the resumed run started afterwards.
            if (checkpoint_leftover_workers(coordinator.state)
                    or (index in cleanup_blockers and not coordinator.resume_cleanup_confirmed)):
                if candidate_record["terminal_reason"] != "PARALLEL_CLEANUP_PENDING":
                    candidate_record["detail"] = candidate_record["terminal_reason"]
                candidate_record.update(terminal_status="PARTIAL", terminal_reason="PARALLEL_CLEANUP_PENDING")
            if candidate_record["terminal_status"] == "PARTIAL":
                blocked_pending.append((index, dict(raw_item), source))
            for child in coordinator.state.get("candidate_queue", []):
                if not isinstance(child, Mapping):
                    continue
                child_identity = _batch_candidate_identity(child, args.plugin_slug)
                child_context_key = _candidate_context_key(child, args.plugin_slug)
                if child_context_key in queued_context_keys:
                    continue
                queued_ids.add(child_identity)
                queued_context_keys.add(child_context_key)
                child_item = {**dict(child), "context_key": child_context_key}
                child_entry = (next_index, child_item, "runtime_registration")
                next_index += 1
                if time.monotonic() >= campaign_deadline:
                    batch_state["campaign_status"] = "CAMPAIGN_BUDGET_EXPIRED"
                    batch_state["expansion_events"].append({
                        "reason": "CAMPAIGN_BUDGET_EXPIRED",
                        "identity": child_identity,
                        "context_key": child_context_key,
                        "lineage": dict(child.get("lineage") or {}),
                    })
                    queue.append(child_entry)
                    continue
                # The coordinator already credited real discoveries. This also
                # supports stored/fake queues without granting duplicate credit.
                credit_progress("runtime_callback", child_context_key)
                if bool(getattr(args, "sync_registry", False)):
                    try:
                        _sync_callback_registry_to_web(batch_registry)
                    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                        batch_state["expansion_events"].append({
                            "reason": "CALLBACK_REGISTRY_REFRESH_FAILED",
                            "identity": child_identity,
                            "context_key": child_context_key,
                            "detail": str(exc),
                            "lineage": dict(child.get("lineage") or {}),
                        })
                        skipped = True
                        blocked_pending.append(child_entry)
                        continue
                    if time.monotonic() >= campaign_deadline:
                        batch_state["campaign_status"] = "CAMPAIGN_BUDGET_EXPIRED"
                        batch_state["expansion_events"].append({
                            "reason": "CAMPAIGN_BUDGET_EXPIRED",
                            "identity": child_identity,
                            "context_key": child_context_key,
                            "lineage": dict(child.get("lineage") or {}),
                        })
                        queue.append(child_entry)
                        continue
                queue.append(child_entry)
        except Exception as exc:
            # Candidate-local failures must not discard the remaining batch.
            skipped = True
            detail = f"CANDIDATE_FAILED: {type(exc).__name__}: {exc}"
            # A node may still run when the coordinator failed to persist its cleanup marker.
            cleanup_pending = index in cleanup_blockers or (
                coordinator is not None and (coordinator.state.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING"
                                             or checkpoint_leftover_workers(coordinator.state)))
            candidate_record.update({
                "exit_code": 2,
                "state_path": (candidate_record.get("state_path")
                               or (str(coordinator.state_path) if coordinator is not None else "")),
                "terminal_status": "PARTIAL" if previous or cleanup_pending else "NOT_VERIFIED",
                "terminal_reason": "PARALLEL_CLEANUP_PENDING" if cleanup_pending else detail,
                "versions": candidate_record.get("versions", 0),
            })
            if cleanup_pending:
                candidate_record["detail"] = detail
            if previous or cleanup_pending:
                blocked_pending.append((index, dict(raw_item), source))
        active_entry = None
        if candidate_record not in batch_state["candidates"]:
            batch_state["candidates"].append(candidate_record)
        post_started = time.monotonic()
        # Programmatic callers without the attribute skip it; the CLI defaults to collecting.
        if getattr(args, "collect_findings", False):
            collect_candidate_findings(candidate_record)
        # Free the shared tmpfs once a candidate is final. PARTIAL may still resume or own
        # running nodes, and VULN_FOUND keeps its requests for reproduction. A missing
        # attribute (programmatic callers) keeps artifacts; the CLI defaults to deleting.
        # "pending" is saved with the final state, so --resume retries an interrupted purge.
        purge_due = (not getattr(args, "keep_runtime_artifacts", True)
                     and candidate_record.get("terminal_status") not in {"PARTIAL", "VULN_FOUND"})
        if purge_due:
            candidate_record["runtime_artifact_purge"] = {"status": "pending"}
        checkpoint()
        if purge_due:
            purge_candidate_artifacts(candidate_record)
        findings, purge = candidate_record.get("vulnerability_findings"), candidate_record.get("runtime_artifact_purge")
        if findings or purge:
            failed = [record.get("error") or "FAILED" for record in (findings, purge)
                      if record and record.get("status") == "failed"]
            append_timeline_row(batch_dir / "timeline.jsonl", {
                "run_id": candidate_record["run_id"], "step": "collect findings + purge",
                "started_at": time.time() - (time.monotonic() - post_started),
                "seconds": round(time.monotonic() - post_started, 3),
                "result": "error" if failed else "ok", "reason": "; ".join(failed),
                "note": f"{(findings or {}).get('count', 0)} finding(s)" if findings else "",
                **({"findings_fuzz": findings["by_worker"]["base"],
                    "findings_parallel": findings["by_worker"]["parallel_nodes"],
                    "findings_by_run": findings.get("by_run", {})}
                   if findings and isinstance(findings.get("by_worker"), Mapping) else {}),
            })
        if (candidate_record.get("terminal_status") == "PARTIAL"
                and candidate_record.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING"):
            batch_state["campaign_status"] = "PARALLEL_CLEANUP_PENDING"
            break

    if batch_state["campaign_status"] == "running" and time.monotonic() >= campaign_deadline:
        batch_state["campaign_status"] = "CAMPAIGN_BUDGET_EXPIRED"
        batch_state["expansion_events"].append({"reason": "CAMPAIGN_BUDGET_EXPIRED"})
    if batch_state["campaign_status"] == "running":
        batch_state["campaign_status"] = "complete_with_skips" if skipped else "complete"
    if queue or blocked_pending or any(row.get("terminal_status") == "PARTIAL" for row in batch_state["candidates"]):
        batch_state["terminal_reason"] = (batch_state["campaign_status"] if batch_state["campaign_status"]
            not in {"complete", "complete_with_skips"} else next(
                (row.get("terminal_reason") for row in batch_state["candidates"] if row.get("terminal_status") == "PARTIAL"),
                "CALLBACK_REGISTRY_REFRESH_FAILED"))
        batch_state["campaign_status"] = "PARTIAL"
        batch_state["stop_reasons"] = list(dict.fromkeys([
            batch_state["terminal_reason"],
            *(row.get("terminal_reason") for row in batch_state["candidates"] if row.get("terminal_status") == "PARTIAL"),
        ]))

    checkpoint()
    try:
        render_timeline_markdown(batch_dir / "timeline.jsonl", batch_dir / "timeline.md", titles={
            str(row.get("run_id")): f"#{row.get('index')} {row.get('hook_name') or ''} ({row.get('terminal_status')})"
            for row in batch_state["candidates"]})
    except Exception as exc:
        print(f"TIMELINE_RENDER_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    try:
        export_online_linked_batch(batch_state_path)
    except Exception as exc:
        print(f"EXPORT_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if static_primary_dir is not None:
        # A static hook without a config of this run keeps its PHUZZ old one: the result is never below PHUZZ old.
        try:
            export_static_fallback(batch_state_path, static_primary_dir)
        except Exception as exc:
            print(f"STATIC_FALLBACK_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    if getattr(args, "experiment", False):
        try:
            write_experiment_results(args, batch_state, batch_state_path, started_utc=started_utc,
                                     checkpoint=checkpoint)
        except Exception as exc:
            print(f"EVALUATION_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    if static_params_zip is not None:
        try:
            if static_primary_dir is not None:
                write_static_params_report(batch_state_path, static_params_zip, schema=2)
            else:
                write_static_params_report(batch_state_path, static_params_zip)
        except Exception as exc:
            print(f"STATIC_PARAMS_REPORT_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    try:
        print(f"Online-linked summary: {write_run_summary(batch_dir)}")
    except Exception as exc:
        print(f"SUMMARY_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"Online-linked batch state: {batch_state_path}")
    print(f"Online-linked campaign status: {batch_state['campaign_status']}")
    print(f"Online-linked candidates: {len(batch_state['candidates'])}")
    print(
        "Online-linked terminal statuses: "
        + json.dumps(
            {
                status: sum(row.get("terminal_status") == status for row in batch_state["candidates"])
                for status in sorted({str(row.get("terminal_status") or "") for row in batch_state["candidates"]})
            },
            sort_keys=True,
        )
    )
    findings: Counter = Counter()
    saved_count = failed_count = missing_count = 0
    for row in batch_state["candidates"]:
        record = row.get("vulnerability_findings") or {}
        missing_count += not record
        findings.update(record.get("by_type") or {})
        saved_count += len(record.get("artifacts") or [])
        failed_count += record.get("status") == "failed"
    print(f"Online-linked vulnerability findings: {json.dumps(dict(sorted(findings.items())))};"
          f" {saved_count} artifact(s) saved in {batch_dir / 'findings'};"
          f" collection failed for {failed_count} candidate(s); not collected for {missing_count} candidate(s)")
    return 0


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run online-linked Zend expansion with immutable workers.")
    parser.add_argument("--suggested-seeds", required=True)
    parser.add_argument("--bootstrap-config", default="")
    parser.add_argument("--config-root", required=True)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--plugin-slug", required=True)
    parser.add_argument("--legacy-run-id", required=True)
    parser.add_argument("--callback-registry", required=True)
    parser.add_argument("--max-seconds", type=int, choices=range(1, 121), default=120, help="Initial candidate seconds (default 120)")
    parser.add_argument("--max-versions", type=int, choices=range(1, 21), default=2, help="Initial versions including v0 (default 2)")
    parser.add_argument("--max-candidates", type=int, choices=range(1, 129), default=32, help="Initial candidate slots (default 32)")
    parser.add_argument("--campaign-seconds", type=int, choices=range(1, 86401), default=3600, help="Initial campaign seconds (default 3600)")
    parser.add_argument("--hard-max-candidates", type=int, help="Absolute candidate cap (default max(128, initial))")
    parser.add_argument("--hard-campaign-seconds", type=int, help="Absolute campaign seconds (default max(86400, initial))")
    parser.add_argument("--hard-candidate-seconds", type=int, help="Absolute candidate seconds (default: no candidate hard cap)")
    parser.add_argument("--hard-max-versions", type=int, help="Absolute versions including v0 (default max(20, 4 * initial))")
    parser.add_argument("--parallel", action="store_true",
                        help="After the quiet window, fuzz the current config with several nodes (default off)")
    parser.add_argument("--parallel-nodes", type=int, choices=range(2, 51), default=10,
                        help="Total nodes in the parallel phase, including the running worker (default 10)")
    parser.add_argument("--parallel-seconds", type=int, choices=range(1, 86401), default=240,
                        help="Parallel phase seconds, counted once every node runs (default 240)")
    parser.add_argument("--keep-runtime-artifacts", action="store_true",
                        help="Keep finished candidates' request/Zend artifacts in the shared tmpfs (default: delete)")
    parser.set_defaults(collect_findings=True)
    parser.add_argument("--resume", action="store_true", help="Reload this run's checkpoint; retain caps and credits, recheck gates")
    parser.add_argument("--purge-only", action="store_true",
                        help="With --resume: retry pending/failed tmpfs purges (60 s each, outside the campaign budget), then exit")
    parser.add_argument("--sync-registry", action="store_true")
    parser.add_argument("--runtime-cookie-probes", action="store_true")
    parser.add_argument("--static-params-zip", default="",
                        help="Plugin ZIP whose AJAX callback source proposes branch values Zend then verifies (default: off)")
    parser.add_argument("--static-primary-configs", default="",
                        help="PHUZZ static config dir (with <dir>.status.json) used as the primary candidate source (default: off)")
    parser.add_argument("--experiment", action="store_true",
                        help="Experiment run: record reach evidence, run validity and evaluation.json (default off)")
    parser.add_argument("--run-conditions", default="",
                        help="run_conditions.json written by the wrapper for an --experiment run")
    parser.add_argument("--plugin-zip", default="", help="Plugin ZIP of the run; required with --experiment")
    parser.add_argument("--agt-report", default="", help="agt-report.json written by the AGT gateway step")
    parser.add_argument("--service", default="fuzzer-wordpress-plugin")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_argument_parser().parse_args(argv)
    try:
        return run_online_linked(args)
    except (OSError, ValueError) as exc:
        print(f"Online-linked failed: {exc}", file=sys.stderr)
        return 2
