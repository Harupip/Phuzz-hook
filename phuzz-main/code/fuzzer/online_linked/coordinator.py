"""Online-linked coordinator for immutable, replay-gated PHUZZ workers."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from core.finding_artifact import FINDING_ARTIFACT_ROOT, finding_artifact_key
from filesystem_paths import check_directory_io, filesystem_path
from hook_energy.seed_generation.generated_config_runner import (
    STOP_ON_VULN_EXIT_CODE,
    list_request_artifacts,
    list_zend_artifacts,
    load_request_artifact,
    run_generated_configs,
)
from online_linked.static_primary import restore_static_params
from online_linked.evaluation import (
    CONTRIBUTION_LIMIT,
    changed_param_names,
    classify_contribution,
    phase_of_trace,
    reached_inputs,
    record_reach,
)
from online_linked.coordination.gate_replay import gate_replay_row
from online_linked.redaction import plugin_literals, redact_request, redact_trace
from online_linked.probe_sender import (
    run_in_container,
)
from hook_energy.seed_generation.online_common import (
    _load_zend_artifact,
    _write_exclusive_json,
    _write_json,
    config_hash,
)
from online_linked.coordination.candidate_identity import (
    _CANDIDATE_CONTEXT_KEY_VERSION,
    _candidate_identity,
)
from online_linked.coordination.checkpoint import validate_resume_checkpoint
from online_linked.coordination.errors import OnlineLinkedError
from online_linked.coordination.evidence_runner import EvidenceRunner
from online_linked.coordination.gate_runner import GateRunner
from online_linked.coordination.parallel_runner import ParallelRunner, checkpoint_parallel_cleanup_pending
from online_linked.coordination.replay_artifacts import save_replay_artifacts
from online_linked.coordination.pending_candidates import failed_batch_parameters
from online_linked.coordination.probe_config import (
    branch_field_values,
    flipped_guard_keys,
    publish_branch_values,
    published_numeric_retry_fields,
)
from online_linked.coordination.probe_runner import ProbeRunner
from online_linked.coordination.probe_results import (
    ajax_branch_continuation,
    sender_runner_row,
)
from online_linked.coordination.replay_request import restore_request_values
from online_linked.coordination.runtime_discovery import merge_registry_callback
from online_linked.coordination.timeline import append_timeline_row
from online_linked.coordination.version_record import new_version_record
from online_linked.coordination.request_matching import (
    _is_ajax,
    _parameter_key,
    _replace_fuzzable_values_with_placeholder,
    _request_id,  # re-exported for tests
    _request_payload_hash,
    _safe_parameter_identity,
    admission_complete,
    baseline_evidence,
    baseline_identity_complete,
    config_request_key,
    inherit_callback_identity,
    parameter_replay_fields,
    probe_admission_complete,
    probe_context_key,
    published_config_with_same_request,
)
from online_linked.coordination.worker import (
    CommandRunner,
    remove_container,
    worker_exit_code,
)
from online_linked.coordination.worker_runner import WorkerRunner
from online_linked.evidence import read_runtime_batch
from core.online_handoff import DEFAULT_PRIORITY_ENERGY_MODE, priority_energy_mode as _priority_energy_mode
from hook_energy.seed_generation.zend_runtime.bridge_cli import (
    converge_iteration,
    list_convergence_targets,
)
from seed_generation.config.config_exporter import (
    _force_replay_only,
    build_config_for_seed_item,
    export_seed_configs,
)
from seed_generation.convergence.convergence import materialize_convergence_seeds
from zend_discovery.engine import (
    resolve_request_transport,
)
ArtifactLister = Callable[[], set[str]]
ArtifactLoader = Callable[[str], Any]
ConvergeRunner = Callable[..., dict[str, Any]]
TargetLister = Callable[..., list[dict[str, Any]]]
MaterializeRunner = Callable[..., dict[str, Any]]
Exporter = Callable[..., dict[str, Any]]
ReplayRunner = Callable[..., dict[str, Any]]
ProbeSender = Callable[..., dict[str, Any]]
ConfigBuilder = Callable[..., tuple[str, dict[str, Any]]]
RuntimeBatchReader = Callable[..., dict[str, Any]]


def _budget_pair(name: str, initial: int, hard: int | None, default: int,
                 maximum: int | None = None) -> tuple[int, int]:
    hard = default if hard is None else hard
    for value in (initial, hard):
        if type(value) is not int or value < 1:
            raise ValueError(f"{name} budgets must be positive integers")
    if maximum is not None and initial > maximum:
        raise ValueError(f"initial {name} budget must not exceed {maximum}")
    if hard < initial:
        raise ValueError(f"hard {name} cap must cover initial budget")
    return initial, hard


_VULN_VERDICT = {"terminal_status": "VULN_FOUND", "terminal_reason": "VULN_FOUND"}
_PARENT_CHECK_MIN_SECONDS = 5.0


def _found_vulnerability(state: Mapping[str, Any], active_version: str | None) -> bool:
    """A stop failure may rewrite the verdict, but the active version keeps its vuln_found status."""
    return state.get("terminal_status") == "VULN_FOUND" or any(
        row.get("version") == active_version and row.get("status") == "vuln_found"
        for row in state.get("versions", [])
    )


class OnlineLinkedCoordinator:
    """Coordinate immutable online versions without changing worker configs."""

    MAX_PROBE_ATTEMPTS = 64

    def __init__(
        self,
        *,
        suggested_seeds: Path,
        bootstrap_config: Path | None = None,
        config_root: Path,
        output_root: Path,
        plugin_slug: str,
        legacy_run_id: str,
        max_seconds: int,
        max_versions: int,
        runtime_cookie_probes: bool = False,
        registry: Mapping[str, Any] | None = None,
        registry_path: Path | None = None,
        service: str = "fuzzer-wordpress-plugin",
        run_command: CommandRunner = subprocess.run,
        list_artifacts: ArtifactLister = list_request_artifacts,
        load_artifact: ArtifactLoader = load_request_artifact,
        load_finding_artifact: ArtifactLoader | None = None,
        list_zend_artifacts: ArtifactLister = list_zend_artifacts,
        load_zend_artifact: ArtifactLoader = _load_zend_artifact,
        runtime_batch_reader: RuntimeBatchReader = read_runtime_batch,
        build_config_fn: ConfigBuilder = build_config_for_seed_item,
        list_targets_fn: TargetLister = list_convergence_targets,
        converge_fn: ConvergeRunner = converge_iteration,
        materialize_fn: MaterializeRunner = materialize_convergence_seeds,
        export_configs_fn: Exporter = export_seed_configs,
        force_replay_only_fn: Callable[[dict[str, Any]], None] = _force_replay_only,
        replay_runner: ReplayRunner = run_generated_configs,
        probe_sender: ProbeSender = run_in_container,
        process_factory: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        campaign_deadline: float | None = None,
        campaign_dir: Path | None = None,
        hard_seconds: int | None = None,
        hard_versions: int | None = None,
        progress_callback: Callable[[str, str], float | None] | None = None,
        registry_checkpoint_callback: Callable[[Mapping[str, Any]], None] | None = None,
        resume: bool = False,
        priority_energy_mode: str = DEFAULT_PRIORITY_ENERGY_MODE,
        parallel: bool = False,
        parallel_nodes: int = 10,
        parallel_seconds: int = 240,
        finding_run_token: str | None = None,
        include_tokened_flat: bool = False,
        static_params_zip: Path | None = None,
        record_reach: bool = False,
        plugin_zip: Path | None = None,
        contribution_budget: list[int] | None = None,
    ) -> None:
        if type(max_seconds) is not int or type(max_versions) is not int:
            raise ValueError("initial candidate budgets must be positive integers")
        if max_seconds < 1:
            raise ValueError("candidate seconds must be a positive integer")
        if hard_seconds is not None:
            max_seconds, hard_seconds = _budget_pair("candidate seconds", max_seconds, hard_seconds,
                                                    max_seconds, max_seconds)
        max_versions, hard_versions = _budget_pair("versions", max_versions, hard_versions,
                                                   max(20, max_versions * 4), 20)
        self.suggested_seeds = Path(suggested_seeds)
        self.bootstrap_config = Path(bootstrap_config) if bootstrap_config else None
        self.config_root = Path(config_root)
        self.output_root = Path(output_root)
        self.plugin_slug = plugin_slug
        self.legacy_run_id = legacy_run_id
        self.max_seconds = max_seconds
        self._sender_seconds = 0.0
        # Set while a passed AJAX replay's guards are probed: children are only verified.
        self._replay_discovery_active = False
        self._replay_evidence: dict[str, dict[str, Any]] = {}
        # The acknowledged pause of the running worker during one handoff.
        self._pause: dict[str, str] | None = None
        self.max_versions = max_versions
        self.hard_seconds = hard_seconds
        self.hard_versions = hard_versions
        self.progress_callback = progress_callback
        self.registry_checkpoint_callback = registry_checkpoint_callback
        # Fixed by the batch checkpoint; the worker of each verified handoff receives it.
        self.priority_energy_mode = _priority_energy_mode(priority_energy_mode)
        self.parallel = bool(parallel)
        self.parallel_nodes = int(parallel_nodes)
        self.parallel_seconds = int(parallel_seconds)
        # Fixed by the batch checkpoint; every worker writes it into its finding artifact.
        self.finding_run_token = finding_run_token
        # Resumed batch whose earlier workers wrote flat files with this token (before token folders).
        self.include_tokened_flat = bool(include_tokened_flat)
        # Nodes 2..N of the active version while the parallel phase runs (ParallelRunner owns it).
        self._parallel_group: dict[str, Any] | None = None
        self._deadline: float | None = None
        self._hard_deadline: float | None = None
        self._progress_keys: set[tuple[str, str]] = set()
        self.resume = resume
        self.resume_cleanup_confirmed = False
        self._budget_started_at: float | None = None
        self._elapsed_seconds = 0.0
        self.runtime_cookie_probes = bool(runtime_cookie_probes)
        # The plugin ZIP whose callback source proposes branch values; None leaves discovery unchanged.
        self.static_params_zip = Path(static_params_zip) if static_params_zip is not None else None
        # Phase 1 (--experiment / --static-primary-configs): state["reach"] and redacted evidence copies.
        self.record_reach = bool(record_reach)
        self.plugin_zip = Path(plugin_zip) if plugin_zip is not None else None
        self._reach_literals: frozenset[str] | None = None
        # Contribution checks used by the whole campaign: one list shared by every candidate.
        self.contribution_budget = contribution_budget if contribution_budget is not None else [0]
        # Unredacted fuzz requests that first reached a param, kept in memory only for the contribution check.
        self._reach_requests: dict[str, dict[str, Any]] = {}
        self.service = service
        self.run_command = run_command
        self.list_artifacts = list_artifacts
        self.load_artifact = load_artifact
        self.load_finding_artifact = load_finding_artifact
        self.list_zend_artifacts = list_zend_artifacts
        self.load_zend_artifact = load_zend_artifact
        self.runtime_batch_reader = runtime_batch_reader
        self.build_config_fn = build_config_fn
        self.list_targets_fn = list_targets_fn
        self.converge_fn = converge_fn
        self.materialize_fn = materialize_fn
        self.export_configs_fn = export_configs_fn
        self.force_replay_only_fn = force_replay_only_fn
        self.replay_runner = replay_runner
        self.probe_sender = probe_sender
        self.process_factory = process_factory
        self.clock = clock
        self.sleeper = sleeper
        self.campaign_deadline = float(campaign_deadline) if campaign_deadline is not None else None
        # Avoid repeating long candidate run IDs in nested evidence/config paths.
        storage_id = hashlib.sha256(self.legacy_run_id.encode("utf-8")).hexdigest()[:16]
        evidence_root = Path(campaign_dir) / "campaigns" if campaign_dir is not None else self.output_root / "online-linked"
        self.run_dir = evidence_root / storage_id
        # One timeline per batch; a standalone candidate keeps its own.
        self.timeline_path = (Path(campaign_dir) if campaign_dir is not None else self.run_dir) / "timeline.jsonl"
        self.config_dir = self.config_root / "online-linked" / self.plugin_slug / storage_id
        if registry is not None:
            self.registry = dict(registry)
        elif registry_path is not None:
            self.registry = json.loads(filesystem_path(Path(registry_path)).read_text(encoding="utf-8-sig"))
        else:
            raise ValueError("online-linked requires a callback registry")
        self.registry_path = Path(registry_path) if registry_path is not None else None
        if not isinstance(self.registry, Mapping):
            raise ValueError("callback registry must be an object")
        self.state: dict[str, Any] = {
            "schema_version": 1,
            "context_key_version": _CANDIDATE_CONTEXT_KEY_VERSION,
            "mode": "online-linked",
            "budget_policy": "progress_idle_v1",
            "plugin_slug": plugin_slug,
            "legacy_run_id": legacy_run_id,
            "max_seconds": max_seconds,
            "max_versions": max_versions,
            "initial_max_versions": max_versions,
            "hard_seconds": self.hard_seconds,
            "hard_versions": self.hard_versions,
            "budget_progress": [],
            "runtime_cookie_probes": self.runtime_cookie_probes,
            "priority_energy_mode": self.priority_energy_mode,
            "campaign_deadline": self.campaign_deadline,
            "campaign_status": "running" if self.campaign_deadline is not None else None,
            "versions": [],
            "attempts": [],
            "probe_attempts": [],
            "pending_runtime_candidates": [],
            "candidate_queue": [],
            "queued_candidate_ids": [],
            "queued_candidate_context_keys": [],
            "events": [],
            "workers": [],
            "terminal_status": None,
            "terminal_reason": None,
            "evidence_scan": {},
        }
        if self.parallel:
            self.state["parallel_settings"] = {
                "enabled": True, "nodes": self.parallel_nodes, "seconds": self.parallel_seconds}
        self.state_path = self.run_dir / "state.json"
        self.events_path = self.run_dir / "events.jsonl"
        self._raw_report: dict[str, Any] | None = None
        self._reports: dict[str, dict[str, Any]] = {}
        self._targets: list[dict[str, Any]] = []
        self._target_key = ""
        self._active_version = ""
        self._active_container = ""
        self._worker_started_at: dict[str, float] = {}
        self._seen_pairs: set[tuple[str, str]] = set()
        self._gate_evidence: dict[str, Any] | None = None
        self._gate_convergence: dict[str, Any] | None = None
        self._gate_evidence_consumed = False
        self._failure = False

    def run(self) -> int:
        self._timeline_worker_starts: list[tuple[str, float, str]] = []
        try:
            result = self._run_candidate()
        finally:
            if self.state.get("terminal_reason") != "PARALLEL_CLEANUP_PENDING":
                try:
                    if self._parallel.active():
                        self._stop_active_worker(self.state.get("terminal_reason") or "CANDIDATE_ENDED")
                finally:
                    # Mark even when stopping raised, so the campaign sees nodes may still run.
                    self._mark_parallel_cleanup_pending()
            try:
                self._timeline_fuzz_rows()
            except Exception as exc:  # notes only: never change the verdict or hide the candidate's error
                print(f"TIMELINE_ROWS_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
            if self.record_reach:
                try:
                    self._scan_reach_traces()
                except Exception as exc:  # evidence only: never change the verdict or hide the candidate's error
                    print(f"REACH_SCAN_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
                # Workers of a pending parallel cleanup may still run: no replay beside them.
                if self.state.get("terminal_reason") != "PARALLEL_CLEANUP_PENDING":
                    try:
                        for version in list(self.state.get("versions") or []):
                            self._run_contribution_checks(version)
                    except Exception as exc:  # evidence only, like the scan above
                        print(f"CONTRIBUTION_CHECK_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1 if self.state.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING" else result

    def _record_reach(self, request: Mapping[str, Any], zend: Mapping[str, Any], version: Mapping[str, Any],
                      *, phase: str, fallback_timestamp: str = "") -> None:
        """Fold one trace into state["reach"]; a trace that sets a param is copied, redacted, to evidence/."""
        if not self.record_reach:
            return
        try:
            self._fold_reach(request, zend, version, phase=phase, fallback_timestamp=fallback_timestamp)
        except Exception as exc:  # evidence only: never change the verdict or stop the candidate
            print(f"REACH_RECORD_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)

    def _fold_reach(self, request: Mapping[str, Any], zend: Mapping[str, Any], version: Mapping[str, Any],
                    *, phase: str, fallback_timestamp: str) -> None:
        handler = str(version.get("canonical_callback") or "")
        if not handler:
            return
        request_id = str(zend.get("request_id") or request.get("request_id") or "")
        file_name = re.sub(r"[^A-Za-z0-9._-]", "_", request_id) or "unnamed"
        trace_file = f"evidence/{file_name}.json"
        reach = self.state.setdefault("reach", {"executed": False, "params": {}})
        reach["traces"] = int(reach.get("traces") or 0) + 1
        changed = record_reach(reach, zend, handler, phase=phase, version=str(version.get("version") or ""),
                               request_id=request_id, trace_file=trace_file,
                               timestamp=str(request.get("timestamp") or "") or fallback_timestamp)
        if not changed:
            return
        if phase == "fuzz":
            self._reach_requests[request_id] = copy.deepcopy(dict(request))
        _write_json(self.run_dir / trace_file, {
            "phase": phase, "version": str(version.get("version") or ""), "handler": handler,
            "request": redact_request(request, self._literals()),
            "zend": redact_trace(zend, self._literals()),
        })

    def _literals(self) -> frozenset[str]:
        if self._reach_literals is None:
            source_zip = self.plugin_zip or self.static_params_zip
            # No ZIP: no value is known to be the plugin's own, so every value is redacted.
            self._reach_literals = plugin_literals(source_zip) if source_zip is not None else frozenset()
        return self._reach_literals

    def _run_contribution_checks(self, version: Mapping[str, Any]) -> None:
        """Fuzz-baseline-fuzz replays for each param this version's worker reached first.

        At most CONTRIBUTION_LIMIT checks per campaign (``contribution_budget`` is shared).
        """
        reach = self.state.get("reach")
        if not self.record_reach or not isinstance(reach, Mapping):
            return
        name = str(version.get("version") or "")
        params = reach.get("params") or {}
        for key in sorted(params):
            entry = params[key]
            if entry.get("phase") != "fuzz" or entry.get("version") != name or "contribution_check" in entry:
                continue
            request = self._reach_requests.get(str(entry.get("request_id") or ""))
            if request is None:
                entry["contribution_check"] = {
                    "result": "not_run", "reason": "REQUEST_ARTIFACT_MISSING", "changed_params": []}
                continue
            if self.contribution_budget[0] >= CONTRIBUTION_LIMIT:
                entry["contribution_check"] = {
                    "result": "not_run", "reason": "CONTRIBUTION_LIMIT_REACHED", "changed_params": []}
                continue
            self.contribution_budget[0] += 1
            source, _, param = key.partition(":")
            entry["contribution_check"] = self._contribution_check(
                version, (source, param), request, self.contribution_budget[0])
            self._write_state()
        self._write_state()

    def _contribution_check(self, version: Mapping[str, Any], param: tuple[str, str],
                            request: Mapping[str, Any], number: int) -> dict[str, Any]:
        name = str(version.get("version") or "")
        config = json.loads(filesystem_path(Path(str(version["config_path"]))).read_text(encoding="utf-8-sig"))
        changed = changed_param_names(request, config)
        fuzz = copy.deepcopy(config)
        self._restore_request_values(fuzz, {"request": request}, version)
        self.force_replay_only_fn(fuzz)
        baseline = copy.deepcopy(config)
        self.force_replay_only_fn(baseline)
        relative = Path("versions") / name / "contribution" / str(number)
        reached: list[bool] = []
        for step, step_config in (("first", fuzz), ("baseline", baseline), ("second", fuzz)):
            remaining = 30.0 if self.campaign_deadline is None else min(30.0, self.campaign_deadline - self.clock())
            if remaining < 1:
                return {"result": "not_run", "reason": "BUDGET_EXPIRED", "changed_params": changed}
            path = self.config_dir / relative / f"{step}-replay.json"
            _write_json(path, step_config)
            try:
                report = self.replay_runner(
                    [gate_replay_row(version, path, config_root=self.config_root)],
                    timeout_seconds=int(remaining), service=self.service,
                    legacy_run_id=f"{version.get('worker_run_id')}-contribution-{number}-{step}",
                    run_command=self.run_command, list_artifacts=self.list_artifacts,
                    load_artifact=self.load_artifact, list_zend_artifacts=self.list_zend_artifacts,
                    poll_interval_seconds=0, fuzzer_node_id=101,
                    stop_on_callback=True, stop_on_error_response=True,
                )
                rows = report.get("runs", []) if isinstance(report, Mapping) else []
                row = rows[0] if len(rows) == 1 and isinstance(rows[0], Mapping) else {}
                if row.get("process_status") in {"failed", "runner_error"}:
                    raise OnlineLinkedError(f"replay process {row.get('process_status')}")
                request_name = str(row.get("matched_artifact") or "")
                zend_name = str(row.get("zend_artifact") or "")
                sent = row.get("request_payload")
                if sent is None and request_name:
                    sent = self.load_artifact(request_name)
                zend = row.get("zend_payload")
                if zend is None and zend_name:
                    zend = self.load_zend_artifact(zend_name)
            except Exception as exc:
                return {"result": "not_run", "reason": f"CONTRIBUTION_REPLAY_FAILED: {step}: {exc}",
                        "changed_params": changed}
            finally:
                # The step config holds the fuzz request's raw values (spec section 8): keep it only for the send.
                filesystem_path(path).unlink(missing_ok=True)
            zend = zend if isinstance(zend, Mapping) else {}
            file_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(zend_name or request_name or step).stem) + ".json"
            if isinstance(sent, Mapping):
                _write_json(self.run_dir / relative / "request" / file_name, redact_request(sent, self._literals()))
            if zend:
                _write_json(self.run_dir / relative / "zend" / file_name, redact_trace(zend, self._literals()))
            # No trace means the handler read nothing in this replay.
            reached.append(param in reached_inputs(zend, str(version.get("canonical_callback") or "")))
        return {"result": classify_contribution(*reached), "changed_params": changed}

    def _scan_reach_traces(self) -> None:
        """Fold the replay and probe traces saved under run_dir/versions into state["reach"]."""
        versions_root = self.run_dir / "versions"
        if not filesystem_path(versions_root).is_dir():
            return
        for zend_path in sorted(Path(filesystem_path(versions_root)).rglob("*.json")):
            if zend_path.parent.name != "zend":
                continue
            relative = zend_path.relative_to(filesystem_path(self.run_dir)).as_posix()
            phase = phase_of_trace(relative)
            if phase not in {"replay", "probe"}:
                continue
            version = self._version(relative.split("/")[1])
            zend = json.loads(zend_path.read_text(encoding="utf-8-sig"))
            if version is None or not isinstance(zend, Mapping):
                continue
            request_path = zend_path.parent.parent / "request" / zend_path.name
            request = json.loads(request_path.read_text(encoding="utf-8-sig")) if request_path.is_file() else {}
            # Zend traces carry no time: the request artifact's, else the file's (UTC, like the container).
            mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(zend_path.stat().st_mtime))
            self._record_reach(request if isinstance(request, Mapping) else {}, zend, version,
                               phase=phase, fallback_timestamp=mtime)
        self._write_state()

    def _timeline(self, step: str, started: float, result: str, reason: str = "", note: str = "",
                  *, ended: float | None = None, worker_run_ids: Sequence[str] | None = None) -> None:
        """Append one finished step to the batch timeline (notes only, see coordination/timeline.py)."""
        path = getattr(self, "timeline_path", None)
        if path is None:
            return
        now = self.clock()
        append_timeline_row(path, {
            "run_id": self.legacy_run_id, "step": step, "started_at": time.time() - (now - started),
            "seconds": round(max(0.0, (now if ended is None else ended) - started), 3),
            "result": result, "reason": str(reason or ""), "note": note,
            **({"worker_run_ids": list(worker_run_ids)} if worker_run_ids is not None else {}),
        })

    def _timeline_fuzz_rows(self) -> None:
        started = getattr(self, "_fuzz_started_at", None)
        if started is None:
            return
        self._fuzz_started_at = None
        status, reason = self.state.get("terminal_status"), self.state.get("terminal_reason")
        workers = getattr(self, "_timeline_worker_starts", [])
        handoffs = [(name, at) for name, at, _ in workers[1:] if name != workers[0][0]]
        old_parallel = getattr(self, "_timeline_parallel_before", set())
        parallels = sorted((version["parallel"] for version in self.state.get("versions", [])
                            if isinstance(version.get("parallel"), Mapping)
                            and id(version["parallel"]) not in old_parallel
                            and version["parallel"].get("started_at") is not None),
                           key=lambda item: float(item["started_at"]))
        active_parallel = (self._version(self._active_version) or {}).get("parallel") if self._active_version else None
        assigned_runs: set[str] = set()

        def single(begin: float, end: float, *, found: bool = False, final: bool = False,
                   base_run_id: str = "") -> None:
            preceding = [worker for worker in workers if worker[1] < begin]
            running = [worker for worker in workers if begin <= worker[1] < end or final and worker[1] == end]
            if begin == end and base_run_id:
                running = [worker for worker in workers if worker[2] == base_run_id]
            if not running or running[0][1] > begin:
                running = preceding[-1:] + running
            running = [worker for worker in running if worker[2] not in assigned_runs]
            assigned_runs.update(run_id for _, _, run_id in running)
            useful = found or any(begin <= at < end for _, at in handoffs)
            self._timeline("fuzz (1 worker)", begin, "useful" if useful else "no_result", reason,
                           f"{len({name for name, _, _ in running})} started version(s), status {status}", ended=end,
                           worker_run_ids=[run_id for _, _, run_id in running])

        cursor, now = started, self.clock()
        for parallel in parallels:
            begin = max(cursor, float(parallel["started_at"]))
            end = max(begin, float(parallel["ended_at"]) if parallel.get("ended_at") is not None else now)
            nodes = parallel.get("nodes") or []
            single(cursor, begin, base_run_id=next((str(node["worker_run_id"]) for node in nodes
                                                   if node.get("node_index") == 1), ""))
            end_reason = parallel.get("end_reason") or reason
            useful = ((status == "VULN_FOUND" and parallel is active_parallel)
                      or any(end_reason == "HANDOFF_TO_" + name for name, _ in handoffs))
            self._timeline("parallel", begin, "useful" if useful else "no_result", end_reason,
                           f"{len(nodes)} node(s)", ended=end,
                           worker_run_ids=[str(node["worker_run_id"]) for node in nodes if node.get("node_index", 0) >= 2])
            cursor = end
        # A handoff can restart single-worker discovery after an earlier parallel phase.
        if not parallels or any(at >= cursor for _, at, _ in workers):
            single(cursor, now, found=status == "VULN_FOUND", final=True)

    def _mark_parallel_cleanup_pending(self) -> bool:
        if not self._parallel.active() and not (self._active_container and self._ran_parallel()):
            return False
        if _found_vulnerability(self.state, self._active_version):
            # The cleanup marker blocks the batch; keep the finding for resume.
            self.state.setdefault("verdict_before_cleanup", dict(_VULN_VERDICT))
        self.state.update(terminal_status="PARTIAL", terminal_reason="PARALLEL_CLEANUP_PENDING")
        self._write_state()
        return True

    def _run_candidate(self) -> int:
        try:
            check_directory_io(self.run_dir)
            check_directory_io(self.config_dir)
        except OSError as exc:
            self.state.update(terminal_status="NOT_VERIFIED", terminal_reason=str(exc))
            print(str(exc), file=sys.stderr)
            if not self.resume:
                try:
                    self._write_state()
                except OSError:
                    pass
            return 2
        settled = self._settled_parallel_checkpoint() if self.resume else None
        if settled is not None:
            self.state = settled
            if not self._remove_leftover_workers():
                return 1
            active = settled["checkpoint"].get("active_version")
            if settled.get("terminal_reason") == "WORKER_STOP_FAILED" and _found_vulnerability(settled, active):
                settled.update(_VULN_VERDICT)
                _write_json(self.state_path, settled)
            self.resume_cleanup_confirmed = True
            return 0 if settled["terminal_status"] in {"VULN_FOUND", "BOUNDED_ONLINE_COMPLETE"} else 1
        resumed = self._load_checkpoint() if self.resume else None
        self._write_state()
        try:
            config_generation_started_at = self.clock()
            selected = None if resumed else self._select_v0()
            if resumed:
                version, config = resumed
                if self.state["terminal_reason"] == "PARALLEL_CLEANUP_PENDING":
                    return 1
                if "verdict_before_cleanup" in self.state:
                    # Cleanup is confirmed: restore the finding instead of fuzzing again.
                    self.state.update(self.state.pop("verdict_before_cleanup"))
                    self._write_state()
                    return 0
                deadline = self._candidate_deadline()
                if self.clock() >= deadline:
                    self.state.update(terminal_status="PARTIAL", terminal_reason="RESUME_BUDGET_EXHAUSTED")
                    self._write_state()
                    return 0
            elif selected is None:
                self.state["terminal_status"] = "NOT_VERIFIED"
                self.state["terminal_reason"] = "V0_PREREQUISITE_GATE_FAILED"
                self._write_state()
                self._timeline("config v0", config_generation_started_at, "no_result", "V0_PREREQUISITE_GATE_FAILED")
                return 2
            if not resumed:
                item, config, target_key = selected
                config_path = self._write_config("v0", config)
                config_generation_seconds = round(max(0.0, self.clock() - config_generation_started_at), 3)
                version = self._new_version(
                    "v0", config, config_path, None, None, item,
                    config_generation_seconds=config_generation_seconds,
                )
                version["worker_run_id"] = f"{self.legacy_run_id}-v0"
                version["known_parameters"] = []
                if item.get("static_params"):
                    # Phase 1: params of the PHUZZ static config stay in every descendant (spec section 6).
                    version["static_params"] = [list(key) for key in item["static_params"]]
                self._reports["v0"] = copy.deepcopy(self._raw_report or {})
                self._target_key = target_key
                self._active_version = "v0"
                initial_identity = _candidate_identity(item, self.plugin_slug)
                if initial_identity not in self.state["queued_candidate_ids"]:
                    self.state["queued_candidate_ids"].append(initial_identity)
                deadline = self._candidate_deadline()
                self._timeline("config v0", config_generation_started_at, "ok")
            step_started = self.clock()
            if not self._gate_v0(version, config, deadline=deadline):
                self._mark_campaign_expired_if_needed()
                self._write_state()
                found = self.state["terminal_status"] == "VULN_FOUND"
                self._timeline("gate v0 (callback baseline)", step_started, "useful" if found else "no_result",
                               self.state["terminal_reason"] or version.get("terminal_reason"))
                return 0 if found else 2
            self._timeline("gate v0 (callback baseline)", step_started, "useful")
            step_started = self.clock()
            if not self._start_worker(version, deadline=deadline):
                self._mark_campaign_expired_if_needed()
                self.state["terminal_status"] = "NOT_VERIFIED"
                self.state["terminal_reason"] = version.get("terminal_reason") or "V0_WORKER_START_FAILED"
                self._write_state()
                self._timeline("start worker", step_started, "error", self.state["terminal_reason"])
                return 1
            self._timeline("start worker", step_started, "ok")
            self._fuzz_started_at = self.clock()
            self._timeline_parallel_before = {id(version["parallel"]) for version in self.state["versions"]
                                              if "parallel" in version}
            self._consume_gate_evidence(version, deadline=deadline)
            self._drain_pending_probes()
            if not self._active_container or self.state["terminal_status"] in {"VULN_FOUND", "NOT_VERIFIED"}:
                self._stop_active_worker(self.state["terminal_reason"] or "GATE_PROCESSING_STOPPED")
                self._mark_campaign_expired_if_needed()
                self._write_state()
                return 1 if self._failure else 0

            deadline = self._deadline or deadline
            while True:
                while self.clock() < deadline:
                    if self.state["terminal_status"] in {"PARTIAL", "NOT_VERIFIED", "VULN_FOUND"}:
                        break
                    self._drain_pending_probes()
                    deadline = self._candidate_deadline()
                    if self.state["terminal_status"] is not None or not self._active_container or self.clock() >= deadline:
                        break
                    worker_exit_code = self._observe_parent_exit(timeout=self._parent_check_timeout(deadline))
                    if worker_exit_code is not None:
                        if worker_exit_code == STOP_ON_VULN_EXIT_CODE:
                            return 1 if self._failure else 0
                        return 1
                    for evidence in self.read_new_runtime_evidence(deadline=deadline):
                        deadline = self._deadline or deadline
                        self.advance_online_version(evidence, deadline=deadline)
                        deadline = self._deadline or deadline
                        if self.state["terminal_status"] in {"PARTIAL", "NOT_VERIFIED", "VULN_FOUND"} or not self._active_container:
                            break
                    deadline = self._deadline or deadline
                    if self.state["terminal_status"] in {"PARTIAL", "NOT_VERIFIED", "VULN_FOUND"} or not self._active_container:
                        break
                    if self._finish_empty_fuzz_candidate():
                        break
                    worker_exit_code = self._worker_exit_code(timeout=self._parent_check_timeout(deadline))
                    if worker_exit_code is not None:
                        self._handle_worker_exit(worker_exit_code)
                        if worker_exit_code == STOP_ON_VULN_EXIT_CODE:
                            return 1 if self._failure else 0
                        return 1
                    if self._parallel.poll_exits() is not None:
                        return 1 if self._failure else 0
                    remaining = deadline - self.clock()
                    if remaining > 0:
                        self.sleeper(min(0.5, remaining))
                # Opt-in: the quiet window ended, so fuzz this config with N nodes instead of stopping.
                active = self._version(self._active_version)
                if active is not None and not self._active_config_has_fuzz_fields():
                    if self.state["terminal_status"] is None or self.state["terminal_reason"] == "BUDGET_EXPIRED":
                        self.state.update(terminal_status="PARTIAL", terminal_reason="EMPTY_FUZZ_EVIDENCE_INCOMPLETE")
                    break
                if active is None or not self._parallel.can_start() or not self._parallel.start(active):
                    break
                deadline = self._candidate_deadline()
            self._stop_active_worker(self.state["terminal_reason"] or "NO_NEW_PROGRESS")
            if self._mark_parallel_cleanup_pending():
                return 1
            self._mark_campaign_expired_if_needed()
            if self.state["terminal_status"] is None:
                self.state["terminal_status"] = "BOUNDED_ONLINE_COMPLETE"
                self.state["terminal_reason"] = "NO_NEW_PROGRESS"
            if (self.state["terminal_status"] == "BOUNDED_ONLINE_COMPLETE" and self._hard_deadline is not None
                    and self.clock() >= self._hard_deadline and not self._ran_parallel()):
                self.state.update(terminal_status="PARTIAL", terminal_reason="HARD_CANDIDATE_TIME_CAP")
            elif self.state["terminal_status"] == "BOUNDED_ONLINE_COMPLETE" and self.state.get("pending_runtime_candidates"):
                self.state["terminal_status"] = "PARTIAL"
            self._write_state()
            return 1 if self._failure else 0
        except Exception as exc:
            self._failure = True
            self.state["terminal_status"] = "NOT_VERIFIED"
            self.state["terminal_reason"] = f"ONLINE_LINKED_COORDINATOR_ERROR: {exc}"
            self._write_state()
            self._stop_active_worker("COORDINATOR_ERROR")
            return 1

    @property
    def _parallel(self) -> ParallelRunner:
        # Built per use, like _probes.
        return ParallelRunner(self)

    def _ran_parallel(self) -> bool:
        """The candidate hard cap does not apply to a version that ran the parallel phase."""
        return "parallel" in (self._version(self._active_version) or {})

    @property
    def _probes(self) -> ProbeRunner:
        # Built per use: tests create coordinators without __init__ and
        # replace dependencies on the instance after construction.
        return ProbeRunner(self)

    @property
    def _evidence_runner(self) -> EvidenceRunner:
        # Built per use, like _probes.
        return EvidenceRunner(self)

    @property
    def _gate_runner(self) -> GateRunner:
        # Built per use, like _probes.
        return GateRunner(self)

    @property
    def _worker_runner(self) -> WorkerRunner:
        # Built per use, like _probes.
        return WorkerRunner(self)

    def _drain_pending_probes(self) -> None:
        self._probes.drain_pending_probes()

    def _handle_worker_exit(self, worker_exit_code: int) -> None:
        return self._worker_runner.handle_worker_exit(worker_exit_code)

    def _attach_finding_artifact(self, version: Mapping[str, Any] | None, *, run_id: str | None = None) -> None:
        if version is None or self.load_finding_artifact is None:
            return
        run_id = str(run_id or version.get("worker_run_id") or "").strip()
        if not run_id:
            return
        token = self.finding_run_token
        keys = [finding_artifact_key(run_id, token)]
        if token and self.include_tokened_flat:
            keys.append(finding_artifact_key(run_id))
        errors: list[str] = []
        finding: Any = None
        for artifact_name in keys:
            try:
                loaded = self.load_finding_artifact(artifact_name)
            except Exception as exc:
                errors.append(str(exc))
                continue
            # Another batch may use the same worker ID: only this batch's token and worker count.
            if token and not (isinstance(loaded, Mapping) and loaded.get("run_token") == token
                              and loaded.get("run_id") == run_id):
                errors.append(f"FINDING_ARTIFACT_IDENTITY_MISMATCH: {artifact_name}")
                continue
            # Same rule as the collector: an own file whose findings is not a list is broken.
            if token and not isinstance(loaded.get("findings"), list):
                errors.append(f"FINDING_ARTIFACT_INVALID: {artifact_name}")
                continue
            finding = loaded
            break
        else:
            path, error = f"{FINDING_ARTIFACT_ROOT}/{keys[0]}", "; ".join(errors)
            if "finding_artifact" in version:
                # Another worker's verified finding keeps its own path; this read's error is kept apart.
                version.setdefault("finding_artifact_errors", {})[path] = error
            else:
                version["finding_artifact_path"] = path
                version["finding_artifact_error"] = error
            return
        if "finding_artifact_error" in version:
            # An earlier worker's failed read moves apart, so path, payload and error never mix workers.
            version.setdefault("finding_artifact_errors", {})[version.get("finding_artifact_path")] = (
                version.pop("finding_artifact_error"))
        artifact_path = f"{FINDING_ARTIFACT_ROOT}/{artifact_name}"
        version["finding_artifact_path"] = artifact_path
        version["finding_artifact"] = finding
        for worker in reversed(self.state.get("workers", [])):
            if worker.get("run_id") == run_id:
                worker["finding_artifact_path"] = artifact_path
                worker["finding_artifact"] = finding
                break

    def _observe_parent_exit(self, *, timeout: float | None = None) -> int | None:
        return self._worker_runner.observe_parent_exit(timeout=timeout)

    @staticmethod
    def _sender_runner_row(base: Mapping[str, Any], result: Mapping[str, Any], run_id: str) -> dict[str, Any]:
        return sender_runner_row(base, result, run_id)

    def _candidate_deadline(self) -> float:
        if self._deadline is None:
            now = self.clock()
            self._budget_started_at = now
            self._hard_deadline = now + self.hard_seconds if self.hard_seconds is not None else None
            self._deadline = now + self.max_seconds
            if self.campaign_deadline is not None:
                self._deadline = min(self._deadline, self.campaign_deadline)
        return self._deadline

    def _active_config_has_fuzz_fields(self) -> bool:
        version = self._version(self._active_version)
        if version is None:
            return True
        config = json.loads(filesystem_path(version["config_path"]).read_text(encoding="utf-8-sig"))
        return any(config.get(section, {}).get("fuzz")
                   for section in ("query_params", "body_params", "headers", "cookies"))

    def _finish_empty_fuzz_candidate(self) -> bool:
        if self.state["terminal_status"] is not None or self._active_config_has_fuzz_fields():
            return False
        if self.state.get("pending_probe_queue") or self.state.get("pending_runtime_candidates"):
            return False
        version = self._version(self._active_version)
        # A matching pause ACK guarantees there is no request in flight.
        if not self._pause_parent(version, self._candidate_deadline()):
            return False
        try:
            if int(version.get("pause_ack", {}).get("round_id", 0)) < 1:
                return False  # The worker has not finished its initial request batch yet.
            for evidence in self.read_new_runtime_evidence(deadline=self._candidate_deadline()):
                self.advance_online_version(evidence, deadline=self._candidate_deadline())
            self._drain_pending_probes()
            if (self.state["terminal_status"] is not None or self._active_version != version["version"]
                    or not self._active_container or self._active_config_has_fuzz_fields()
                    or self.state.get("pending_probe_queue") or self.state.get("pending_runtime_candidates")):
                return False
            if any(attempt.get("status") != "accepted" and not (
                    attempt.get("status") == "failed" and attempt.get("reason") == "PROBE_NO_CORRELATED_READ")
                   for attempt in self.state.get("probe_attempts", [])):
                return False
            if any(event.get("kind") == "PARAMETER_DISCOVERY" and event.get("status") == "REJECTED"
                   and event.get("version") == version["version"] for event in self.state["events"]):
                return False
            scan = self.state.get("evidence_scan", {})
            if (not scan.get("last_attempt_complete") or scan.get("version") != version["version"]
                    or scan.get("worker_run_id") != version["worker_run_id"]
                    or not scan.get("paired_count")
                    or any(scan.get(key, 0) for key in
                           ("missing_zend", "invalid_payloads", "temp_files", "uncorrelated_pairs"))):
                return False
            self._stop_active_worker("NO_FUZZABLE_INPUTS")
            if self._active_container or self.state["terminal_status"] is not None:
                return False
            self.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_FUZZABLE_INPUTS")
            self._write_state()
            return True
        finally:
            self._resume_parent()

    def _extend_progress_budget(self, kind: str, key: str) -> float:
        """Credit semantic progress once; retries cannot buy more time."""
        deadline = self._candidate_deadline()
        identity = (kind, key)
        now = self.clock()
        if kind == "pending_verification" or identity in self._progress_keys or now >= deadline:
            return deadline
        if self.campaign_deadline is not None and now >= self.campaign_deadline:
            return deadline
        if self.progress_callback is not None:
            campaign_deadline = self.progress_callback(kind, key)
            if campaign_deadline is None:
                return deadline
            self.campaign_deadline = campaign_deadline
        self._progress_keys.add(identity)
        reserve = 2 * self._sender_seconds if kind == "verified_parameter" else 0.0
        group = getattr(self, "_parallel_group", None)
        if group is not None:
            if kind == "verified_parameter":
                discovery = now + self.max_seconds + reserve
                if self._hard_deadline is not None:
                    discovery = min(self._hard_deadline, discovery)
                if self.campaign_deadline is not None:
                    discovery = min(discovery, self.campaign_deadline)
                group["discovery_deadline"] = discovery
            self._deadline = deadline
        else:
            self._deadline = max(deadline, now + self.max_seconds + reserve) if kind == "verified_parameter" else deadline
            if self._hard_deadline is not None:
                self._deadline = min(self._hard_deadline, self._deadline)
        if self.campaign_deadline is not None:
            self._deadline = min(self._deadline, self.campaign_deadline)
        self.max_versions = min(self.hard_versions, self.max_versions + 1)
        self.state["budget_progress"].append({"kind": kind, "key": key, "at": now,
            "previous_deadline": deadline, "deadline": self._deadline, "reserve_seconds": reserve})
        self.state.update(candidate_deadline=self._deadline, campaign_deadline=self.campaign_deadline,
                          max_versions=self.max_versions)
        return self._deadline

    def _mark_campaign_expired_if_needed(self) -> None:
        if self.campaign_deadline is not None and self.clock() >= self.campaign_deadline:
            self.state["campaign_status"] = "bounded"
            self.state["campaign_stop_reason"] = "CAMPAIGN_BUDGET_EXPIRED"

    def _gate_v0(self, version: dict[str, Any], config: Mapping[str, Any], *, deadline: float) -> bool:
        return self._gate_runner.gate_v0(version, config, deadline=deadline)

    def read_new_runtime_evidence(self, *, deadline: float | None = None) -> list[dict[str, Any]]:
        return self._evidence_runner.read_new_runtime_evidence(deadline=deadline)

    def _reject_runtime_batch(
        self, version: Mapping[str, Any], reason: str, *, detail: str = "",
    ) -> None:
        self._evidence_runner.reject_runtime_batch(version, reason, detail=detail)

    def _consume_gate_evidence(self, version: Mapping[str, Any], *, deadline: float) -> None:
        self._evidence_runner.consume_gate_evidence(version, deadline=deadline)

    def _discover_runtime_candidates(
        self, evidence: Mapping[str, Any], *, deadline: float | None = None,
    ) -> list[dict[str, Any]]:
        return self._evidence_runner.discover_runtime_candidates(evidence, deadline=deadline)

    def _merge_runtime_registry(self, callback: Mapping[str, Any]) -> None:
        if not merge_registry_callback(self.registry, callback):
            return
        if self.registry_path is not None:
            if self.registry_checkpoint_callback is not None:
                self.registry_checkpoint_callback(self.registry)
            else:
                _write_json(self.registry_path, self.registry)

    def advance_online_version(self, evidence: Mapping[str, Any], *, deadline: float | None = None) -> dict[str, Any] | None:
        """Run existing convergence/export logic and prepare one child version."""

        parent = self._version(self._active_version)
        if parent is None:
            return None
        if deadline is not None and self.clock() >= deadline:
            return None
        raw_report = self._reports.get(str(parent["version"]))
        if raw_report is None:
            raise OnlineLinkedError("active worker has no seed report")
        request_name = str(evidence.get("request_name") or "")
        zend_name = str(evidence.get("zend_name") or "")
        if not request_name or not zend_name:
            raise OnlineLinkedError("runtime evidence pair is incomplete")
        observation_dir = self.run_dir / "versions" / str(parent["version"]) / "observation"
        request_dir = observation_dir / "request"
        zend_dir = observation_dir / "zend"
        observation_paths = (request_dir / request_name, zend_dir / zend_name)
        self._copy_json(observation_paths[0], evidence.get("request"))
        self._copy_json(observation_paths[1], evidence.get("zend"))
        seed = parent.get("seed_item") if isinstance(parent.get("seed_item"), Mapping) else {}
        seed_variant_id = str((seed.get("seed") or {}).get("seed_variant_id") or "") if isinstance(seed.get("seed"), Mapping) else ""
        evidence_run_id = str(evidence.get("worker_run_id") or "")
        observed_run_id = evidence_run_id if self._parallel.owns_run_id(evidence_run_id) else str(parent["worker_run_id"])
        summary = {
            "legacy_run_id": observed_run_id,
            "runs": [{
                "config_slug": Path(parent["config_path"]).relative_to(self.config_root).with_suffix("").as_posix(),
                "hook_name": parent["hook_name"],
                "callback_id": parent["callback_id"],
                "seed_variant_id": seed_variant_id,
                "callback_reached": True,
                "matched_artifact": request_name,
                "resolved_method": parent["resolved_method"],
                "process_status": "fuzzing",
            }],
        }
        try:
            result = self.converge_fn(
                raw_report=raw_report,
                pass_run_summary=summary,
                pass_artifacts_dir=request_dir,
                zend_events_dir=zend_dir,
                registry=self.registry,
                plugin_slug=self.plugin_slug,
                legacy_run_id=observed_run_id,
                known_state={"known_parameters": [
                    *parent.get("known_parameters", []), *parent.get("duplicate_parameters", []),
                ]},
                candidate_key=self._target_key,
                runtime_cookie_probes=self.runtime_cookie_probes,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._record_event({
                "kind": "PARAMETER_DISCOVERY",
                "status": "REJECTED",
                "reason": "CORRELATION_OR_PROVENANCE_INCOMPLETE",
                "version": parent["version"],
                "request_id": evidence.get("request_id"),
                "detail": str(exc),
            })
            return None
        finally:
            # Convergence reads this pair once; export and resume use state.json, so no copy is kept.
            for path in observation_paths:
                filesystem_path(path).unlink(missing_ok=True)
        if deadline is not None and self.clock() >= deadline:
            self._record_event({
                "kind": "PARAMETER_DISCOVERY",
                "status": "REJECTED",
                "reason": "BUDGET_EXPIRED",
                "version": parent["version"],
                "request_id": evidence.get("request_id"),
            })
            return None
        return self._handle_convergence_result(
            parent=parent,
            evidence=evidence,
            raw_report=raw_report,
            result=result,
            seed=seed,
            deadline=deadline,
        )

    def _handle_convergence_result(
        self,
        *,
        parent: dict[str, Any],
        evidence: Mapping[str, Any],
        raw_report: Mapping[str, Any],
        result: Mapping[str, Any],
        seed: Mapping[str, Any],
        deadline: float | None,
    ) -> dict[str, Any] | None:
        """Admit accepted evidence, or service one pending runtime probe."""
        if result.get("_pending_group_dispatch") is not True:
            self._evidence_runner.reconcile_pending_runtime_candidates(parent, evidence, result)
        branch_failure = result.get("status") == "REPLAY_FAILED" or bool(result.get("missing_parameters"))
        if branch_failure and not result.get("runtime_block_reason") and _is_ajax(parent):
            result = ajax_branch_continuation(result, parent)
            branch_failure = False
        if branch_failure or result.get("runtime_block_reason"):
            self._record_event({
                "kind": "RUNTIME_OBSERVATION", "status": "REJECTED",
                "reason": result.get("runtime_block_reason") or result.get("status") or "MISSING_PARAMETERS",
                "missing_parameters": result.get("missing_parameters", []),
                "version": parent["version"], "request_id": evidence.get("request_id"),
            })
            # A missing field proves that this request is a different branch;
            # it must not erase a candidate observed in the current request.
            # Runtime-blocked/auth-invalid evidence remains fail-closed.
            if result.get("runtime_block_reason"):
                return None
            branch_parameters = [
                dict(parameter) for parameter in (result.get("observed_parameters") or [])
                if isinstance(parameter, Mapping) and parameter.get("fuzzable") is True
            ]
            if not branch_parameters:
                branch_parameters = [
                    dict(parameter) for parameter in (result.get("new_parameters") or [])
                    if isinstance(parameter, Mapping) and parameter.get("fuzzable") is True
                ]
            pending_probes = result.get("pending_probes")
            if not branch_parameters and not isinstance(pending_probes, list):
                return None
            result = dict(result)
            result["_coherent_only"] = True
            result["new_parameters"] = branch_parameters
            result["known_parameters"] = branch_parameters
            result["status"] = "CONTINUE"
            result["missing_parameters"] = []

        pending_probes = result.get("pending_probes")
        if isinstance(pending_probes, list) and pending_probes:
            return self._run_pending_probe(
                parent=parent,
                evidence=evidence,
                raw_report=raw_report,
                convergence=result,
                probe=pending_probes[0],
                seed=seed,
                deadline=deadline,
            )

        new_parameters = result.get("new_parameters")
        if not isinstance(new_parameters, list) or not new_parameters:
            status = str(result.get("runtime_candidate_status") or "no_raw_candidate")
            reason = {
                "no_raw_candidate": "NO_RAW_ZEND_CANDIDATE",
                "all_rejected": "ALL_ZEND_CANDIDATES_REJECTED",
            }.get(status, "NO_NEW_ZEND_PARAMETER")
            self._record_event({
                "kind": "RUNTIME_OBSERVATION",
                "status": "IGNORED",
                "reason": reason,
                "runtime_candidate_count": result.get("runtime_candidate_count", 0),
                "version": parent["version"],
                "request_id": evidence.get("request_id"),
            })
            return None
        new_parameters = [
            self._inherit_callback_identity(parameter, parent)
            if isinstance(parameter, Mapping) else parameter
            for parameter in new_parameters
        ]
        admission_parent = parent
        transition_report = result.get("method_transition_report")
        if isinstance(transition_report, Mapping):
            raw_report = transition_report
            transition_seed = raw_report["suggested_seeds"][0]["seed"]
            admission_parent = {**parent, "resolved_method": transition_seed["resolved_method"]}
        evidence_by_parameter = result.get("parameter_evidence")
        for parameter in new_parameters:
            parameter_evidence = evidence
            if isinstance(evidence_by_parameter, Mapping):
                candidate_evidence = evidence_by_parameter.get(_parameter_key(parameter))
                if isinstance(candidate_evidence, Mapping):
                    parameter_evidence = candidate_evidence
            try:
                helper_depth = int(parameter.get("helper_depth")) if isinstance(parameter, Mapping) else 0
            except (TypeError, ValueError):
                helper_depth = 0
            admitted = (
                self._probe_admission_complete(parameter, parameter_evidence, admission_parent)
                if helper_depth != 0
                else self._admission_complete(parameter, parameter_evidence, admission_parent)
            )
            if not admitted:
                self._record_event({
                    "kind": "PARAMETER_DISCOVERY",
                    "status": "REJECTED",
                    "reason": "CORRELATION_OR_PROVENANCE_INCOMPLETE",
                    "version": parent["version"],
                    "request_id": parameter_evidence.get("request_id"),
                    "parameter": dict(parameter) if isinstance(parameter, Mapping) else {},
                })
                return None
        for parameter in new_parameters:
            key = json.dumps([parent.get("callback_id"), _parameter_key(parameter)])
            renewed = self._extend_progress_budget("verified_parameter", key)
            if deadline is not None:
                deadline = max(deadline, renewed)
        if 1 + len(self.state["attempts"]) >= self.max_versions:
            self._retain_pending_runtime_candidates([
                {"parameters": new_parameters, "evidence": evidence}
            ], parent)
            reason = "HARD_VERSION_CAP" if self.max_versions >= self.hard_versions else "VERSION_BUDGET_EXPIRED"
            if self._replay_discovery_active:
                # The verified child still starts; its own run reaches the cap later.
                self._record_event({
                    "kind": "REPLAY_GUARD_DISCOVERY", "status": "DEFERRED", "reason": reason,
                    "version": parent["version"], "request_id": evidence.get("request_id"),
                    "parameters": [_safe_parameter_identity(p) for p in new_parameters if isinstance(p, Mapping)],
                })
            else:
                self.state.update(terminal_status="PARTIAL", terminal_reason=reason)
            self._write_state()
            return None
        discovery = {
            "kind": "PARAMETER_DISCOVERY",
            "status": "ACCEPTED",
            "reason": "ZEND_RUNTIME_PARAMETER",
            "version": parent["version"],
            "worker_run_id": parent["worker_run_id"],
            "plugin_slug": self.plugin_slug,
            "callback_id": parent["callback_id"],
            "resolved_method": parent["resolved_method"],
            "request_id": result.get("request_id") or evidence.get("request_id"),
            "evidence_run_id": str(evidence.get("worker_run_id") or evidence.get("run_id") or parent["worker_run_id"]),
            "parameters": [dict(parameter) for parameter in new_parameters],
        }
        if result.get("unobserved_known_parameters"):
            discovery["unobserved_known_parameters"] = [
                _safe_parameter_identity(parameter) for parameter in result["unobserved_known_parameters"]
                if isinstance(parameter, Mapping)
            ]
        proposed_parameters = [
            self._inherit_callback_identity(parameter, parent)
            if isinstance(parameter, Mapping) else parameter
            for parameter in (result.get("known_parameters") or [])
        ]
        carried = self._failed_batch_parameters(admission_parent, proposed_parameters) if _is_ajax(parent) else []
        if carried:
            proposed_parameters = [*carried, *proposed_parameters]
            discovery["carried_parameters"] = [_safe_parameter_identity(parameter) for parameter in carried]
        discovery = self._record_event(discovery)
        # A descendant verified inside this handoff runs under the outer pause.
        owns_pause = self._pause is None
        defer_reason = ""
        # Reserve one baseline send and one sender-sized handoff allowance.
        if deadline is not None and deadline - self.clock() < 2 * self._sender_seconds:
            defer_reason = "INSUFFICIENT_VERIFICATION_BUDGET"
        elif owns_pause and not self._pause_parent(parent, deadline, request_id=str(discovery.get("request_id") or "")):
            defer_reason = (
                self.state["terminal_reason"]
                if self.state["terminal_reason"] in {"PARALLEL_NODE_STOP_FAILED", "VULN_FOUND"}
                else "PARENT_PAUSE_NOT_ACKNOWLEDGED"
            )
        elif deadline is not None and deadline - self.clock() < 2 * self._sender_seconds:
            # The ACK wait spent the reserve: resume the parent and keep the batch.
            defer_reason = "INSUFFICIENT_VERIFICATION_BUDGET"
            if owns_pause:
                self._resume_parent()
        if defer_reason:
            self._retain_pending_runtime_candidates([
                {"parameters": [parameter], "evidence": (
                    evidence_by_parameter.get(_parameter_key(parameter), evidence)
                    if isinstance(evidence_by_parameter, Mapping) else evidence
                )} for parameter in new_parameters
            ], parent)
            self._record_event({**discovery, "event_id": "", "status": "DEFERRED", "reason": defer_reason})
            return None
        replay_started, child, active_before = self.clock(), None, self._active_version
        try:
            child = self._build_and_hand_off_child(
                parent=parent, evidence=evidence, raw_report=raw_report, result=result, seed=seed,
                deadline=deadline, discovery=discovery, new_parameters=new_parameters,
                proposed_parameters=proposed_parameters, evidence_by_parameter=evidence_by_parameter,
                transition_report=transition_report,
            )
        finally:
            if owns_pause:
                self._resume_parent()
        if owns_pause:  # a nested replay is part of the outer handoff's row
            # Useful only when a new version took over the worker; a child that never got built
            # leaves its reason on the last recorded event.
            passed = self._active_version != active_before
            reason = (child.get("terminal_reason") or child.get("status")) if isinstance(child, Mapping) else (
                (self.state["events"][-1] if self.state["events"] else {}).get("reason"))
            self._timeline(f"replay handoff from {parent['version']}", replay_started,
                           "useful" if passed else "no_result", "" if passed else reason,
                           f"-> {self._active_version}, +{len(new_parameters)} param(s)" if passed
                           else f"+{len(new_parameters)} param(s)")
        return child

    def _build_and_hand_off_child(
        self,
        *,
        parent: dict[str, Any],
        evidence: Mapping[str, Any],
        raw_report: Mapping[str, Any],
        result: Mapping[str, Any],
        seed: Mapping[str, Any],
        deadline: float | None,
        discovery: Mapping[str, Any],
        new_parameters: list[Any],
        proposed_parameters: list[Any],
        evidence_by_parameter: Any,
        transition_report: Any,
    ) -> dict[str, Any] | None:
        """Materialize, export and replay one child while the parent is paused."""
        materialize_candidate_key = str(result.get("candidate_key") or self._target_key).split("::", 1)[0]
        try:
            materialized = self.materialize_fn(
                raw_report,
                plugin_slug=self.plugin_slug,
                candidate_key=materialize_candidate_key,
                known_parameters=proposed_parameters,
                for_replay=False,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._record_event({**discovery, "event_id": "", "status": "REJECTED",
                                "reason": "CHILD_CONFIG_MATERIALIZATION_FAILED", "detail": str(exc)})
            self._probes.recover_parent_after_failure(parent, deadline)
            return None
        if deadline is not None and self.clock() >= deadline:
            self._record_event({
                "kind": "PARAMETER_DISCOVERY",
                "status": "REJECTED",
                "reason": "BUDGET_EXPIRED",
                "version": parent["version"],
                "request_id": evidence.get("request_id"),
            })
            return None
        next_version = f"v{1 + len(self.state['attempts'])}"
        attempt = {
            "version": next_version, "parent_version": parent["version"],
            "request_id": evidence.get("request_id"), "status": "exporting",
        }
        generated_dir = self.config_dir / "versions" / next_version / "exported"
        generated_summary_path = self.run_dir / "versions" / next_version / "generated_config_summary.json"
        failure_reason = "CHILD_CONFIG_EXPORT_FAILED"
        try:
            filesystem_path(generated_dir).mkdir(parents=True, exist_ok=True)
            filesystem_path(generated_summary_path.parent).mkdir(parents=True, exist_ok=True)
            generated = self.export_configs_fn(
                materialized, output_config_dir=generated_dir,
                summary_path=generated_summary_path, target_base="http://web",
                rest_route_fallback=True, compact_names=True,
            )
            rows = generated.get("generated") if isinstance(generated, Mapping) else None
            if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], Mapping):
                raise OnlineLinkedError("CHILD_CONFIG_EXPORT_FAILED")
            failure_reason = "CHILD_CONFIG_BUILD_FAILED"
            child_config = json.loads(filesystem_path(Path(rows[0]["config_path"])).read_text(encoding="utf-8-sig"))
            if parent.get("static_params"):
                # Before the request values, so a real request value still wins over the parent's default.
                parent_config = json.loads(filesystem_path(Path(parent["config_path"])).read_text(encoding="utf-8-sig"))
                restore_static_params(child_config, parent_config, parent["static_params"])
            base_evidence = result.get("base_evidence") if isinstance(result.get("base_evidence"), Mapping) else evidence
            self._restore_request_values(child_config, base_evidence, parent)
            if isinstance(evidence_by_parameter, Mapping):
                for parameter in new_parameters:
                    parameter_evidence = evidence_by_parameter.get(_parameter_key(parameter))
                    if isinstance(parameter_evidence, Mapping):
                        self._restore_request_values(
                            child_config, parameter_evidence, parent,
                            only_parameters={_parameter_key(parameter)},
                        )
            duplicate_parameters = proposed_parameters if result.get("_pending_group_dispatch") is True else None
            evidence_sources = [
                base_evidence, *(evidence_by_parameter.values() if isinstance(evidence_by_parameter, Mapping) else []),
            ]
            flipped_keys = flipped_guard_keys([parent, *evidence_sources])
            branches = branch_field_values(parent, evidence_sources)
            # A new branch value is progress: compare the request as it will be published, seeds included.
            request_view = copy.deepcopy(child_config)
            publish_branch_values(request_view, branches)
            new_flips = [key for key in flipped_keys if key not in flipped_guard_keys([parent])]
            # The request key hides fuzzable values, so a child that only changes the value flipping a
            # function guard looks like its parent: that flip is progress unless a matching version has it too.
            if not new_flips:
                duplicates = [self._published_config_with_same_request(request_view, duplicate_parameters)]
            else:
                # Every match is checked: the first one is usually an ancestor without the new keys.
                duplicates = [
                    version for version in self.state.get("versions", [])
                    if isinstance(version, Mapping) and published_config_with_same_request(
                        request_view, duplicate_parameters, versions=[version],
                    ) is not None
                ]
            if any(
                duplicate is not None and all(key in flipped_guard_keys([duplicate]) for key in new_flips)
                for duplicate in duplicates
            ):
                self._record_event({**discovery, "event_id": "", "status": "IGNORED",
                                    "reason": "NO_SEMANTIC_PROGRESS"})
                if any(duplicate is not None and (
                    duplicate["version"] == parent["version"]
                    or duplicate.get("parent_version") == parent["version"] and duplicate.get("status") == "guard_unverified"
                ) for duplicate in duplicates):
                    # The parent already sends these params (static ones, say), or the plugin rejected its child
                    # that did: reading them again must not pause its worker for the same child.
                    # Kept apart from known_parameters, which mean replay-verified.
                    known = {_parameter_key(p) for p in parent.get("known_parameters", [])}
                    parent["duplicate_parameters"] = list({
                        _parameter_key(p): p
                        for p in [*parent.get("duplicate_parameters", []), *proposed_parameters]
                        if _parameter_key(p) not in known
                    }.values())
                return None
            self.state["attempts"].append(attempt)
            config_generation_started_at = self.clock()
            replay_config = copy.deepcopy(child_config)
            # A value an accepted numeric retry needed to reach these reads stays in the published config.
            retry_fields = published_numeric_retry_fields(child_config, [parent, *evidence_sources])
            _replace_fuzzable_values_with_placeholder(
                child_config, frozenset((field["bucket"], field["name"]) for field in retry_fields),
            )
            publish_branch_values(child_config, branches)
            child_path = self._write_config(next_version, child_config)
            child = self._new_version(
                next_version, child_config, child_path, parent, discovery["event_id"],
                materialized["suggested_seeds"][0] if isinstance(transition_report, Mapping) else seed,
                config_generation_seconds=round(max(0.0, self.clock() - config_generation_started_at), 3),
            )
            child["known_parameters"] = proposed_parameters
            if parent.get("static_params"):
                child["static_params"] = copy.deepcopy(parent["static_params"])
            if retry_fields:
                child["numeric_retry_fields"] = retry_fields
            if flipped_keys:
                child["flipped_guard_keys"] = flipped_keys
            if branches:
                child["branch_values"] = branches
            child["discovery_payload_hash"] = _request_payload_hash(evidence.get("request"))
            # parameter_replay_v1 covers discovery while a worker fuzzes; descendants keep their batch's origin.
            child["evidence_origin"] = str(
                (parent.get("evidence_origin") if self._replay_discovery_active
                 else result.get("evidence_origin") or evidence.get("evidence_origin")) or "worker_poll"
            )
            if self._replay_discovery_active:
                child["discovery_origin"] = "replay_guard"
            self._reports[next_version] = copy.deepcopy(materialized)
            self.force_replay_only_fn(replay_config)
            replay_path = self._write_config(next_version, replay_config, replay=True)
            child["replay_config_path"] = str(replay_path)
            child["replay_config_hash"] = config_hash(replay_config)
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            return self._probes.reject_child_attempt(
                parent, attempt, discovery, failure_reason, deadline, detail=str(exc),
            )
        self._write_state()
        if deadline is not None and self.clock() >= deadline:
            child["status"] = "not_started_budget_expired"
            child["terminal_reason"] = "BUDGET_EXPIRED"
            attempt.update(status=child["status"], reason=child["terminal_reason"])
            self._write_state()
            return child
        self.handoff_to_next_worker(parent, child, materialized, replay_path, deadline=deadline)
        attempt.update(status=child["status"], reason=child["terminal_reason"])
        self._write_state()
        return child


    def _failed_batch_parameters(
        self, parent: Mapping[str, Any], proposed: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        return failed_batch_parameters(parent, proposed, versions=self.state.get("versions", []))

    def _retain_pending_runtime_candidates(
        self, groups: Sequence[Mapping[str, Any]], parent: Mapping[str, Any],
    ) -> None:
        self._evidence_runner.retain_pending_runtime_candidates(groups, parent)

    def _discard_pending_runtime_candidates(self, groups: Sequence[Mapping[str, Any]]) -> None:
        self._evidence_runner.discard_pending_runtime_candidates(groups)

    @staticmethod
    def _config_request_key(config: Mapping[str, Any]) -> str:
        return config_request_key(config)

    def _published_config_with_same_request(
        self, config: Mapping[str, Any], proposed_parameters: Sequence[Mapping[str, Any]] | None,
    ) -> dict[str, Any] | None:
        return published_config_with_same_request(config, proposed_parameters, versions=self.state.get("versions", []))


    def _baseline_identity_complete(
        self, request: Mapping[str, Any], zend: Mapping[str, Any], parent: Mapping[str, Any],
    ) -> bool:
        return baseline_identity_complete(request, zend, parent, plugin_slug=self.plugin_slug)

    def _parameter_replay_fields(
        self, parent: Mapping[str, Any], child: Mapping[str, Any], baseline: Mapping[str, Any] | None,
    ) -> list[dict[str, str]]:
        return parameter_replay_fields(parent, child, baseline, plugin_slug=self.plugin_slug, registry=self.registry)

    def _baseline_evidence(self, evidence: Mapping[str, Any], version: Mapping[str, Any]) -> dict[str, str]:
        return baseline_evidence(evidence, version, plugin_slug=self.plugin_slug)


    def _probe_context_key(
        self, parent: Mapping[str, Any], probe: Mapping[str, Any], evidence: Mapping[str, Any],
    ) -> str:
        return probe_context_key(parent, probe, evidence, plugin_slug=self.plugin_slug)

    def _run_pending_probe(
        self,
        *,
        parent: dict[str, Any],
        evidence: Mapping[str, Any],
        raw_report: Mapping[str, Any],
        convergence: Mapping[str, Any],
        probe: Mapping[str, Any],
        seed: Mapping[str, Any],
        deadline: float | None,
    ) -> dict[str, Any] | None:
        return self._probes.run_pending_probe(
            parent=parent, evidence=evidence, raw_report=raw_report, convergence=convergence,
            probe=probe, seed=seed, deadline=deadline,
        )

    def _run_pending_probe_once(
        self,
        *,
        parent: dict[str, Any],
        evidence: Mapping[str, Any],
        raw_report: Mapping[str, Any],
        convergence: Mapping[str, Any],
        probe: Mapping[str, Any],
        seed: Mapping[str, Any],
        deadline: float | None,
    ) -> dict[str, Any] | None:
        return self._probes.run_pending_probe_once(
            parent=parent, evidence=evidence, raw_report=raw_report, convergence=convergence,
            probe=probe, seed=seed, deadline=deadline,
        )

    def _restore_request_values(
        self, config: dict[str, Any], evidence: Mapping[str, Any], parent: Mapping[str, Any],
        *, only_parameters: set[tuple[str, str, str]] | None = None,
    ) -> None:
        restore_request_values(config, evidence, parent, only_parameters=only_parameters)

    def handoff_to_next_worker(
        self,
        parent: Mapping[str, Any],
        child: dict[str, Any],
        merged_report: Mapping[str, Any],
        replay_path: Path,
        *,
        deadline: float | None = None,
    ) -> bool:
        return self._worker_runner.handoff_to_next_worker(parent, child, merged_report, replay_path, deadline=deadline)

    def _discover_replay_guards(
        self, child: dict[str, Any], evidence: Mapping[str, Any], *, deadline: float | None,
        running_parent: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._gate_runner.discover_replay_guards(
            child, evidence, deadline=deadline, running_parent=running_parent,
        )

    def _select_v0(self) -> tuple[Mapping[str, Any], dict[str, Any], str] | None:
        return self._gate_runner.select_v0()

    def _new_version(
        self,
        name: str,
        config: Mapping[str, Any],
        config_path: Path,
        parent: Mapping[str, Any] | None,
        discovery_event: str | None,
        seed_item: Mapping[str, Any],
        *,
        config_generation_seconds: float | None = None,
    ) -> dict[str, Any]:
        record = new_version_record(
            name, config, config_path, parent, discovery_event, seed_item,
            plugin_slug=self.plugin_slug, config_generation_seconds=config_generation_seconds,
        )
        self.state["versions"].append(record)
        self._write_state()
        return record

    def _start_worker(
        self, version: dict[str, Any], *, deadline: float | None = None,
        priority_seed: Mapping[str, Any] | None = None,
    ) -> bool:
        started = self._worker_runner.start_worker(version, deadline=deadline, priority_seed=priority_seed)
        if started:
            if not hasattr(self, "_timeline_worker_starts"):
                self._timeline_worker_starts = []
            self._timeline_worker_starts.append((str(version["version"]), self._worker_started_at[str(version["version"])],
                                                 str(version["worker_run_id"])))
        return started

    def _parent_check_timeout(self, deadline: float) -> float:
        # docker inspect needs ~0.2s; bounding it by the window's last fraction of a second made the
        # final check time out and abort a healthy candidate. A short overrun past the window is fine.
        return min(30.0, max(_PARENT_CHECK_MIN_SECONDS, deadline - self.clock()))

    def _worker_exit_code(self, timeout: float | None = None) -> int | None:
        return worker_exit_code(self._active_container, timeout=timeout, run_command=self.run_command)

    def _priority_seed(
        self, parent: Mapping[str, Any], child: Mapping[str, Any], replay_result: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        return self._worker_runner.priority_seed(parent, child, replay_result)

    def _pause_parent(self, parent: Mapping[str, Any], deadline: float | None, *, request_id: str = "") -> bool:
        return self._worker_runner.pause_parent(parent, deadline, request_id=request_id)

    def _resume_parent(self) -> bool:
        return self._worker_runner.resume_parent()

    def _stop_active_worker(self, reason: str) -> None:
        self._parallel.stop_nodes(reason)
        return self._worker_runner.stop_active_worker(reason)

    def _stop_worker(self, version: Mapping[str, Any], reason: str) -> bool:
        return self._worker_runner.stop_worker(version, reason)

    def _save_replay_artifacts(
        self, row: Mapping[str, Any], request_dir: Path, zend_dir: Path,
        *, strict_correlation: bool | None = None,
    ) -> None:
        save_replay_artifacts(
            row, request_dir, zend_dir, strict_correlation=strict_correlation,
            load_request=lambda name: self.load_artifact(name),
            load_zend=lambda name: self.load_zend_artifact(name),
            list_zend=lambda: self.list_zend_artifacts(),
            write_json=self._copy_json,
        )

    def _write_config(self, version: str, config: Mapping[str, Any], *, replay: bool = False) -> Path:
        filename = f"{version}-replay.json" if replay else f"{version}-config.json"
        relative = Path("versions") / version / ("replay" if replay else "") / filename
        config_path = self.config_dir / relative
        _write_exclusive_json(config_path, config)
        mirror_path = self.run_dir / relative
        _write_exclusive_json(mirror_path, config)
        return config_path

    def _copy_json(self, path: Path, value: Any) -> None:
        if value is None:
            return
        _write_exclusive_json(path, value)

    def _record_event(self, event: Mapping[str, Any], *, checkpoint: bool = True) -> dict[str, Any]:
        item = dict(event)
        if not item.get("event_id"):
            encoded = json.dumps(item, sort_keys=True, default=str, separators=(",", ":"))
            item["event_id"] = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:20]
        if any(existing.get("event_id") == item["event_id"] for existing in self.state["events"]):
            return item
        self.state["events"].append(item)
        filesystem_path(self.events_path.parent).mkdir(parents=True, exist_ok=True)
        with filesystem_path(self.events_path).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        if item.get("kind") == "PARAMETER_PROBE" and isinstance(item.get("timing"), Mapping):
            # Only finished probes carry timing; start and skip events are not trials.
            parameter = item.get("parameter")
            name = parameter.get("name") if isinstance(parameter, Mapping) else parameter
            useful = item.get("status") == "ACCEPTED"
            self._timeline(f"probe {name or '?'}", self.clock() - float(item["timing"].get("total") or 0.0),
                           "useful" if useful else "no_result", "" if useful else item.get("reason"))
        if checkpoint:
            self._write_state()
        return item

    def _write_state(self) -> None:
        if self.state.get("terminal_status") == "BOUNDED_ONLINE_COMPLETE":
            if self._hard_deadline is not None and self.clock() >= self._hard_deadline and not self._ran_parallel():
                self.state.update(terminal_status="PARTIAL", terminal_reason="HARD_CANDIDATE_TIME_CAP")
            elif self.state.get("pending_runtime_candidates") or self.state.get("pending_probe_queue"):
                self.state["terminal_status"] = "PARTIAL"
                if self.state.get("terminal_reason") != "NO_NEW_PROGRESS":
                    self.state["terminal_reason"] = "PENDING_RUNTIME_VERIFICATION"
        if self._budget_started_at is not None:
            now = self.clock()
            deadline = self._deadline
            parallel = getattr(self, "_parallel_group", None)
            if parallel is not None and parallel["deadline"] is None:
                # Preserve the unspent parallel window during startup for resume.
                deadline = now + self.parallel_seconds
                if self.campaign_deadline is not None:
                    deadline = min(deadline, self.campaign_deadline)
            self.state["budget"] = {
                "elapsed_seconds": self._elapsed_seconds + max(0.0, now - self._budget_started_at),
                "remaining_seconds": max(0.0, deadline - now),
                "hard_remaining_seconds": max(0.0, self._hard_deadline - now) if self._hard_deadline is not None else None,
                "progress_keys": sorted(self._progress_keys),
                "saved_at": time.time(),
            }
        self.state["checkpoint"] = {
            "context_key_version": _CANDIDATE_CONTEXT_KEY_VERSION,
            "candidate_context_key": self.state.get("candidate_context_key"),
            "reports": self._reports, "raw_report": self._raw_report,
            "targets": self._targets, "target_key": self._target_key,
            "active_version": self._active_version, "sender_seconds": self._sender_seconds,
            "input_hash": hashlib.sha256(self.suggested_seeds.read_bytes()).hexdigest(),
        }
        _write_json(self.state_path, self.state)

    def _settled_parallel_checkpoint(self) -> dict[str, Any] | None:
        """The batch may stop after this candidate recorded its verdict; accept it once cleanup is confirmed."""
        saved = json.loads(self.state_path.read_text(encoding="utf-8-sig"))
        if (saved.get("terminal_status") in {None, "PARTIAL"} or checkpoint_parallel_cleanup_pending(saved)
                or not any("parallel" in row for row in saved.get("versions", []))):
            return None
        validate_resume_checkpoint({**saved, "terminal_status": "PARTIAL"}, expected=self.state)
        self._check_checkpoint_integrity(saved)
        return saved

    def _remove_leftover_workers(self) -> bool:
        """Confirm removal of every worker the recorded verdict left running or failed to stop."""
        leftovers = [worker for worker in self.state.get("workers", [])
                     if worker.get("status") in {"started", "stop_failed"}]
        removed = True
        for worker in leftovers:
            stopped, error = remove_container(
                worker["container_name"], clock=self.clock, sleeper=self.sleeper, run_command=self.run_command,
            )
            if stopped:
                worker["status"] = "stopped"
                worker.pop("stop_error", None)
            else:
                worker["stop_error"] = error
                removed = False
        if leftovers:
            # _write_state would rebuild the checkpoint from attributes this path never loaded.
            _write_json(self.state_path, self.state)
        return removed

    def _check_checkpoint_integrity(self, saved: Mapping[str, Any]) -> None:
        checkpoint = saved.get("checkpoint", {})
        if checkpoint.get("input_hash") != hashlib.sha256(self.suggested_seeds.read_bytes()).hexdigest():
            raise ValueError("resume candidate input changed")
        for row in saved["versions"]:
            if self.config_hash(Path(row["config_path"])) != row["config_hash"]:
                raise ValueError("resume config hash changed")
            if row.get("replay_config_hash") and self.config_hash(Path(row["replay_config_path"])) != row["replay_config_hash"]:
                raise ValueError("resume replay config hash changed")
        candidate_context_key = saved.get("candidate_context_key")
        if (not isinstance(candidate_context_key, str)
                or checkpoint.get("candidate_context_key") != candidate_context_key):
            raise ValueError("resume candidate request context changed")

    def _load_checkpoint(self) -> tuple[dict[str, Any], dict[str, Any]]:
        saved = json.loads(self.state_path.read_text(encoding="utf-8-sig"))
        # A stop failure can reach disk before the final candidate verdict.
        final_pending = (saved.get("terminal_status") not in {None, "PARTIAL"}
                         and checkpoint_parallel_cleanup_pending(saved))
        # Checkpoints written before verdict_before_cleanup existed keep the finding only on the version.
        active = (saved.get("checkpoint") or {}).get("active_version")
        if ((final_pending or saved.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING")
                and "verdict_before_cleanup" not in saved and _found_vulnerability(saved, active)):
            saved = {**saved, "verdict_before_cleanup": dict(_VULN_VERDICT)}
        if final_pending:
            saved = {**saved, "terminal_status": "PARTIAL", "terminal_reason": "PARALLEL_CLEANUP_PENDING"}
        validate_resume_checkpoint(saved, expected=self.state)
        checkpoint = saved.get("checkpoint", {})
        self._check_checkpoint_integrity(saved)
        budget = saved["budget"]
        version = next(row for row in saved["versions"] if row["version"] == checkpoint["active_version"])
        config_path = version.get("replay_config_path") or version["config_path"]
        config = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
        self.state = saved
        self.state.setdefault("resume_history", []).append({
            "terminal_status": saved.get("terminal_status"), "terminal_reason": saved.get("terminal_reason"),
            "budget": copy.deepcopy(budget),
        })
        self.state.update(terminal_status=None, terminal_reason=None,
                          resume_count=int(saved.get("resume_count", 0)) + 1)
        self._reports = checkpoint["reports"]
        self._raw_report = checkpoint["raw_report"]
        self._targets = checkpoint["targets"]
        self._target_key = checkpoint["target_key"]
        self._active_version = version["version"]
        self._active_container = ""
        self._sender_seconds = checkpoint["sender_seconds"]
        offline_seconds = max(0.0, time.time() - budget["saved_at"])
        self._elapsed_seconds = budget["elapsed_seconds"] + offline_seconds
        self._budget_started_at = self.clock()
        self._hard_deadline = None
        if self.hard_seconds is not None:
            self._hard_deadline = self._budget_started_at + min(
                max(0.0, budget["hard_remaining_seconds"] - offline_seconds),
                max(0.0, self.hard_seconds - self._elapsed_seconds))
        self._deadline = self._budget_started_at + max(0.0, budget["remaining_seconds"] - offline_seconds)
        if self._hard_deadline is not None:
            self._deadline = min(self._deadline, self._hard_deadline)
        if self.campaign_deadline is not None:
            self._deadline = min(self._deadline, self.campaign_deadline)
        self._progress_keys = {tuple(key) for key in budget["progress_keys"]}
        self.max_versions = saved["max_versions"]
        reason = "RESUME_REVALIDATION"
        ran_parallel = any("parallel" in row for row in saved["versions"])
        stopped = self._parallel.remove_leftover_nodes(version, reason)
        if self.state.get("terminal_status") == "VULN_FOUND":
            # The verdict was reset above, so only this cleanup can have read the finding: keep it
            # through the cleanup gate exactly like a finding recorded before the interruption.
            self.state["verdict_before_cleanup"] = dict(_VULN_VERDICT)
        # The checkpoint may still name v0 when an interruption hit right after v1 started: check every worker.
        for worker in reversed(saved["workers"]):
            status = worker.get("status")
            if status == "started" or (ran_parallel and status == "stop_failed"):
                self._active_container = worker["container_name"]
                if not self._stop_worker(self._version(str(worker.get("version"))) or version, reason):
                    if not ran_parallel:
                        raise ValueError("resume previous worker could not be stopped")
                    stopped = False
        if not stopped:
            self.state.update(terminal_status="PARTIAL", terminal_reason="PARALLEL_CLEANUP_PENDING")
            return version, config
        self.resume_cleanup_confirmed = True
        version["previous_worker_run_id"] = version.get("worker_run_id")
        version["worker_run_id"] = f"{self.legacy_run_id}-{version['version']}-resume-{self.state['resume_count']}"
        version.setdefault("readiness_history", []).append(copy.deepcopy(version.get("readiness")))
        return version, config

    def _version(self, name: str) -> dict[str, Any] | None:
        return next((item for item in self.state["versions"] if item.get("version") == name), None)

    def config_hash(self, path: Path) -> str:
        return config_hash(json.loads(filesystem_path(Path(path)).read_text(encoding="utf-8")))

    def _admission_complete(self, parameter: Any, evidence: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
        return admission_complete(parameter, evidence, parent, plugin_slug=self.plugin_slug, registry=self.registry)

    def _inherit_callback_identity(
        self, parameter: Mapping[str, Any], parent: Mapping[str, Any],
    ) -> dict[str, Any]:
        return inherit_callback_identity(parameter, parent, plugin_slug=self.plugin_slug, registry=self.registry)

    def _probe_admission_complete(
        self, parameter: Mapping[str, Any], evidence: Mapping[str, Any], parent: Mapping[str, Any],
    ) -> bool:
        return probe_admission_complete(
            parameter, evidence, parent, plugin_slug=self.plugin_slug, registry=self.registry,
            runtime_cookie_probes=self.runtime_cookie_probes, ajax=_is_ajax(parent),
        )


if __name__ == "__main__":
    from online_linked.coordination.campaign import main

    raise SystemExit(main())
