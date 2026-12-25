"""Reach evidence of the Phase 1 experiment: which input a handler first read, and in which phase."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from filesystem_paths import filesystem_path
from hook_energy.seed_generation.online_common import _write_json
from online_linked.coordination.candidate_identity import _canonical_callback_name
from online_linked.static_params import (
    _LOCATION_REACH,
    _LOCATION_SECTION,
    NOT_IN_STATIC_OUTPUT_NOTE,
    _attributed_to,
    _config_names,
    _param_origin,
    _read_json,
)
from online_linked.static_primary import endpoint_key, in_static_scope
from zend_discovery.engine import access_operation

READ_OPERATIONS = frozenset({"read", "isset", "empty", "null_coalesce"})
REACH_SOURCES = frozenset({"GET", "POST", "REQUEST", "COOKIE"})


def reached_inputs(zend_payload: Mapping, handler: str) -> dict[tuple[str, str], int | None]:
    """(SOURCE, root name) -> first line of each read, isset(), empty() or ?? the handler made.

    Comparison events are operands of a guard, not reads, so they never count.
    """
    callback = _canonical_callback_name(handler)
    reached: dict[tuple[str, str], int | None] = {}
    for event in zend_payload.get("events") or []:
        if not isinstance(event, Mapping) or access_operation(event) not in READ_OPERATIONS:
            continue
        source = str(event.get("source") or "").upper()
        path = event.get("path")
        if source not in REACH_SOURCES or not isinstance(path, list) or not path:
            continue
        if not _attributed_to(event, callback):
            continue
        line = event.get("line")
        reached.setdefault((source, str(path[0])), line if type(line) is int else None)
    return reached


def handler_executed(zend_payload: Mapping, handler: str) -> bool:
    """True when any event or comparison of the trace is attributed to the handler."""
    callback = _canonical_callback_name(handler)
    return any(_attributed_to(event, callback)
               for key in ("events", "comparison_events")
               for event in zend_payload.get(key) or [])


def _earlier(timestamp: str, current: Mapping[str, Any]) -> bool:
    # A trace with no time never displaces one that has a time; equal times keep the first record.
    known = str(current.get("timestamp") or "")
    return bool(timestamp) and (not known or timestamp < known)


def record_reach(reach: dict, zend_payload: Mapping, handler: str, *, phase: str, version: str,
                 request_id: str, trace_file: str, timestamp: str = "") -> list[tuple[str, str]]:
    """Fold one trace into reach = {"executed": bool, "params": {"SOURCE:name": first_reached}}.

    ``timestamp`` is "YYYY-MM-DD HH:MM:SS" (sortable as text). The earliest trace of a
    param wins whatever order the traces are recorded in. Returns the keys this trace
    set: new ones, and ones whose earlier record it replaced.
    """
    reach.setdefault("executed", False)
    params = reach.setdefault("params", {})
    if handler_executed(zend_payload, handler):
        reach["executed"] = True
    changed: list[tuple[str, str]] = []
    for (source, name), line in reached_inputs(zend_payload, handler).items():
        key = f"{source}:{name}"
        if key in params and not _earlier(timestamp, params[key]):
            continue
        params[key] = {"phase": phase, "version": version, "request_id": request_id,
                       "trace_file": trace_file, "line": line, "timestamp": timestamp}
        changed.append((source, name))
    return changed


def phase_of_trace(relative_path: str) -> str:
    """Phase of a Zend trace saved under a candidate's run directory, "" when unknown.

    Where the coordinator saves traces (path relative to run_dir):

    ===============================================  ==============  ===========================
    path                                             phase           written by
    ===============================================  ==============  ===========================
    versions/<v>/replay/zend/<file>                  replay          handoff replay (worker_runner),
                                                                     guard replay (gate_runner)
    versions/<v>/probe/zend/<file>                   replay          v0 gate replay (gate_runner)
    versions/<v>/<gate>-probe/zend/<file>            replay          gate reactivation replay
    versions/<v>/probe/<probe_id>/zend/<file>        probe           probe replay (probe_config.probe_paths)
    versions/<v>/contribution/<n>/zend/<file>        contribution    contribution_check (Task 10)
    versions/<v>/observation/zend/<file>             fuzz            worker observation (deleted after read)
    ===============================================  ==============  ===========================
    """
    parts = PurePosixPath(str(relative_path).replace("\\", "/")).parts
    if len(parts) < 5 or parts[0] != "versions" or parts[-2] != "zend":
        return ""
    middle = parts[2:-2]
    if middle == ("replay",) or middle == ("probe",) or (len(middle) == 1 and middle[0].endswith("-probe")):
        return "replay"
    if len(middle) == 2 and middle[0] == "probe":
        return "probe"
    if len(middle) == 2 and middle[0] == "contribution":
        return "contribution"
    if middle == ("observation",):
        return "fuzz"
    return ""


CONTRIBUTION_LIMIT = 20


def classify_contribution(first: bool, baseline: bool, second: bool) -> str:
    """Verdict of a fuzz-baseline-fuzz replay triple (spec section 7)."""
    if not first and not second:
        return "not_reproduced"
    if baseline:
        return "reproduced_baseline_also"
    return "contribution_evidence" if first and second else "reproduced_unstable"


_REQUEST_BUCKETS = {"query_params": ("query_params",), "body_params": ("body_params", "json_params"),
                    "headers": ("headers",)}


def changed_param_names(fuzz_request: Mapping, config: Mapping) -> list[str]:
    """Names of the config's inputs whose value in the fuzz request differs from the config's own.

    Only names are returned, never values. Cookies are left out: request artifacts keep their names only.
    """
    params = fuzz_request.get("request_params")
    params = params if isinstance(params, Mapping) else {}
    changed: list[str] = []
    for section_name, buckets in _REQUEST_BUCKETS.items():
        section = config.get(section_name)
        rows = section.get("data") if isinstance(section, Mapping) else None
        sent: dict[str, Any] = {}
        for bucket in buckets:
            if isinstance(params.get(bucket), Mapping):
                sent.update(params[bucket])
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, Mapping):
                continue
            name = str(row.get("name") or "")
            if name in sent and str(sent[name]) != str(row.get("value")) and name not in changed:
                changed.append(name)
    return changed


# ---- evaluation.json and run validity (spec section 9) ----

REPLAY_INFRA_REASONS = frozenset({"V0_REPLAY_NO_ARTIFACT", "V0_REPLAY_PROCESS_FAILED"})
REPLAY_INFRA_THRESHOLD = 0.2
DISK_FULL_TEXT = "No space left on device"
TMPFS_FULL_PERCENT = 95.0
FINISHED_STATUSES = frozenset({"VULN_FOUND", "BOUNDED_ONLINE_COMPLETE", "NOT_VERIFIED"})
PHASES = ("replay", "probe", "fuzz")
CONTRIBUTION_RESULTS = ("contribution_evidence", "reproduced_baseline_also", "reproduced_unstable",
                        "not_reproduced", "not_run")


def _state(candidate: Mapping[str, Any]) -> dict[str, Any]:
    state = _read_json(candidate.get("state_path"))
    return state if isinstance(state, dict) else {}


def _worker_start_failed(batch_state: Mapping[str, Any]) -> bool:
    reason = "CHILD_WORKER_START_FAILED"
    candidates = [c for c in batch_state.get("candidates") or [] if isinstance(c, Mapping)]
    if any(c.get("terminal_reason") == reason for c in candidates):
        return True
    if any(isinstance(e, Mapping) and e.get("reason") == reason for e in batch_state.get("expansion_events") or []):
        return True
    for candidate in candidates:
        state = _state(candidate)
        if state.get("terminal_reason") == reason or any(
                isinstance(event, Mapping) and event.get("reason") == reason for event in state.get("events") or []):
            return True
    return False


def _agt_failed(agt_report: Mapping[str, Any] | None) -> bool:
    for row in (agt_report or {}).get("probes") or []:
        if not isinstance(row, Mapping):
            continue
        status = row.get("status_code")
        if (type(status) is int and status >= 500) or "timeout" in str(row.get("error") or "").lower() \
                or "timed out" in str(row.get("error") or "").lower():
            return True
    return False


def run_validity(batch_state: Mapping, *, php_log_text: str, tmpfs_percent: tuple[float | None, float | None],
                 agt_report: Mapping | None, environment_reset: bool) -> dict:
    """Whether this run alone can be trusted (spec section 9); comparability is a separate check."""
    reasons: list[str] = []
    if (batch_state.get("static_primary") or {}).get("status") in {"failed", "no_input"}:
        reasons.append("STATIC_PRIMARY_UNAVAILABLE")
    if (batch_state.get("candidate_cap") or {}).get("dropped"):
        reasons.append("CANDIDATE_CAP_EXCEEDED")
    if DISK_FULL_TEXT in (php_log_text or "") or any(
            percent is not None and float(percent) > TMPFS_FULL_PERCENT for percent in tmpfs_percent):
        reasons.append("DISK_FULL")
    candidates = [c for c in batch_state.get("candidates") or [] if isinstance(c, Mapping)]
    infra = sum(c.get("terminal_reason") in REPLAY_INFRA_REASONS for c in candidates)
    if candidates and infra / len(candidates) > REPLAY_INFRA_THRESHOLD:
        reasons.append("REPLAY_INFRA_FAILURE")
    if _worker_start_failed(batch_state):
        reasons.append("WORKER_START_FAILURE")
    # A parallel cleanup that never finished stops the campaign with candidates left unrun.
    if any(c.get("terminal_reason") == "PARALLEL_CLEANUP_PENDING" for c in candidates):
        reasons.append("PARALLEL_CLEANUP_FAILURE")
    if _agt_failed(agt_report):
        reasons.append("AGT_GATEWAY_FAILURE")
    if not environment_reset:
        reasons.append("ENVIRONMENT_NOT_RESET")
    return {"status": "completed", "validity": "invalid" if reasons else "valid", "invalid_reasons": reasons}


def read_run_environment(*, since: str, run_command: Callable[..., Any] = subprocess.run) -> tuple[str, float | None]:
    """(web container log since the run started, tmpfs use % now); ("", None) parts when Docker cannot answer."""
    log_text, percent = "", None
    try:
        logs = run_command(["docker", "compose", "logs", "--no-color", "--since", since, "web"],
                           capture_output=True, text=True, timeout=60, check=False)
        log_text = (logs.stdout or "") + (logs.stderr or "") if logs.returncode == 0 else ""
    except Exception:
        pass
    try:
        df = run_command(["docker", "compose", "exec", "-T", "web", "df", "-P", "/shared-tmpfs"],
                         capture_output=True, text=True, timeout=60, check=False)
        lines = (df.stdout or "").strip().splitlines() if df.returncode == 0 else []
        percent = float(lines[-1].split()[4].rstrip("%")) if len(lines) >= 2 else None
    except Exception:
        pass
    return log_text, percent


def _count(candidates: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    return {"endpoints": len({endpoint_key(c.get("item") or {}) for c in candidates}), "candidates": len(candidates)}


def _candidate_row(candidate: Mapping[str, Any], entry: Mapping[str, Any] | None) -> dict[str, Any]:
    item = candidate.get("item") if isinstance(candidate.get("item"), Mapping) else {}
    state = _state(candidate)
    reach = state.get("reach") if isinstance(state.get("reach"), Mapping) else {}
    versions = [v for v in state.get("versions") or [] if isinstance(v, Mapping)]
    # Executed: a Zend event of the handler, or a gate replay that reached the callback.
    executed = bool(reach.get("executed")) or any((v.get("readiness") or {}).get("passed") is True for v in versions)
    final = _read_json(entry.get("config_path")) if entry and entry.get("selected_version") else None
    static = {(str(location), str(name)) for location, name in item.get("static_params") or []}
    final_params = [
        {"key": f"{location}:{name}",
         "param_origin": "static" if (location, name) in static else
         _param_origin(location, name, versions, entry.get("selected_version"))}
        for location in _LOCATION_SECTION for name in _config_names(final, location)
        if not (location in {"body", "query"} and name == "action")
    ] if final else []
    return {
        "identity": candidate.get("identity"), "endpoint_key": list(endpoint_key(item)),
        "discovery_source": candidate.get("discovery_source"), "executed": executed,
        "observed_params": sorted((reach.get("params") or {}).keys()),
        "final_config_params": final_params,
        "_reach": reach.get("params") or {}, "_state": state,
    }


def write_evaluation(batch_state_path: Path, *, run_conditions: Mapping, agt_report: Path | None) -> Path:
    """Write evaluation.json beside batch-state.json: per-candidate reach and the run's metrics."""
    batch_state_path = Path(batch_state_path)
    batch = json.loads(filesystem_path(batch_state_path).read_text(encoding="utf-8-sig"))
    summary = _read_json(batch_state_path.parent / "final-config-summary.json") or {}
    entries = {str(e.get("identity")): e for e in summary.get("candidates") or [] if isinstance(e, Mapping)}
    candidates = [c for c in batch.get("candidates") or [] if isinstance(c, Mapping)]
    rows = [_candidate_row(c, entries.get(str(c.get("identity")))) for c in candidates]
    # Queued: started candidates plus those still pending when the campaign stopped.
    started = {c.get("index") for c in candidates}
    queued = candidates + [p for p in batch.get("pending_candidates") or []
                           if isinstance(p, Mapping) and p.get("index") not in started]

    executed = [c for c, row in zip(candidates, rows) if row["executed"]]
    executed_keys = {endpoint_key(c.get("item") or {}) for c in executed}
    finished = [c for c in candidates if c.get("terminal_status") in FINISHED_STATUSES]
    static_primary = batch.get("static_primary")
    complete = isinstance(static_primary, Mapping) and static_primary.get("status") in {"ok", "empty"}
    runtime = [c for c in candidates if c.get("discovery_source") == "runtime"]
    in_scope = [c for c in runtime if in_static_scope(str(c.get("hook_name") or ""))]
    beyond = [c for c in runtime if not in_static_scope(str(c.get("hook_name") or ""))]

    # Params are (endpoint, location, name) pairs: one endpoint's candidates share them.
    final_params: dict[tuple[Any, str], str] = {}
    observed: set[tuple[Any, str]] = set()
    first_by_param: dict[tuple[Any, str], Mapping[str, Any]] = {}
    for candidate, row in zip(candidates, rows):
        endpoint = endpoint_key(candidate.get("item") or {})
        for param in row["final_config_params"]:
            final_params.setdefault((endpoint, param["key"]), param["param_origin"])
            location, _, name = param["key"].partition(":")
            if any(f"{source}:{name}" in row["_reach"] for source in _LOCATION_REACH.get(location, ())):
                observed.add((endpoint, param["key"]))
        for key, entry in row["_reach"].items():
            current = first_by_param.get((endpoint, key))
            if isinstance(entry, Mapping) and (current is None or str(entry.get("timestamp") or "~")
                                               < str(current.get("timestamp") or "~")):
                first_by_param[(endpoint, key)] = entry
    fuzz_first = [entry for entry in first_by_param.values() if entry.get("phase") == "fuzz"]
    states = [row["_state"] for row in rows]
    metrics = {
        "executed": {"endpoints": len(executed_keys), "candidates": len(executed)},
        "queued": _count(queued),
        "finished": {**_count(finished), "ratio": len(finished) / len(queued) if queued else None},
        "not_in_static_output": _count(in_scope) if complete else None,
        "beyond_static_scope": _count(beyond) if complete else None,
        "added_by_runtime": _count(runtime) if complete else None,
        "observed_params": len(observed),
        "final_config_params": len(final_params),
        "observation_ratio": len(observed) / len(final_params) if final_params else None,
        "params_by_origin": {origin: sum(value == origin for value in final_params.values())
                             for origin in ("static", "zend_discovered", "seed", "unattributed")},
        "by_phase": {phase: sum(entry.get("phase") == phase for entry in first_by_param.values())
                     for phase in PHASES},
        "contribution": {"fuzz_first": len(fuzz_first), **{
            result: sum((entry.get("contribution_check") or {}).get("result") == result for entry in fuzz_first)
            for result in CONTRIBUTION_RESULTS}},
        "cost": {
            "seconds": round(sum(float((s.get("budget") or {}).get("elapsed_seconds") or 0) for s in states), 3),
            "versions": sum(len(s.get("versions") or []) for s in states),
            "probes": sum(len(s.get("probe_attempts") or []) for s in states),
            # Zend traces folded into reach: worker requests plus replay and probe traces.
            "requests": sum(int((s.get("reach") or {}).get("traces") or 0) for s in states),
        },
    }
    budgets = list((batch.get("resume_context") or {}).get("budgets") or [])
    conditions = dict(run_conditions)
    conditions.setdefault("budget", {
        "max_seconds": budgets[0] if len(budgets) > 0 else None,
        "max_versions": budgets[2] if len(budgets) > 2 else None,
        "campaign_seconds": budgets[6] if len(budgets) > 6 else None,
        "parallel": None, "parallel_nodes": None,
    })
    evaluation = {
        "schema_version": 1,
        "run_conditions": conditions,
        "experiment": {key: value for key, value in (batch.get("experiment") or {}).items() if key != "run_conditions"}
        or None,
        "static_primary": dict(static_primary) if isinstance(static_primary, Mapping) else None,
        "agt_report": str(agt_report) if agt_report else None,
        "candidates": [{key: value for key, value in row.items() if not key.startswith("_")} for row in rows],
        "metrics": metrics,
        "param_count_key": ["endpoint", "location", "name"],
        "notes": {"not_in_static_output": NOT_IN_STATIC_OUTPUT_NOTE} if complete and in_scope else {},
    }
    path = batch_state_path.parent / "evaluation.json"
    _write_json(path, evaluation)
    return path
