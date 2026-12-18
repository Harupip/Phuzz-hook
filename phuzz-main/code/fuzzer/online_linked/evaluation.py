"""Reach evidence of the Phase 1 experiment: which input a handler first read, and in which phase."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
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

READ_OPERATIONS = frozenset({"read", "isset", "empty"})
REACH_SOURCES = frozenset({"GET", "POST", "REQUEST", "COOKIE"})


def reached_inputs(zend_payload: Mapping, handler: str) -> dict[tuple[str, str], int | None]:
    """(SOURCE, root name) -> first line of each read, isset() or empty() the handler made.

    Comparison events are operands of a guard, not reads, so they never count.
    """
    callback = _canonical_callback_name(handler)
    reached: dict[tuple[str, str], int | None] = {}
    for event in zend_payload.get("events") or []:
        if not isinstance(event, Mapping) or event.get("operation") not in READ_OPERATIONS:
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


# ---- evaluation.json, run validity and comparable pairs (spec sections 9 and 10) ----

REPLAY_INFRA_REASONS = frozenset({"V0_REPLAY_NO_ARTIFACT", "V0_REPLAY_PROCESS_FAILED"})
REPLAY_INFRA_THRESHOLD = 0.2
DISK_FULL_TEXT = "No space left on device"
TMPFS_FULL_PERCENT = 95.0
FINISHED_STATUSES = frozenset({"VULN_FOUND", "BOUNDED_ONLINE_COMPLETE", "NOT_VERIFIED"})
PHASES = ("replay", "probe", "fuzz")
CONTRIBUTION_RESULTS = ("contribution_evidence", "reproduced_baseline_also", "reproduced_unstable",
                        "not_reproduced", "not_run")
BUDGET_FIELDS = ("max_seconds", "max_versions", "campaign_seconds", "parallel", "parallel_nodes")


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
        "queued": _count(candidates),
        "finished": {**_count(finished), "ratio": len(finished) / len(candidates) if candidates else None},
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


def comparable(a: Mapping, b: Mapping) -> tuple[bool, list[str]]:
    """Two evaluations may be compared only when nothing but the arm options and the seed differ."""
    reasons: list[str] = []
    for label, evaluation in (("a", a), ("b", b)):
        if (evaluation.get("experiment") or {}).get("validity") != "valid":
            reasons.append(f"RUN_INVALID: {label}")
    first, second = a.get("run_conditions") or {}, b.get("run_conditions") or {}
    if first.get("zip_sha256") != second.get("zip_sha256") or not first.get("zip_sha256"):
        reasons.append("ZIP_SHA256_DIFFERS")
    if first.get("code_commit") != second.get("code_commit") or not first.get("code_commit"):
        reasons.append("CODE_COMMIT_DIFFERS")
    if first.get("experiment") is not True or second.get("experiment") is not True:
        reasons.append("NOT_EXPERIMENT")
    for field in BUDGET_FIELDS:
        values = [budget.get(field) if isinstance(budget, Mapping) else None
                  for budget in (first.get("budget"), second.get("budget"))]
        if any(value is None or value == "" for value in values):
            reasons.append(f"BUDGET_MISSING: {field}")
        elif values[0] != values[1]:
            reasons.append(f"BUDGET_DIFFERS: {field}")
    return not reasons, reasons


def _arm(evaluation: Mapping) -> str:
    arm = (evaluation.get("run_conditions") or {}).get("arm") or {}
    key = (int(arm.get("agt_all_gateways") or 0), int(arm.get("static_primary") or 0))
    return {(0, 0): "A", (1, 0): "B", (1, 1): "C"}.get(key, f"agt={key[0]},static={key[1]}")


def _spread(values: Sequence[float]) -> dict[str, float] | None:
    values = [value for value in values if value is not None]
    if not values:
        return None
    return {"min": min(values), "median": statistics.median(values), "max": max(values)}


def _summarize(values: Sequence[Any]) -> Any:
    present = [value for value in values if value is not None]
    if not present:
        return None
    if all(isinstance(value, Mapping) for value in present):
        keys = [key for key in present[0] if all(isinstance(v.get(key), (int, float)) for v in present)]
        return {key: _spread([v[key] for v in present]) for key in keys}
    if all(isinstance(value, (int, float)) and not isinstance(value, bool) for value in present):
        return _spread(present)
    return None


def compare_runs(paths: Sequence[Path]) -> dict:
    """min / median / max of every metric per arm; refuses any pair that is not comparable."""
    evaluations = [(Path(path), json.loads(filesystem_path(Path(path)).read_text(encoding="utf-8-sig")))
                   for path in paths]
    refusals = []
    for index, (path_a, a) in enumerate(evaluations):
        for path_b, b in evaluations[index + 1:]:
            ok, reasons = comparable(a, b)
            if not ok:
                refusals.append(f"{path_a.name} vs {path_b.name}: {', '.join(reasons)}")
    if refusals:
        raise ValueError("NOT_COMPARABLE: " + "; ".join(refusals))
    arms: dict[str, list[Mapping]] = {}
    for _, evaluation in evaluations:
        arms.setdefault(_arm(evaluation), []).append(evaluation)
    notes: dict[str, str] = {}
    for _, evaluation in evaluations:
        notes.update(evaluation.get("notes") or {})
    result = {"runs": [str(path) for path, _ in evaluations], "arms": {}, "notes": notes}
    for arm, members in sorted(arms.items()):
        names = list(dict.fromkeys(name for member in members for name in (member.get("metrics") or {})))
        result["arms"][arm] = {"runs": len(members), "metrics": {
            name: _summarize([(member.get("metrics") or {}).get(name) for member in members]) for name in names}}
    return result


def _table(result: Mapping) -> str:
    lines = []
    for arm, data in result["arms"].items():
        lines.append(f"Arm {arm} ({data['runs']} run(s))")
        for name, value in data["metrics"].items():
            if value is None:
                lines.append(f"  {name}: null")
            elif "min" in value:
                lines.append(f"  {name}: min {value['min']} / median {value['median']} / max {value['max']}")
            else:
                parts = [f"{unit} min {v['min']} / median {v['median']} / max {v['max']}"
                         for unit, v in value.items() if v is not None]
                lines.append(f"  {name}: " + "; ".join(parts))
    for key, note in result.get("notes", {}).items():
        lines.append(f"Note ({key}): {note}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m online_linked.evaluation")
    commands = parser.add_subparsers(dest="command", required=True)
    compare = commands.add_parser("compare", help="Compare evaluation.json files of comparable runs")
    compare.add_argument("evaluations", nargs="+")
    compare.add_argument("--output", default="evaluation-compare.json")
    args = parser.parse_args(argv)
    try:
        result = compare_runs([Path(path) for path in args.evaluations])
    except ValueError as exc:
        print(str(exc))
        return 2
    print(_table(result))
    _write_json(Path(args.output), result)
    print(f"Comparison written: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
