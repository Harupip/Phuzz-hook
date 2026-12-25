"""Gate replay helpers for the online-linked coordinator."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path
from fuzz_guidance.cmplog.function_guards import function_guard_candidates
from online_linked.coordination.candidate_identity import _canonical_callback_name
from online_linked.evidence import correlate_runtime_pair
from online_linked.export import config_name_is_fuzzable


def gate_replay_name(
    version: Mapping[str, Any], *, resume: bool, resume_count: Any,
) -> tuple[str, bool]:
    """Return (gate_name, reactivation) for the gate replay config."""
    reactivation = resume or bool(version.get("readiness_history"))
    gate_name = "v0" if not reactivation else f"resume-{resume_count}-{version['version']}"
    if reactivation:
        gate_name += f"-activation-{len(version.get('readiness_history', []))}"
    return gate_name, reactivation


def gate_replay_row(version: Mapping[str, Any], path: Path, *, config_root: Path) -> dict[str, Any]:
    """Return the replay row describing the gate config written at `path`."""
    seed = version["seed_item"].get("seed", {})
    row = {
        "config_slug": path.relative_to(config_root).with_suffix("").as_posix(),
        "hook_name": version["hook_name"], "callback_id": version["callback_id"],
        "resolved_method": version["resolved_method"], "entrypoint_type": version["entrypoint_type"],
        "seed_variant_id": str(seed.get("seed_variant_id") or ""),
    }
    return row


def load_gate_evidence(
    version: Mapping[str, Any],
    result_row: Mapping[str, Any],
    request_dir: Path,
    zend_dir: Path,
    convergence: Mapping[str, Any],
    *,
    plugin_slug: str,
) -> dict[str, Any] | None:
    request_name = str(result_row.get("matched_artifact") or "")
    if Path(request_name).name != request_name or Path(request_name).suffix != ".json":
        return None
    request_path = request_dir / request_name
    if not filesystem_path(request_path).is_file():
        return None
    zend_name = str(result_row.get("zend_artifact") or "")
    if Path(zend_name).name != zend_name or Path(zend_name).stem != Path(request_name).stem:
        zend_paths = [path for path in filesystem_path(zend_dir).glob("*.json") if path.stem == Path(request_name).stem]
        if len(zend_paths) != 1:
            return None
        zend_name = zend_paths[0].name
    zend_path = zend_dir / zend_name
    if not filesystem_path(zend_path).is_file():
        return None
    request = json.loads(filesystem_path(request_path).read_text(encoding="utf-8-sig"))
    zend = json.loads(filesystem_path(zend_path).read_text(encoding="utf-8-sig"))
    evidence = correlate_runtime_pair(
        version,
        {
            "request_name": request_name,
            "request": request,
            "zend_name": zend_name,
            "zend": zend,
        },
        plugin_slug=plugin_slug,
    )
    if evidence is None:
        return None
    convergence_request_id = str(convergence.get("request_id") or "").strip()
    if convergence_request_id and convergence_request_id != evidence["request_id"]:
        return None
    evidence["evidence_origin"] = "v0_gate"
    return evidence


def guard_replay_summary(
    current: Mapping[str, Any],
    evidence: Mapping[str, Any],
    *,
    config_root: Path,
    replay_run_id: str,
) -> dict[str, Any]:
    """Return the single-run pass summary for a guard replay of `current`."""
    return {"legacy_run_id": replay_run_id, "runs": [{
        "config_slug": Path(str(current["replay_config_path"])).relative_to(config_root)
        .with_suffix("").as_posix(),
        "hook_name": current["hook_name"],
        "callback_id": current["callback_id"],
        "seed_variant_id": str(current.get("seed_variant_id") or ""),
        "callback_reached": True,
        "matched_artifact": str(evidence["request_name"]),
        "resolved_method": current["resolved_method"],
        "process_status": "replaying",
    }]}


NUMERIC_RETRY_VALUE = "1"
_NUMERIC_TEXT = re.compile(r"^-?\d+(\.\d+)?$")
_SECURITY_NAME_PARTS = ("nonce", "password", "passwd", "secret", "token", "auth")
_RETRY_SECTIONS = {("GET", "query"): "query_params", ("POST", "form"): "body_params"}


def numeric_retry_candidates(
    known_parameters: Any, observed_parameters: Any, config: Mapping[str, Any], evidence: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Return one ``"1"`` probe candidate per sent, fuzzable GET/POST field whose value is not a number.

    An absint()/intval() guard turns "fuzz" or "probe" into 0 and ends the callback before
    anything else is read; a sent field never becomes an unsent-guard probe, so only this
    retry can show what lies behind such a guard. Only fields whose value this replay trace
    reads qualify: isset() and empty() give the same answer for "fuzz" and "1".
    """
    # normalize_runtime_evidence lists access_forms on an accepted row only when it was not read.
    read_keys = {
        (str(row.get("name") or ""), str(row.get("source") or "").upper(), str(row.get("location") or ""))
        for row in (observed_parameters if isinstance(observed_parameters, list) else [])
        if isinstance(row, Mapping) and row.get("fuzzable") is True and (
            not isinstance(row.get("access_forms"), list)
            or {"read", "null_coalesce"} & {str(form).lower() for form in row["access_forms"]}
        )
    }
    request = evidence.get("request")
    params = request.get("request_params") if isinstance(request, Mapping) else None
    params = params if isinstance(params, Mapping) else {}
    candidates: list[dict[str, Any]] = []
    for parameter in known_parameters if isinstance(known_parameters, list) else []:
        if not isinstance(parameter, Mapping) or parameter.get("fuzzable") is not True:
            continue
        name = str(parameter.get("name") or "")
        source = str(parameter.get("source") or "").upper()
        section_name = _RETRY_SECTIONS.get((source, str(parameter.get("location") or "")))
        section = config.get(section_name) if section_name else None
        if (
            not name or not isinstance(section, dict) or not config_name_is_fuzzable(section, name)
            or any(part in name.lower() for part in _SECURITY_NAME_PARTS)
            or (name, source, str(parameter.get("location") or "")) not in read_keys
        ):
            continue
        found, value = _sent_value(params.get(section_name), name)
        if not found or isinstance(value, (Mapping, list, bool)) or value is None:
            continue
        if isinstance(value, (int, float)) or _NUMERIC_TEXT.match(str(value)):
            continue
        candidates.append({
            **dict(parameter),
            "request_id": evidence.get("request_id"),
            "run_id": evidence.get("worker_run_id") or evidence.get("run_id"),
            "probe_value": NUMERIC_RETRY_VALUE,
        })
    return candidates


FUNCTION_GUARD_MAX_PER_GUARD = 2
FUNCTION_GUARD_MAX_PER_ROUND = 6


def function_guard_paths(event: Mapping[str, Any]) -> list[list[Any]]:
    """The input paths a FUNCTION_GUARD event may name: its path, or each ambiguous value-match key."""
    path = event.get("path")
    if isinstance(path, list) and path:
        return [path]
    paths = event.get("candidate_paths")
    return [path for path in paths if isinstance(path, list) and path] if isinstance(paths, list) else []


def function_guard_key(event: Mapping[str, Any], path: list[Any]) -> list[Any]:
    """``[function, callback, source, path, line]``: one guard site applied to one input."""
    return [
        str(event.get("function") or "").lower(), str(event.get("callback") or ""),
        str(event.get("source") or "").upper(), list(path), event.get("line"),
    ]


def _path_parameter_name(path: list[Any]) -> str:
    """``["a", "b"]`` is the field PHP parses from ``a[b]``."""
    if not all(isinstance(part, str) and part for part in path):
        return ""
    return path[0] + "".join(f"[{part}]" for part in path[1:])


def _guarded_known_fields(
    known_parameters: Any, config: Mapping[str, Any], evidence: Mapping[str, Any],
):
    """Yield ``(event, path, parameter)`` for each attributed FUNCTION_GUARD on a known field this request sends.

    The field must be fuzzable in ``config``, never a security field, and belong to the guard's callback.
    """
    zend = evidence.get("zend")
    events = zend.get("comparison_events") if isinstance(zend, Mapping) else None
    request = evidence.get("request")
    params = request.get("request_params") if isinstance(request, Mapping) else None
    params = params if isinstance(params, Mapping) else {}
    known = {
        (str(parameter.get("name") or ""), str(parameter.get("source") or "").upper()): parameter
        for parameter in (known_parameters if isinstance(known_parameters, list) else [])
        if isinstance(parameter, Mapping) and parameter.get("fuzzable") is True
    }
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, Mapping) or event.get("opcode") != "FUNCTION_GUARD":
            continue
        context = event.get("callback_context")
        if not isinstance(context, Mapping) or context.get("attributed") is not True:
            continue
        for path in function_guard_paths(event):
            name = _path_parameter_name(path)
            parameter = known.get((name, str(event.get("source") or "").upper()))
            if parameter is None or _canonical_callback_name(parameter.get("canonical_callback")) != (
                _canonical_callback_name(event.get("callback"))
            ):
                continue
            source = str(parameter.get("source") or "").upper()
            section_name = _RETRY_SECTIONS.get((source, str(parameter.get("location") or "")))
            section = config.get(section_name) if section_name else None
            if (
                not isinstance(section, dict) or not config_name_is_fuzzable(section, name)
                or any(part in name.lower() for part in _SECURITY_NAME_PARTS)
            ):
                continue
            found, value = _sent_value(params.get(section_name), name)
            if not found or isinstance(value, (Mapping, list, bool)) or value is None:
                continue
            yield event, path, parameter


def function_guard_retry_candidates(
    known_parameters: Any, config: Mapping[str, Any], evidence: Mapping[str, Any], flipped_guard_keys: list,
) -> list[dict[str, Any]]:
    """Return probes that send a value expected to flip a function guard this replay trace hit.

    Each candidate is the known field row plus ``probe_value``, ``guard_key`` and ``expected_result``.
    An ambiguous value-match event gives one guard per candidate path, even when it lists one path
    (cross-source matches are dropped); ``guard_ambiguous`` marks those, and only a probe that flips
    the guard says which field reached the call. Guards already flipped in this version chain are never flipped back.
    Fields are filtered like ``numeric_retry_candidates``: sent, fuzzable, never security or fixed fields.
    """
    flipped = [list(key) for key in flipped_guard_keys or [] if isinstance(key, (list, tuple))]
    guards: list[tuple[list[Any], Mapping[str, Any], list[dict[str, Any]]]] = []
    for event, path, parameter in _guarded_known_fields(known_parameters, config, evidence):
        values = function_guard_candidates(event)
        if not values:
            continue
        key = function_guard_key(event, path)
        if key in flipped or any(key == seen for seen, _, _ in guards):
            continue
        # A path taken from candidate_paths is a guess even when it is the only one listed.
        ambiguous = event.get("link") == "value_match_ambiguous" or path is not event.get("path")
        row = {**dict(parameter), "guard_ambiguous": ambiguous}
        guards.append((key, row, values[:FUNCTION_GUARD_MAX_PER_GUARD]))
    candidates: list[dict[str, Any]] = []
    # Breadth first: every guard gets its first value before any guard gets a second.
    for rank in range(FUNCTION_GUARD_MAX_PER_GUARD):
        for key, parameter, values in guards:
            if rank < len(values) and len(candidates) < FUNCTION_GUARD_MAX_PER_ROUND:
                candidates.append({
                    **dict(parameter),
                    "request_id": evidence.get("request_id"),
                    "run_id": evidence.get("worker_run_id") or evidence.get("run_id"),
                    "probe_value": values[rank]["value"],
                    "guard_key": key,
                    "expected_result": values[rank]["expected_result"],
                })
    return candidates


def in_array_allowlist(event: Mapping[str, Any], path: Any) -> list[str]:
    """String values of an in_array guard tied to one input (provenance or value_match on its own path).

    An ambiguous value match, or a path taken from candidate_paths, may name the wrong field: no values.
    """
    if (
        not isinstance(event, Mapping) or event.get("opcode") != "FUNCTION_GUARD"
        or str(event.get("function") or "").lower() != "in_array"
        or event.get("link") == "value_match_ambiguous" or path is not event.get("path")
    ):
        return []
    return [value for value in event.get("allowed_values") or [] if isinstance(value, str)]


def static_branch_candidates(
    known_parameters: Any, config: Mapping[str, Any], evidence: Mapping[str, Any], source: Any,
    untouched: list, tried: set,
) -> list[dict[str, Any]]:
    """Return probes that send the allowlist value static code puts above a read Zend never saw.

    Only in_array guards tied to one input qualify (``in_array_allowlist``): their ``allowed_values``
    are the branch values. Guards already flipped are kept, since a second value of a passed allowlist is exactly
    what reaches another branch. ``tried`` holds ``(SOURCE, name, value)`` already sent in this candidate.
    """
    from online_linked.static_params import nearest_branch_values  # static_params imports this module

    allowlists: dict[tuple[str, str], tuple[list[Any], Mapping[str, Any], list[str]]] = {}
    for event, path, parameter in _guarded_known_fields(known_parameters, config, evidence):
        values = in_array_allowlist(event, path)
        if not values:
            continue
        field = (str(parameter.get("source") or "").upper(), str(parameter.get("name")))
        key, row, allowed = allowlists.setdefault(field, (function_guard_key(event, path), parameter, []))
        allowed.extend(value for value in values if value not in allowed)
    candidates: list[dict[str, Any]] = []
    lists = {field: allowed for field, (_, _, allowed) in allowlists.items()}
    for site in untouched:
        for (source_name, name), value in nearest_branch_values(source, site.get("lines") or [], lists):
            key, parameter, _ = allowlists[(source_name, name)]
            if (source_name, name, value) in tried or any(
                candidate["name"] == name and candidate["probe_value"] == value for candidate in candidates
            ) or len(candidates) >= FUNCTION_GUARD_MAX_PER_ROUND:
                continue
            candidates.append({
                **dict(parameter),
                "request_id": evidence.get("request_id"),
                "run_id": evidence.get("worker_run_id") or evidence.get("run_id"),
                "probe_value": value, "guard_key": key, "expected_result": True,
                "guard_ambiguous": False, "static_branch": True,
            })
    return candidates


def _sent_value(values: Any, name: str) -> tuple[bool, Any]:
    """Find ``name`` (also ``a[b]``, which PHP parses into nested arrays) in one request bucket."""
    if not isinstance(values, Mapping):
        return False, None
    if name in values:
        return True, values[name]
    value: Any = values
    for part in [part for part in re.split(r"\[|\]", name) if part]:
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return False, None
    return True, value


def unsent_guard_probes(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return pending probes whose (source, name) the guard replay reported as unsent."""
    unsent = {
        (str(row.get("source") or "").upper(), str(row.get("name") or ""))
        for row in (result.get("observed_parameters") or [])
        if isinstance(row, Mapping) and row.get("candidate_reason") == "unsent_guard"
    }
    probes = [
        dict(row) for row in (result.get("pending_probes") or [])
        if isinstance(row, Mapping)
        and (str(row.get("source") or "").upper(), str(row.get("name") or "")) in unsent
    ]
    return probes
