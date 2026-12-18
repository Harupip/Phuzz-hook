"""Static parameter hints for online-linked: what a callback's own body reads that Zend never saw.

Static analysis only proposes. A name found here is never a known parameter: it only says which
allowlist value may reach an untouched read, and Zend decides when that value is sent.
"""

from __future__ import annotations

import json
import os
import re
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path
from hook_energy.seed_generation.online_common import _write_json
from online_linked.coordination.candidate_identity import _canonical_callback_name
from online_linked.coordination.gate_replay import _SECURITY_NAME_PARTS, function_guard_paths, in_array_allowlist
from online_linked.export import config_fields
from seed_generation.source_assisted.input_extractor import InputSignatureExtractor

_SOURCES = ("GET", "POST", "REQUEST")
_BUCKETS = {"POST": {"body_params"}, "GET": {"query_params"}, "REQUEST": {"body_params", "query_params"}}
_TRACE_SOURCES = {"POST": {"POST"}, "GET": {"GET"}, "REQUEST": {"GET", "POST", "REQUEST"}}
_EXTRACTOR = InputSignatureExtractor()


@dataclass(frozen=True)
class CallbackSource:
    """One callback's location; ``file`` is relative to the plugin folder, ``lines`` the whole file."""

    file: str
    start_line: int
    lines: tuple[str, ...]


def _root(name: Any) -> str:
    return str(name or "").split("[", 1)[0]


def load_callback_source(plugin_zip: Path, plugin_slug: str, metadata: Mapping[str, Any]) -> CallbackSource | None:
    """The callback's file from the plugin ZIP, or None when this plugin does not hold it."""
    marker = f"/wp-content/plugins/{plugin_slug}/"
    source_file = str(metadata.get("callback_source_file") or "")
    start_line = metadata.get("callback_start_line")
    if marker not in source_file or type(start_line) is not int:
        return None
    relative = source_file.split(marker, 1)[1]
    with zipfile.ZipFile(filesystem_path(Path(plugin_zip))) as archive:
        try:
            text = archive.read(f"{plugin_slug}/{relative}").decode("utf-8", errors="replace")
        except KeyError:
            return None
    lines = tuple(text.splitlines())
    if not 1 <= start_line <= len(lines):
        return None
    return CallbackSource(relative, start_line, lines)


def static_read_sites(source: CallbackSource) -> list[dict[str, Any]]:
    """Every line of the callback body that reads a GET/POST/REQUEST field by a literal name.

    Swap point for a later AST scanner. Each line is scanned on its own: the extractor reports
    only the first read of a name, and a field read in two branches needs both lines.
    """
    lines = list(source.lines)
    end = _EXTRACTOR._infer_function_end_line(lines, source.start_line) or min(
        len(lines), source.start_line + InputSignatureExtractor.DEFAULT_WINDOW_LINES - 1)
    sites: list[dict[str, Any]] = []
    for number in range(source.start_line, end + 1):
        for row in _EXTRACTOR._extract_from_lines([lines[number - 1]], number):
            name = _root(row.get("name"))
            site = {"name": name, "source": str(row.get("source") or ""), "line": number}
            if (
                site["source"] in _SOURCES and name and name != "action" and row.get("role") != "security_nonce"
                and not any(part in name.lower() for part in _SECURITY_NAME_PARTS) and site not in sites
            ):
                sites.append(site)
    return sites


def _zend_traces(trace_root: Path):
    for folder, _, files in os.walk(filesystem_path(Path(trace_root))):
        if Path(folder).name == "zend":
            for name in sorted(files):
                if name.endswith(".json"):
                    payload = json.loads((Path(folder) / name).read_text(encoding="utf-8-sig"))
                    if isinstance(payload, Mapping):
                        yield payload


def _attributed_to(event: Any, callback: str) -> bool:
    context = event.get("callback_context") if isinstance(event, Mapping) else None
    return (isinstance(context, Mapping) and context.get("attributed") is True
            and _canonical_callback_name(context.get("root_callback")) == callback)


def touched_inputs(trace_root: Path, callback: str) -> set[tuple[str, str]]:
    """(SOURCE, root name) of every input this callback read, isset() or empty() in the saved traces."""
    callback = _canonical_callback_name(callback)
    touched: set[tuple[str, str]] = set()
    for payload in _zend_traces(trace_root):
        for event in payload.get("events") or []:
            path = event.get("path") if isinstance(event, Mapping) else None
            if _attributed_to(event, callback) and isinstance(path, list) and path:
                touched.add((str(event.get("source") or "").upper(), str(path[0])))
    return touched


def classify_sites(
    sites: Sequence[Mapping[str, Any]], config_path: Path | None, touched: set[tuple[str, str]],
) -> dict[str, list[dict[str, Any]]]:
    """Split static fields into confirmed (in the config), touched (in a trace only) and untouched.

    ``config_path`` None means nothing was published, so no field is confirmed.
    """
    published = {(bucket, _root(name)) for bucket, name in (
        config_fields(Path(config_path), fuzzable_only=False) if config_path is not None else ())}
    states: dict[str, list[dict[str, Any]]] = {"confirmed": [], "touched": [], "untouched": []}
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for site in sites:
        key = (str(site["source"]), str(site["name"]))
        if key in rows:
            rows[key]["lines"].append(site["line"])
            continue
        rows[key] = {"name": key[1], "source": key[0], "lines": [site["line"]]}
        if any((bucket, key[1]) in published for bucket in _BUCKETS[key[0]]):
            state = "confirmed"
        elif any((source, key[1]) in touched for source in _TRACE_SOURCES[key[0]]):
            state = "touched"
        else:
            state = "untouched"
        states[state].append(rows[key])
    return states


def nearest_branch_values(
    source: CallbackSource, read_lines: Sequence[int], allowlists: Mapping[Any, Sequence[str]],
) -> list[tuple[Any, str]]:
    """(allowlist key, value) on the nearest line above each read (that line included), in read order.

    The walk stops at the first line holding a value of any allowlist: a farther line of another
    list belongs to another branch. Field names inside $_GET/$_POST/$_REQUEST are not branch values.
    A line holding every value of a list of two or more is that allowlist itself, so it gives no value.
    """
    found: list[tuple[Any, str]] = []
    for line in read_lines:
        for number in range(line, source.start_line - 1, -1):
            text = InputSignatureExtractor.SUPERGLOBAL_PATTERN.sub("", source.lines[number - 1])
            hits = {
                key: [value for value in allowed if re.search(r"(['\"])" + re.escape(value) + r"\1", text)]
                for key, allowed in allowlists.items()
            }
            if not any(hits.values()):
                continue
            for key, values in hits.items():
                if not (len(allowlists[key]) > 1 and len(values) == len(allowlists[key])):
                    found.extend((key, value) for value in values if (key, value) not in found)
            break
    return found


def branch_values(source: CallbackSource, read_lines: Sequence[int], allowed: Sequence[str]) -> list[str]:
    """``nearest_branch_values`` for a single allowlist."""
    return [value for _, value in nearest_branch_values(source, read_lines, {None: allowed})]


def _allowlists(trace_root: Path, callback: str) -> dict[tuple[str, str], list[str]]:
    """(SOURCE, field) -> string values of every in_array allowlist on that field in this callback's traces."""
    callback = _canonical_callback_name(callback)
    allowlists: dict[tuple[str, str], list[str]] = {}
    for payload in _zend_traces(trace_root):
        for event in payload.get("comparison_events") or []:
            # Comparison events name their callback on the event itself, like the stage reads them.
            context = event.get("callback_context") if isinstance(event, Mapping) else None
            if not (isinstance(context, Mapping) and context.get("attributed") is True
                    and _canonical_callback_name(event.get("callback")) == callback):
                continue
            for path in function_guard_paths(event):
                allowed = in_array_allowlist(event, path)
                if allowed:
                    values = allowlists.setdefault((str(event.get("source") or "").upper(), str(path[0])), [])
                    values.extend(value for value in allowed if value not in values)
    return allowlists


def _static_tries(state: Mapping[str, Any]) -> dict[tuple[str, str], dict[str, str]]:
    """(field, value) -> status of the STATIC_BRANCH probe that sent it; a failed probe reads as rejected."""
    tries = {}
    for attempt in state.get("probe_attempts") or []:
        candidate = attempt.get("candidate") if isinstance(attempt, Mapping) else None
        if isinstance(candidate, Mapping) and candidate.get("static_branch") is True:
            status = str(attempt.get("status") or "")
            tries[(str(candidate.get("name")), str(candidate.get("probe_value")))] = {
                "status": "rejected" if status == "failed" else status, "reason": str(attempt.get("reason") or "")}
    return tries


def _callback_row(summary: Mapping[str, Any], plugin_zip: Path, plugin_slug: str) -> dict[str, Any]:
    state_path = Path(str(summary["state_path"]))
    state = json.loads(filesystem_path(state_path).read_text(encoding="utf-8-sig"))
    selected = summary.get("selected_version")
    versions = {version.get("version"): version for version in state.get("versions") or []}
    version = versions.get(selected) or versions.get(summary.get("latest_version")) or {}
    config_path = Path(str(version.get("config_path") or ""))
    config = json.loads(filesystem_path(config_path).read_text(encoding="utf-8-sig")) if version else {}
    metadata = config.get("metadata") if isinstance(config.get("metadata"), Mapping) else {}
    callback = str(metadata.get("callback_repr") or "")
    source = load_callback_source(plugin_zip, plugin_slug, metadata)
    row: dict[str, Any] = {
        "hook_name": summary.get("hook_name"), "callback": callback,
        "file": source.file if source else str(metadata.get("callback_source_file") or ""),
        "selected_version": selected, "terminal_reason": state.get("terminal_reason"),
        "evidence_origin": version.get("evidence_origin"), "reason": "",
        "confirmed": [], "touched": [], "untouched": [],
    }
    if source is None:
        row["reason"] = "SOURCE_NOT_FOUND"
        return row
    run_dir = state_path.parent
    states = classify_sites(static_read_sites(source), config_path if selected else None,
                            touched_inputs(run_dir, callback))
    allowlists, tries = _allowlists(run_dir, callback), _static_tries(state)
    for site in states["untouched"]:
        site["values"] = [
            {"field": field, "value": value,
             **tries.get((field, value), {"status": "not_sent", "reason": ""})}
            for (_, field), value in nearest_branch_values(source, site["lines"], allowlists)
        ]
        site["reason"] = "" if site["values"] else "NO_ALLOWLIST_VALUE"
    row.update(states)
    return row


def write_static_params_report(batch_state_path: Path, plugin_zip: Path) -> Path:
    """Write static-params.json beside batch-state.json: each AJAX callback's static reads and what became of them."""
    batch_state_path = Path(batch_state_path)
    batch = json.loads(filesystem_path(batch_state_path).read_text(encoding="utf-8-sig"))
    summary = json.loads(filesystem_path(batch_state_path.parent / "final-config-summary.json")
                         .read_text(encoding="utf-8-sig"))
    rows = [
        _callback_row(candidate, Path(plugin_zip), str(batch["plugin_slug"]))
        for candidate in summary.get("candidates") or []
        if str(candidate.get("hook_name") or "").startswith("wp_ajax_") and candidate.get("state_path")
    ]
    path = batch_state_path.parent / "static-params.json"
    _write_json(path, {"schema_version": 1, "plugin_zip": str(plugin_zip), "callbacks": rows})
    return path
