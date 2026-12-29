"""Pure probe config selection, paths and artifact correlation for the online-linked coordinator."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path
from online_linked.coordination.errors import OnlineLinkedError


def select_probe_item(convergence: Mapping[str, Any], probe: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Return the exported seed item for this probe's variant, or the only item when unambiguous."""
    merged_probe_report = convergence.get("merged_suggested_seeds")
    probe_items = merged_probe_report.get("suggested_seeds", []) if isinstance(merged_probe_report, Mapping) else []
    if not isinstance(probe_items, list):
        probe_items = []
    variant = str(probe.get("seed_variant_id") or "")
    probe_item = next(
        (item for item in probe_items if isinstance(item, Mapping)
         and str((item.get("seed") or {}).get("seed_variant_id") or "") == variant),
        None,
    )
    if probe_item is None and len(probe_items) == 1 and isinstance(probe_items[0], Mapping):
        probe_item = probe_items[0]
    return probe_item


def probe_runtime_metadata(probe: Mapping[str, Any]) -> dict[str, Any]:
    """Describe the probed candidate in config metadata without its observed value."""
    return {
        "parameter": str(probe.get("name") or ""),
        "source": str(probe.get("source") or "").upper(),
        "location": str(probe.get("location") or ""),
        "helper_depth": probe.get("helper_depth"),
        "value_origin": "generated_probe",
        "candidate_value_redacted": True,
        "candidate_request_id": probe.get("request_id"),
        "candidate_run_id": probe.get("run_id"),
    }


_PROBE_VALUE_SECTIONS = {("GET", "query"): "query_params", ("POST", "form"): "body_params"}


def _probe_value_section(probe: Mapping[str, Any]) -> str | None:
    return _PROBE_VALUE_SECTIONS.get((str(probe.get("source") or "").upper(), str(probe.get("location") or "")))


def apply_probe_value(config: dict[str, Any], probe: Mapping[str, Any]) -> None:
    """Send the probe's own value for its field; restoring the evidence request just put the old one back."""
    if probe.get("probe_value") is None:
        return
    section_name = _probe_value_section(probe)
    section = config.get(section_name) if section_name else None
    rows = section.get("data") if isinstance(section, dict) else None
    row = next((row for row in rows or [] if isinstance(row, dict) and row.get("name") == probe.get("name")), None)
    if row is None:
        raise OnlineLinkedError("PROBE_VALUE_FIELD_MISSING")
    row["value"] = str(probe["probe_value"])
    row.pop("seeds", None)
    if probe.get("probe_name"):
        # PHP keeps the last of rows[0][0]=1 and rows=fuzz: the array replaces the text field.
        row["name"] = str(probe["probe_name"])


def set_field_values(config: Mapping[str, Any], fields: Sequence[Mapping[str, str]]) -> None:
    """Give each listed field its own value; a field the config does not send is left out."""
    for field in fields:
        section = config.get(field["bucket"])
        for row in section.get("data") or [] if isinstance(section, Mapping) else []:
            if isinstance(row, dict) and row.get("name") == field["name"]:
                row["value"] = field["value"]


def numeric_retry_fields(
    evidence: Mapping[str, Any], probe: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Fields the evidence request sends with a numeric-retry value, plus the probe's own field."""
    fields = {}
    for field in evidence.get("numeric_retry_fields") or []:
        if isinstance(field, Mapping):
            fields[(str(field.get("bucket")), str(field.get("name")))] = str(field.get("value"))
    if probe is not None and probe.get("probe_value") is not None and not probe.get("probe_name") and (
        _probe_value_section(probe)
    ):
        fields[(_probe_value_section(probe), str(probe.get("name")))] = str(probe["probe_value"])
    return [{"bucket": bucket, "name": name, "value": value} for (bucket, name), value in fields.items()]


def published_numeric_retry_fields(
    config: Mapping[str, Any], sources: Sequence[Mapping[str, Any]],
) -> list[dict[str, str]]:
    """The numeric-retry fields of `sources` that `config` still sends with that same value."""
    kept = []
    for source in sources:
        for field in numeric_retry_fields(source):
            section = config.get(field["bucket"])
            rows = section.get("data") if isinstance(section, Mapping) else None
            if field not in kept and any(
                isinstance(row, Mapping) and row.get("name") == field["name"] and row.get("value") == field["value"]
                for row in rows or []
            ):
                kept.append(field)
    return kept


def static_branch_fields(
    evidence: Mapping[str, Any], probe: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Fields the evidence request sends with a static-branch value, plus a static-branch probe's own field."""
    fields = {}
    for field in evidence.get("static_branch_fields") or []:
        if isinstance(field, Mapping):
            fields[(str(field.get("bucket")), str(field.get("name")))] = str(field.get("value"))
    if probe is not None and probe.get("static_branch") is True and probe.get("probe_value") is not None and (
        _probe_value_section(probe)
    ):
        fields[(_probe_value_section(probe), str(probe.get("name")))] = str(probe["probe_value"])
    return [{"bucket": bucket, "name": name, "value": value} for (bucket, name), value in fields.items()]


def branch_field_values(
    parent: Mapping[str, Any], evidence_sources: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Every value proven for a static-branch field in this chain, newest first.

    A field enters only through a static-branch value; the value that opened its guard before that
    (a function-guard or numeric retry recorded on the parent) is kept behind it.
    """
    branches: dict[tuple[str, str], list[str]] = {
        (str(row.get("bucket")), str(row.get("name"))): [str(value) for value in row.get("values") or []]
        for row in parent.get("branch_values") or [] if isinstance(row, Mapping)
    }
    earlier = {(field["bucket"], field["name"]): field["value"] for field in numeric_retry_fields(parent)}
    for source in evidence_sources:
        for field in static_branch_fields(source) if isinstance(source, Mapping) else []:
            key = (field["bucket"], field["name"])
            values = branches.get(key, [earlier[key]] if key in earlier else [])
            branches[key] = [field["value"], *(value for value in values if value != field["value"])]
    return [{"bucket": bucket, "name": name, "values": values} for (bucket, name), values in branches.items()]


def publish_branch_values(config: dict[str, Any], branches: Sequence[Mapping[str, Any]]) -> None:
    """Publish every proven branch value as the field's seeds, so the fuzz phase keeps reaching each branch."""
    for branch in branches:
        section = config.get(str(branch.get("bucket")))
        for row in section.get("data") or [] if isinstance(section, dict) else []:
            if isinstance(row, dict) and row.get("name") == branch.get("name"):
                row.pop("value", None)
                row["seeds"] = list(branch.get("values") or [])


def flipped_guard_keys(sources: Sequence[Mapping[str, Any]]) -> list[list[Any]]:
    """The function-guard keys any of `sources` already flipped, first seen first."""
    keys: list[list[Any]] = []
    for source in sources:
        for key in source.get("flipped_guard_keys") or [] if isinstance(source, Mapping) else []:
            if isinstance(key, (list, tuple)) and list(key) not in keys:
                keys.append(list(key))
    return keys


@dataclass(frozen=True)
class ProbePaths:
    root: Path
    generated_dir: Path
    generated_summary: Path
    config: Path
    config_mirror: Path
    replay: Path
    replay_mirror: Path


def probe_paths(*, run_dir: Path, config_dir: Path, version: str, probe_id: str) -> ProbePaths:
    """Return where one probe's exported, config, replay and mirror files live."""
    probe_root = run_dir / "versions" / str(version) / "probe" / probe_id
    return ProbePaths(
        root=probe_root,
        generated_dir=config_dir / "versions" / str(version) / "probe" / probe_id / "exported",
        generated_summary=probe_root / "generated_config_summary.json",
        config=config_dir / "versions" / str(version) / "probe" / probe_id / f"{probe_id}-config.json",
        config_mirror=probe_root / f"{probe_id}-config.json",
        replay=config_dir / "versions" / str(version) / "probe" / probe_id / f"{probe_id}-replay.json",
        replay_mirror=probe_root / f"{probe_id}-replay.json",
    )


def probe_request_row(
    probe_item: Mapping[str, Any],
    parent: dict[str, Any],
    *,
    replay_path: Path,
    config_root: Path,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Return ``(probe_row, probe_parent, method_transition)`` for sending one probe replay."""
    probe_seed = probe_item.get("seed") if isinstance(probe_item.get("seed"), Mapping) else {}
    probe_parent = parent
    method_transition = probe_seed.get("method_transition") == {"from": "GET", "to": "POST"}
    if method_transition:
        probe_parent = {**parent, "resolved_method": "POST"}
    probe_row = {
        "config_slug": replay_path.relative_to(config_root).with_suffix("").as_posix(),
        "hook_name": str(probe_item.get("hook_name") or parent["hook_name"]),
        "callback_id": str(probe_item.get("callback_id") or parent["callback_id"]),
        "entrypoint_type": str(probe_item.get("entrypoint_type") or parent["entrypoint_type"]),
        "resolved_method": str(probe_seed.get("resolved_method") or probe_seed.get("method") or parent["resolved_method"]),
        "seed_variant_id": str(probe_seed.get("seed_variant_id") or ""),
    }
    return probe_row, probe_parent, method_transition


def load_correlated_probe_artifacts(
    request_dir: Path,
    zend_dir: Path,
    artifact_name: str,
    probe_run_id: str,
) -> tuple[Path, Mapping[str, Any], Path, Mapping[str, Any]]:
    """Load the saved request/Zend pair, requiring both to belong to this probe run."""
    request_path = request_dir / artifact_name
    zend_paths = [path for path in filesystem_path(zend_dir).glob("*.json") if path.stem == request_path.stem]
    if Path(artifact_name).name != artifact_name or not filesystem_path(request_path).is_file() or len(zend_paths) != 1:
        raise OnlineLinkedError("PROBE_ARTIFACT_CORRELATION_FAILED")
    probe_request = json.loads(filesystem_path(request_path).read_text(encoding="utf-8-sig"))
    probe_zend = json.loads(filesystem_path(zend_paths[0]).read_text(encoding="utf-8-sig"))
    if (
        not isinstance(probe_request, Mapping)
        or not isinstance(probe_zend, Mapping)
        or str(probe_request.get("request_id") or "") != request_path.stem
        or str(probe_zend.get("request_id") or "") != request_path.stem
        or str(probe_request.get("legacy_run_id") or probe_request.get("run_id") or "") != probe_run_id
        or str(probe_zend.get("run_id") or probe_zend.get("legacy_run_id") or "") != probe_run_id
    ):
        raise OnlineLinkedError("PROBE_ARTIFACT_CORRELATION_FAILED")
    return request_path, probe_request, zend_paths[0], probe_zend
