"""PHUZZ static configs as the primary candidate source (spec 2026-12-18, sections 2, 4 and 6)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from filesystem_paths import filesystem_path
from online_linked.coordination.candidate_identity import _batch_candidate_identity


STATUS_VALUES = ("ok", "empty", "failed", "no_input")
# vendor/01-analyze-plugin.py names configs fuzzer-config.<hook without "wp_ajax_">[.<n>].json.
_CONFIG_NAME = re.compile(r"^fuzzer-config\.(?P<x>.+?)(?:\.(?P<n>\d+))?\.json$")
_SECTIONS = (("body_params", "body"), ("query_params", "query"), ("cookies", "cookie"))


@dataclass(frozen=True)
class StaticEndpoint:
    hook_name: str                    # "wp_ajax_x" | "wp_ajax_nopriv_x"
    target_path: str                  # "/wp-admin/admin-ajax.php"
    method: str                       # "GET" | "POST"
    method_origin: str                # always "inferred"
    params: tuple[tuple[str, str, bool], ...]  # (location, name, fixed); location in body/query/cookie; no "action"
    handler_functions: tuple[str, ...]


@dataclass(frozen=True)
class StaticResult:
    status: str                       # "ok" | "empty" | "failed" | "no_input"
    reason: str                       # "" for ok/empty
    endpoints: tuple[StaticEndpoint, ...]


def _failed(reason: str) -> StaticResult:
    return StaticResult("failed", reason, ())


def _read_status(config_dir: Path) -> tuple[str, str] | None:
    path = config_dir.with_name(config_dir.name + ".status.json")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return "failed", "BROKEN_STATUS_FILE"
    if not isinstance(value, dict):
        return "failed", "BROKEN_STATUS_FILE"
    return str(value.get("status") or ""), str(value.get("reason") or "")


def _methods(config: dict) -> list[str]:
    value = config.get("methods")
    values = [value] if isinstance(value, str) else list(value or [])
    return [str(item).upper() for item in values]


def _section_names(section: object) -> tuple[list[str], set[str]]:
    """Every name of a section (fixed, fuzz and data, in that order) and the fixed ones."""
    if not isinstance(section, dict):
        return [], set()
    names: list[str] = []
    for name in [*(section.get("fixed") or []), *(section.get("fuzz") or []),
                 *((row or {}).get("name") for row in section.get("data") or [] if isinstance(row, dict))]:
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names, {name for name in section.get("fixed") or [] if isinstance(name, str)}


def _action(config: dict) -> str:
    for row in (config.get("query_params") or {}).get("data") or []:
        if isinstance(row, dict) and row.get("name") == "action":
            return str(row.get("value") or "")
    return ""


def _hook_name(x: str, config: dict) -> str:
    # The file name went through safe_filename; the action keeps the real hook (nopriv_ is dropped from it).
    nopriv = x.startswith("nopriv_")
    action = _action(config) or (x[len("nopriv_"):] if nopriv else x)
    return "wp_ajax_" + ("nopriv_" if nopriv else "") + action


def load_static_result(config_dir: Path) -> StaticResult:
    """Read New-PhuzzOldConfigs' output; never raises for a missing, failed or broken generation."""
    config_dir = Path(config_dir)
    status = _read_status(config_dir)
    if status is None:
        return _failed("NO_STATUS_FILE")
    state, reason = status
    if state in ("failed", "no_input"):
        return StaticResult(state, reason, ())
    if state != "ok":
        return _failed(reason or f"UNKNOWN_STATUS:{state}")
    if not config_dir.is_dir():
        return _failed("NO_OUTPUT_DIR")

    try:
        handlers = json.loads((config_dir / "handlers.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        handlers = {}  # output from before handlers.json existed
    if not isinstance(handlers, dict):
        handlers = {}

    files = []
    for path in config_dir.glob("fuzzer-config.*.json"):
        match = _CONFIG_NAME.match(path.name)
        if match:
            files.append((match.group("x"), int(match.group("n") or 1), path))
    if not files:
        return StaticResult("empty", "", ())

    grouped: dict[str, dict] = {}
    for x, _, path in sorted(files, key=lambda item: (item[0], item[1])):
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return _failed(f"BROKEN_CONFIG:{path.name}")
        if not isinstance(config, dict):
            return _failed(f"BROKEN_CONFIG:{path.name}")
        hook = _hook_name(x, config)
        entry = grouped.setdefault(hook, {"methods": [], "params": {}, "functions": [], "target": ""})
        entry["methods"].extend(_methods(config))
        entry["target"] = entry["target"] or urlparse(str(config.get("target") or "")).path
        for key, location in _SECTIONS:
            names, fixed = _section_names(config.get(key))
            for name in names:
                # action routes admin-ajax: it is never a static param, in the query or the body.
                if location in ("query", "body") and name == "action":
                    continue
                entry["params"][(location, name)] = entry["params"].get((location, name), False) or name in fixed
        function = handlers.get(path.name)
        if isinstance(function, str) and function and function not in entry["functions"]:
            entry["functions"].append(function)

    endpoints = tuple(
        StaticEndpoint(
            hook_name=hook,
            target_path=entry["target"] or "/wp-admin/admin-ajax.php",
            method="POST" if "POST" in entry["methods"] else "GET",
            method_origin="inferred",
            params=tuple((location, name, fixed) for (location, name), fixed in entry["params"].items()),
            handler_functions=tuple(entry["functions"]),
        )
        for hook, entry in sorted(grouped.items())
    )
    return StaticResult("ok", "", endpoints)


def static_configs_hash(config_dir: Path) -> str:
    """sha256 of the status file and every file of the static output (names and bytes); a resume must match it."""
    config_dir = Path(config_dir)
    digest = hashlib.sha256()
    status = config_dir.with_name(config_dir.name + ".status.json")
    paths = ([status] if status.is_file() else []) + (sorted(p for p in config_dir.iterdir() if p.is_file())
                                                     if config_dir.is_dir() else [])
    for path in paths:
        digest.update(path.name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


# PHUZZ static only finds AJAX hooks (priv and nopriv); anything else is beyond its scope.
STATIC_SCOPE_PREFIX = "wp_ajax_"
_SEED_SECTION = {"body": "body", "query": "query_params", "cookie": "cookies"}


@dataclass
class MergeResult:
    items: list[dict]          # suggested_seeds rows to queue, each with "discovery_source" and "method_origin"
    unmatched_runtime: list[str] = field(default_factory=list)  # identities of runtime items lost; [] unless a bug


def in_static_scope(hook_name: str) -> bool:
    return str(hook_name or "").startswith(STATIC_SCOPE_PREFIX)


def static_param_keys(item: Mapping) -> list[tuple[str, str]]:
    return [(str(location), str(name)) for location, name in item.get("static_params") or []]


def _seed(item: Mapping) -> Mapping:
    seed = item.get("seed")
    return seed if isinstance(seed, Mapping) else {}


def _route(item: Mapping) -> str:
    seed = _seed(item)
    for value in (item.get("route"), item.get("rest_route"), seed.get("route"), seed.get("rest_route"),
                  seed.get("materialized_route")):
        if value:
            return str(value)
    return ""


def _method(item: Mapping) -> str:
    seed = _seed(item)
    return str(seed.get("resolved_method") or seed.get("method") or item.get("method") or "GET").upper()


def endpoint_key(item: Mapping) -> tuple[str, str, str]:
    """(method, url, hook_name): the endpoint, the unit every endpoint count uses.

    url is the target path plus the AJAX action or the REST route, so candidates of one endpoint that differ only
    by handler share a key.
    """
    seed = _seed(item)
    path = str(seed.get("path") or item.get("path") or "")
    route = _route(item)
    query = seed.get("query_params") if isinstance(seed.get("query_params"), Mapping) else {}
    if route:
        url = f"{path}?rest_route={route}"
    elif query.get("action"):
        url = f"{path}?action={query['action']}"
    else:
        url = path
    return _method(item), url, str(item.get("hook_name") or "")


def _runtime_method_origin(item: Mapping) -> str:
    # register_rest_route methods are declared by code; the AJAX init config's GET is only a starting value.
    return "declared" if _seed(item).get("route_declared_methods") else "default"


def _same_endpoint(endpoint: StaticEndpoint, item: Mapping) -> bool:
    seed = _seed(item)
    if str(item.get("hook_name") or "") != endpoint.hook_name or str(seed.get("path") or "") != endpoint.target_path:
        return False
    return _runtime_method_origin(item) == "default" or _method(item) == endpoint.method


def _set_method(seed: dict, method: str) -> None:
    seed["method"] = method
    seed["resolved_method"] = method
    seed["candidate_methods"] = [method]
    seed["seed_variant_id"] = method.lower()


def _add_static_params(seed: dict, endpoint: StaticEndpoint) -> None:
    """Add each static param missing at its own location; a runtime row (minted nonce) at that location wins."""
    fixed_params = list(seed.get("fixed_params") or [])
    fuzzable_params = list(seed.get("fuzzable_params") or [])
    for location, name, fixed in endpoint.params:
        key = _SEED_SECTION[location]
        values = dict(seed.get(key) or {}) if isinstance(seed.get(key), Mapping) else {}
        if name in values:
            continue
        values[name] = "fuzz"
        seed[key] = values
        target = fixed_params if fixed else fuzzable_params
        if name not in target:
            target.append(name)
    seed["fixed_params"] = fixed_params
    seed["fuzzable_params"] = fuzzable_params


def _static_fields(item: dict, endpoint: StaticEndpoint, source: str) -> dict:
    item["discovery_source"] = source
    item["method_origin"] = endpoint.method_origin
    item["static_params"] = [[location, name] for location, name, _ in endpoint.params]
    item["static_handler_functions"] = list(endpoint.handler_functions)
    return item


def _static_seed(endpoint: StaticEndpoint) -> dict:
    nopriv = endpoint.hook_name.startswith("wp_ajax_nopriv_")
    action = endpoint.hook_name[len("wp_ajax_nopriv_" if nopriv else "wp_ajax_"):]
    auth_mode = "unauth-capable" if nopriv else "authenticated"
    seed: dict[str, Any] = {
        "path": endpoint.target_path, "body": {}, "query_params": {"action": action}, "cookies": {},
        "fixed_params": ["action"], "fuzzable_params": [], "auth_mode": auth_mode, "method_status": "resolved",
        "entrypoint_type": "ajax_unauthenticated" if nopriv else "ajax_authenticated",
        "content_type": "application/x-www-form-urlencoded",
    }
    _set_method(seed, endpoint.method)
    _add_static_params(seed, endpoint)
    return seed


def merge_sources(static: Sequence[StaticEndpoint], runtime_items: Sequence[Mapping],
                  registry: Mapping, *, plugin_slug: str) -> MergeResult:
    """One candidate per endpoint and handler (spec 2026-12-18 section 4); static-only items go last."""
    runtime = [copy.deepcopy(dict(item)) for item in runtime_items if isinstance(item, Mapping)]
    registrations = [row for row in (registry or {}).get("registrations") or [] if isinstance(row, Mapping)]
    merged: list[dict] = []
    for item in runtime:
        item["runtime_identity"] = _batch_candidate_identity(item, plugin_slug)
        match = next((endpoint for endpoint in static if isinstance(item.get("seed"), Mapping)
                      and _same_endpoint(endpoint, item)), None)
        if match is None:
            item["discovery_source"] = "runtime"
            item["method_origin"] = _runtime_method_origin(item)
        else:
            seed = dict(item["seed"])
            _set_method(seed, match.method)
            _add_static_params(seed, match)
            item["seed"] = seed
            item["registration"] = "registered_at_start"
            _static_fields(item, match, "static+runtime")
        merged.append(item)

    static_only: list[dict] = []
    for endpoint in static:
        handled = {str(item.get("callback_id") or "") for item in runtime
                   if str(item.get("hook_name") or "") == endpoint.hook_name}
        matched = any(item.get("discovery_source") == "static+runtime" and _same_endpoint(endpoint, item)
                      for item in merged)
        # DHRM saw the hook: a registered callback the runtime seeds left out still gets the static seed.
        registered = [str(row.get("callback_id") or "") for row in registrations
                      if row.get("hook_name") == endpoint.hook_name and row.get("callback_id")]
        extra = [callback for callback in dict.fromkeys(registered) if callback not in handled]
        for callback_id in extra:
            item = {"hook_name": endpoint.hook_name, "callback_id": callback_id, "seed": _static_seed(endpoint),
                    "registration": "registered_at_start"}
            merged.append(_static_fields(item, endpoint, "static+runtime"))
        if not matched and not extra:
            item = {"hook_name": endpoint.hook_name, "callback_id": "", "seed": _static_seed(endpoint)}
            static_only.append(_static_fields(item, endpoint, "static"))

    items: list[dict] = []
    seen: set[str] = set()
    for item in merged + static_only:
        identity = _batch_candidate_identity(item, plugin_slug)
        if identity in seen:
            continue
        seen.add(identity)
        items.append(item)
    kept = {item.get("runtime_identity") for item in items}
    lost = [item["runtime_identity"] for item in runtime if item["runtime_identity"] not in kept]
    return MergeResult(items=items, unmatched_runtime=lost)


_CONFIG_SECTION = {"body": "body_params", "query": "query_params", "cookie": "cookies"}


def restore_static_params(child_config: dict, parent_config: Mapping, keys: Sequence) -> list[tuple[str, str]]:
    """Put back each static param a rebuilt child config dropped, with the parent's row and fuzz/fixed role.

    Zend rebuilds a child from the params it saw read, so a static param never read would vanish; spec section 6
    keeps every static param in every version. Returns the (location, name) keys added.
    """
    added: list[tuple[str, str]] = []
    for location, name in [(str(key[0]), str(key[1])) for key in keys or []]:
        section_key = _CONFIG_SECTION.get(location)
        parent_section = parent_config.get(section_key) if section_key else None
        if not isinstance(parent_section, Mapping):
            continue
        row = next((row for row in parent_section.get("data") or []
                    if isinstance(row, Mapping) and row.get("name") == name), None)
        if row is None:
            continue
        section = child_config.get(section_key)
        if not isinstance(section, dict):
            section = {"data": [], "fixed": [], "fuzz": [], "weight": parent_section.get("weight", 1)}
            child_config[section_key] = section
        data = section.setdefault("data", [])
        if any(isinstance(existing, Mapping) and existing.get("name") == name for existing in data):
            # A child rebuilt from Zend reads fixes a param sent but not read yet (a whitelist before it, say);
            # the static param keeps its fuzz role, or the "parent fixed stays fixed" rule fixes it for good.
            selectors = {name, re.escape(name)}
            if selectors & set(parent_section.get("fuzz") or []):
                fixed = section.get("fixed") or []
                section["fixed"] = [item for item in fixed if item not in selectors]
                fuzz = section.setdefault("fuzz", [])
                if not selectors & set(fuzz):
                    fuzz.append(re.escape(name))
            continue
        data.append(copy.deepcopy(dict(row)))
        for role in ("fixed", "fuzz"):
            if name in (parent_section.get(role) or []):
                names = section.setdefault(role, [])
                if name not in names:
                    names.append(name)
        added.append((location, name))
    return added


FALLBACK_DIR = "fallback-configs"


def _static_config_files(config_dir: Path) -> dict[str, list[Path]]:
    """Hook name -> its PHUZZ old config files; empty unless the generation succeeded."""
    if load_static_result(config_dir).status != "ok":
        return {}
    files: dict[str, list[Path]] = {}
    for path in sorted(Path(config_dir).glob("fuzzer-config.*.json")):
        match = _CONFIG_NAME.match(path.name)
        if match:
            files.setdefault(_hook_name(match.group("x"), json.loads(path.read_text(encoding="utf-8"))), []).append(path)
    return files


def export_static_fallback(batch_state_path: Path, static_dir: Path) -> list[dict]:
    """Copy, byte for byte, the PHUZZ old configs of each static hook the run exported no config for.

    They go to fallback-configs/, never final-configs/: the run did not prove them. final-config-summary.json
    lists them under static_fallback with why the run has no config of its own, so the result is never
    below PHUZZ old. A rerun rewrites the folder.
    """
    batch_dir = Path(batch_state_path).parent
    batch = json.loads(filesystem_path(batch_state_path).read_text(encoding="utf-8-sig"))
    summary_path = batch_dir / "final-config-summary.json"
    summary = json.loads(filesystem_path(summary_path).read_text(encoding="utf-8-sig"))
    exported = {row.get("hook_name") for row in summary.get("candidates") or []
                if isinstance(row, Mapping) and row.get("selected_version") is not None}
    reasons: dict[Any, str] = {}
    for row in batch.get("candidates") or []:
        if isinstance(row, Mapping):
            reasons.setdefault(row.get("hook_name"), str(row.get("terminal_reason") or row.get("terminal_status") or ""))
    pending = {(row.get("item") or {}).get("hook_name") for row in batch.get("pending_candidates") or []
               if isinstance(row, Mapping) and isinstance(row.get("item"), Mapping)}
    folder = batch_dir / FALLBACK_DIR
    for stale in filesystem_path(folder).glob("*.json") if filesystem_path(folder).is_dir() else ():
        stale.unlink()
    rows = []
    for hook, paths in sorted(_static_config_files(static_dir).items()):
        if hook in exported:
            continue
        filesystem_path(folder).mkdir(parents=True, exist_ok=True)
        configs = []
        for path in paths:
            content = path.read_bytes()
            filesystem_path(folder / path.name).write_bytes(content)
            configs.append({"config_path": str(folder / path.name), "source_config_path": str(path),
                            "sha256": hashlib.sha256(content).hexdigest()})
        rows.append({"hook_name": hook,
                     "reason": reasons.get(hook) or ("NOT_STARTED" if hook in pending else "NOT_RUN"),
                     "configs": configs})
    summary["static_fallback"] = rows
    filesystem_path(summary_path).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if rows:
        print(f"Static fallback configs (PHUZZ old, not proven by this run): {folder} "
              f"({sum(len(row['configs']) for row in rows)} files, {len(rows)} hooks)")
    return rows
