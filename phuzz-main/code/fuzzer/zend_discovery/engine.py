from __future__ import annotations

import hashlib
import json
import re
import zipfile
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from seed_generation.parameters.parameter_seeds import build_enriched_parameters
from instrumentation.zend.rest.runtime import normalize_rest_parameter_events


PASS = "PASS"
BLOCKED = "BLOCKED"
FAILED = "FAILED"
SKIPPED = "SKIPPED"
BLOCKED_UNSAFE_AUTO_PROBE = "BLOCKED_UNSAFE_AUTO_PROBE"
BLOCKED_NEEDS_RECIPE = "BLOCKED_NEEDS_RECIPE"
READ_ACTION = re.compile(r"(?:get|list|fetch|search|load|view)", re.IGNORECASE)
PERSISTENCE_FORBIDDEN_KEY = re.compile(r"(?:authorization|cookie|password|secret|token|pass2)", re.IGNORECASE)
_DIRECT_RUNTIME_SOURCES = {"GET", "POST", "REQUEST", "COOKIE"}
_VALUE_OR_GUARD_OPERATIONS = {"empty", "isset", "null_coalesce", "read"}


def _direct_parameter_name(path: Any) -> str:
    """Return the query/form key PHP rebuilds into ``path`` (``a[b][0]``), or "" if none.

    A one-element path is already a key, including a normalized ``["a[b]"]`` row.
    """
    if not isinstance(path, list) or not path or not isinstance(path[0], str):
        return ""
    if len(path) == 1:
        return path[0]
    segments = [path[0]] + [
        str(item) if isinstance(item, int) and not isinstance(item, bool) else item
        for item in path[1:]
    ]
    if any(not isinstance(item, str) or not item or "[" in item or "]" in item for item in segments):
        return ""
    return segments[0] + "".join(f"[{item}]" for item in segments[1:])


def _bucket_has_key(values: Any, name: str) -> bool:
    """Return whether a request bucket holds ``name``; artifacts store parsed ``a[b]`` as nested."""
    if not isinstance(values, Mapping):
        return False
    if name in values:
        return True
    value: Any = values
    for part in [part for part in re.split(r"\[|\]", name) if part]:
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return False
    return True


def _safe_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def canonical_identity(candidate: Mapping[str, Any]) -> dict[str, Any]:
    entrypoint_type = str(candidate.get("entrypoint_type") or candidate.get("kind") or "").lower()
    if entrypoint_type in {"ajax", "admin-post", "admin_post"}:
        dispatch_identity: dict[str, Any] = {
            "dispatcher": entrypoint_type,
            "action": str(candidate.get("action") or ""),
        }
    elif entrypoint_type == "rest":
        dispatch_identity = {
            "namespace": str(candidate.get("namespace") or ""),
            "route_pattern": str(candidate.get("route_pattern") or candidate.get("route") or ""),
            "endpoint_definition_index": candidate.get("endpoint_definition_index"),
            "materialized_route": str(candidate.get("materialized_route") or candidate.get("route") or ""),
        }
    else:
        dispatch_identity = {
            "path": str(candidate.get("path") or candidate.get("route") or ""),
            "fixed_selectors": candidate.get("fixed_selectors", {}),
        }
    return {
        "plugin_slug": str(candidate.get("plugin_slug") or ""),
        "entrypoint_type": entrypoint_type,
        "dispatch_identity": dispatch_identity,
        "callback_identity": str(candidate.get("callback_id") or ""),
        "resolved_method": _candidate_method(candidate),
        "auth_variant": _candidate_auth_variant(candidate, entrypoint_type),
    }


def canonical_identity_id(candidate: Mapping[str, Any]) -> str:
    encoded = json.dumps(canonical_identity(candidate), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def resolve_request_transport(
    name: str,
    *,
    request_method: str,
    request_params: Mapping[str, Any],
    headers: Mapping[str, Any],
) -> tuple[str, str] | None:
    """Resolve a value-free REQUEST read to one canonical HTTP transport."""
    query_params = request_params.get("query_params") if isinstance(request_params, Mapping) else None
    body_params = request_params.get("body_params") if isinstance(request_params, Mapping) else None
    in_query = _bucket_has_key(query_params, name)
    in_body = _bucket_has_key(body_params, name)
    if in_query and in_body:
        return None
    if in_query:
        return ("GET", "query")
    if in_body:
        return ("POST", "form")

    method = str(request_method or "").upper()
    if method == "GET":
        return ("GET", "query")
    if method == "POST":
        content_type = ""
        for key, value in headers.items() if isinstance(headers, Mapping) else ():
            if str(key).lower() == "content-type":
                content_type = str(value or "").split(";", 1)[0].strip().lower()
                break
        if content_type in {"application/x-www-form-urlencoded", "multipart/form-data"}:
            return ("POST", "form")
    return None


def is_wordpress_auth_cookie(name: str) -> bool:
    """A login cookie WordPress core reads inside callbacks; same rule as fuzzer.py's _without_auth_cookies."""
    return name.startswith("wordpress_") and name != "wordpress_test_cookie"


OVERRIDE_FILE = "99-wordpress.php"
# Fields the referer override reads by its own name; `nonce` (a plugin's query_arg) is not dropped yet.
OVERRIDE_NONCE_FIELDS = frozenset({"_ajax_nonce", "_wpnonce"})


def is_override_nonce_read(event: Mapping[str, Any]) -> bool:
    """A read of `_ajax_nonce`/`_wpnonce` made by the WordPress referer override, not by the plugin."""
    file = event.get("file")
    if not isinstance(file, str) or file.replace("\\", "/").rsplit("/", 1)[-1] != OVERRIDE_FILE:
        return False
    return _direct_parameter_name(event.get("path")) in OVERRIDE_NONCE_FIELDS


HARNESS_ROOT = "/var/www/fuzzer/"


def access_operation(event: Mapping[str, Any]) -> str:
    """The event's operation, or "" for a `??` in the harness's own files.

    uopz_hook_wp.php uses `??` on its own arrays, and a stale Zend mark can name them $_GET keys.
    """
    operation = str(event.get("operation") or "").strip().lower()
    if operation == "null_coalesce" and str(event.get("file") or "").startswith(HARNESS_ROOT):
        return ""
    return operation


def _rest_guard_events(zend_artifact: Mapping[str, Any], canonical_callback: str) -> list[Mapping[str, Any]]:
    """Attributed isset/empty/`??` on REST input; the extension exports only plain reads for REST."""
    events = zend_artifact.get("events")
    guards: list[Mapping[str, Any]] = []
    for event in events if isinstance(events, list) else []:
        source = str(event.get("source") or "").upper() if isinstance(event, Mapping) else ""
        if (
            source not in {"REST", "POST"}
            or str(event.get("operation") or "").lower() not in _VALUE_OR_GUARD_OPERATIONS - {"read"}
            # A stale Zend mark can name the harness's own arrays REST input.
            or str(event.get("file") or "").startswith(HARNESS_ROOT)
            # isset($request['k']) makes WordPress check its own arrays; that says nothing about where k is sent.
            or str(event.get("file") or "").endswith("/class-wp-rest-request.php")
        ):
            continue
        context = event.get("callback_context")
        if (
            isinstance(context, Mapping)
            and context.get("attributed") is True
            and context.get("root_callback") == canonical_callback
        ):
            # get_body_params() of an empty body is the empty $_POST itself, so Zend names it POST.
            path = event.get("path")
            guards.append(event if source == "REST" else {
                **event, "path": ["POST", *(path if isinstance(path, list) else [])],
            })
    return guards


def _runtime_parameter_operations(
    parameter: Mapping[str, Any],
    zend_artifact: Mapping[str, Any],
    *,
    canonical_callback: str,
    helper_depth: int,
    skip_override_nonce_reads: bool = False,
) -> set[str] | None:
    """Return operations proven by attributed raw events, or summary fallback for legacy direct rows."""
    summary_forms = parameter.get("access_forms")
    summary_operations = {
        str(value).strip().lower()
        for value in summary_forms
        if str(value).strip()
    } if isinstance(summary_forms, list) else set()
    events = zend_artifact.get("events")
    if not isinstance(events, list) or not events:
        if helper_depth == 0 and not summary_operations:
            return {"read"}
        return summary_operations if helper_depth == 0 else None
    name = _direct_parameter_name(parameter.get("path"))
    source = str(parameter.get("source") or "").upper()
    operations: set[str] = set()
    for event in events:
        if not isinstance(event, Mapping) or str(event.get("source") or "").upper() != source:
            continue
        # Events keep the Zend path ["a", "b"]; a normalized row names it "a[b]".
        if not name or _direct_parameter_name(event.get("path")) != name:
            continue
        if skip_override_nonce_reads and is_override_nonce_read(event):
            continue
        context = event.get("callback_context")
        if not isinstance(context, Mapping) or context.get("attributed") is not True:
            continue
        if str(context.get("root_callback") or "") != canonical_callback:
            continue
        try:
            event_depth = int(context.get("depth"))
        except (TypeError, ValueError):
            continue
        if event_depth != helper_depth:
            continue
        operation = access_operation(event)
        if operation:
            operations.add(operation)
    return operations


def _runtime_request_contains(
    name: str,
    source: str,
    *,
    request_method: str,
    request_params: Mapping[str, Any],
    headers: Mapping[str, Any],
) -> bool:
    resolved_source = source
    if source == "REQUEST":
        resolved = resolve_request_transport(
            name,
            request_method=request_method,
            request_params=request_params,
            headers=headers,
        )
        if resolved is None:
            return False
        resolved_source = resolved[0]
    if resolved_source == "COOKIE":
        values = request_params.get("cookies")
        if isinstance(values, Mapping):
            return name in values
        return isinstance(values, (list, tuple, set)) and name in values
    bucket = {"GET": "query_params", "POST": "body_params"}.get(resolved_source)
    values = request_params.get(bucket) if bucket else None
    return _bucket_has_key(values, name)


def _runtime_request_details(uopz_artifact: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    request_params = uopz_artifact.get("request_params")
    request_params = request_params if isinstance(request_params, Mapping) else {}
    headers = uopz_artifact.get("headers")
    if not isinstance(headers, Mapping):
        headers = request_params.get("headers")
    headers = headers if isinstance(headers, Mapping) else {}
    return request_params, headers


def _runtime_request_is_form(
    uopz_artifact: Mapping[str, Any],
    request_params: Mapping[str, Any],
    headers: Mapping[str, Any],
) -> bool:
    """PHP fills $_POST only for form bodies; a JSON request leaves it empty."""
    content_type = next(
        (value for key, value in headers.items() if str(key).lower() == "content-type"), None,
    ) or uopz_artifact.get("content_type") or uopz_artifact.get("request_content_type") or request_params.get("content_type")
    return str(content_type or "").split(";", 1)[0].strip().lower() in {
        "application/x-www-form-urlencoded", "multipart/form-data",
    }


def runtime_parameter_is_accepted(
    parameter: Mapping[str, Any],
    uopz_artifact: Mapping[str, Any],
    zend_artifact: Mapping[str, Any],
    *,
    canonical_callback: str,
    request_method: str,
    operations: set[str] | None = None,
    request_has_key: bool | None = None,
    accept_absent_key: bool = False,
) -> bool:
    """Require a correlated read/guard access and its key in the matching request bucket.

    With ``accept_absent_key`` (AJAX), an attributed access on an explicit GET/POST
    transport is accepted without the key; POST still needs a POST trace.
    """
    source = str(parameter.get("source") or "").upper()
    path = parameter.get("path")
    try:
        helper_depth = int(parameter.get("helper_depth"))
        observed_count = int(parameter.get("observed_count"))
    except (TypeError, ValueError):
        return False
    name = _direct_parameter_name(path)
    if (
        source not in _DIRECT_RUNTIME_SOURCES
        or (source == "COOKIE" and len(path) != 1)
        or not name
    ):
        return False
    if helper_depth < 0 or observed_count < 1:
        return False
    if operations is None:
        operations = _runtime_parameter_operations(
            parameter,
            zend_artifact,
            canonical_callback=canonical_callback,
            helper_depth=helper_depth,
        )
    if not operations or not operations.intersection(_VALUE_OR_GUARD_OPERATIONS):
        return False
    request_params, request_headers = _runtime_request_details(uopz_artifact)
    if accept_absent_key and source != "COOKIE":
        transport = source
        if source == "REQUEST":
            resolved = resolve_request_transport(
                name, request_method=request_method,
                request_params=request_params, headers=request_headers,
            )
            transport = resolved[0] if resolved is not None else ""
        if transport == "GET" or (
            transport == "POST" and str(request_method or "").upper() == "POST"
            and _runtime_request_is_form(uopz_artifact, request_params, request_headers)
        ):
            return True
    if request_has_key is None:
        request_has_key = _runtime_request_contains(
            name,
            source,
            request_method=request_method,
            request_params=request_params,
            headers=request_headers,
        )
    return request_has_key or (
        helper_depth == 0
        and not zend_artifact.get("events")
        and not parameter.get("access_forms")
    )


def correlate_pass1_artifact(
    candidate: Mapping[str, Any],
    artifact: Mapping[str, Any],
    *,
    legacy_run_id: str,
    pass1_request_id: str,
    plugin_slug: str,
) -> dict[str, Any] | None:
    identity = canonical_identity(candidate)
    artifact_legacy_run_id = artifact.get("legacy_run_id", artifact.get("run_id"))
    artifact_identity_id = str(artifact.get("canonical_identity_id") or "")
    artifact_callback_id = str(artifact.get("callback_id") or "")
    artifact_auth_variant = str(artifact.get("auth_variant") or "")
    if (
        artifact_legacy_run_id != legacy_run_id
        or artifact.get("request_id") != pass1_request_id
        or artifact.get("compat_request_id_matches") is False
        or artifact.get("target_plugin") != plugin_slug
        or identity["plugin_slug"] != plugin_slug
        or (artifact_identity_id and artifact_identity_id != canonical_identity_id(candidate))
        or (artifact_callback_id and artifact_callback_id != identity["callback_identity"])
        or str(artifact.get("http_method") or "").upper() != identity["resolved_method"]
        or (artifact_auth_variant and artifact_auth_variant != identity["auth_variant"])
        or identity["auth_variant"] == "unresolved"
        or not _callback_executed(dict(artifact), identity["callback_identity"])
    ):
        return None
    return artifact if isinstance(artifact, dict) else dict(artifact)


def rest_runtime_block_reason(
    zend_artifact: Mapping[str, Any],
    canonical_callback: str,
) -> str:
    """Return the stable reason a REST Zend artifact cannot prove runtime input."""
    loading = zend_artifact.get("target_loading")
    if not isinstance(loading, Mapping):
        return "zend_target_loading_incomplete"
    if loading.get("load_status") not in {"loaded", "partially_loaded"}:
        return "zend_target_loading_incomplete"
    try:
        file_target_count = int(loading.get("file_target_count") or 0)
        rejected_count = int(loading.get("rejected_count") or 0)
        capacity_exhausted_count = int(loading.get("capacity_exhausted_count") or 0)
        dropped_event_count = int(zend_artifact.get("dropped_event_count") or 0)
    except (TypeError, ValueError):
        return "zend_target_loading_incomplete"
    loaded_callbacks = loading.get("loaded_callbacks")
    if file_target_count < 1 or not isinstance(loaded_callbacks, list) or canonical_callback not in loaded_callbacks:
        return "zend_target_callback_not_loaded"
    if rejected_count > 0 or capacity_exhausted_count > 0:
        return "zend_target_loading_partial"
    if dropped_event_count > 0:
        return "zend_event_buffer_overflow"
    return ""


def normalize_runtime_evidence(
    candidate: Mapping[str, Any],
    uopz_artifact: Mapping[str, Any],
    zend_artifact: Mapping[str, Any],
    registry: Mapping[str, Any],
    *,
    skip_override_nonce_reads: bool = False,
) -> list[dict[str, Any]]:
    """Return direct, value-free runtime evidence with complete Pass 1 correlation."""
    identity = canonical_identity(candidate)
    proof = correlate_pass1_artifact(
        candidate,
        uopz_artifact,
        legacy_run_id=str(candidate.get("legacy_run_id") or ""),
        pass1_request_id=str(candidate.get("pass1_request_id") or ""),
        plugin_slug=identity["plugin_slug"],
    )
    callback_map = _callback_map(registry)
    canonical_callback = str(callback_map.get(identity["callback_identity"]) or "")
    loading = zend_artifact.get("target_loading") if isinstance(zend_artifact.get("target_loading"), Mapping) else {}
    if (
        proof is None
        or registry.get("schema_version") != 1
        or not canonical_callback
        or str(zend_artifact.get("request_id") or "") != str(candidate.get("pass1_request_id") or "")
        or loading.get("load_status") not in {"loaded", "partially_loaded"}
        or _safe_int(loading.get("file_target_count")) < 1
    ):
        return []
    zend_run_id = str(zend_artifact.get("run_id") or "")
    if zend_run_id and zend_run_id != str(candidate.get("legacy_run_id") or ""):
        return []
    zend_method = str(zend_artifact.get("request_method") or zend_artifact.get("method") or "").upper()
    if zend_method and zend_method != str(identity["resolved_method"]).upper():
        return []
    fixed = candidate.get("fixed_bootstrap") if isinstance(candidate.get("fixed_bootstrap"), Mapping) else {}
    if identity["entrypoint_type"] == "rest":
        if rest_runtime_block_reason(zend_artifact, canonical_callback):
            return []
        return normalize_rest_parameter_events(
            candidate,
            zend_artifact,
            uopz_artifact=uopz_artifact,
            canonical_callback=canonical_callback,
            fixed_bootstrap=fixed,
            guard_events=_rest_guard_events(zend_artifact, canonical_callback),
        )
    summaries = zend_artifact.get("callback_summaries")
    if not isinstance(summaries, list):
        return []
    matched = [summary for summary in summaries if isinstance(summary, Mapping) and summary.get("callback") == canonical_callback]
    if len(matched) != 1:
        return []
    parameters = matched[0].get("unique_parameters")
    if not isinstance(parameters, list):
        return []
    request_params, request_headers = _runtime_request_details(uopz_artifact)
    normalized: list[dict[str, Any]] = []
    for parameter in parameters:
        if not isinstance(parameter, Mapping):
            continue
        source = str(parameter.get("source") or "").upper()
        runtime_source = source
        path = parameter.get("path")
        try:
            helper_depth = int(parameter.get("helper_depth"))
            observed_count = int(parameter.get("observed_count"))
        except (TypeError, ValueError):
            continue
        name = _direct_parameter_name(path)
        if (
            not name
            or source not in _DIRECT_RUNTIME_SOURCES
            or (source == "COOKIE" and (len(path) != 1 or is_wordpress_auth_cookie(name)))
            or observed_count < 1
            or path[0] in fixed
        ):
            continue
        configured_cookie_names = candidate.get("configured_cookie_names")
        if (
            source == "COOKIE"
            and not candidate.get("probe_variant")
            and isinstance(configured_cookie_names, (set, frozenset))
            and path[0] in configured_cookie_names
        ):
            continue
        operations = _runtime_parameter_operations(
            parameter,
            zend_artifact,
            canonical_callback=canonical_callback,
            helper_depth=helper_depth,
            skip_override_nonce_reads=skip_override_nonce_reads,
        )
        if operations is None:
            continue
        if not operations.intersection(_VALUE_OR_GUARD_OPERATIONS):
            continue
        location = {"GET": "query", "POST": "form", "COOKIE": "cookie"}.get(source)
        if source == "REQUEST":
            request_headers = dict(request_headers)
            content_type = uopz_artifact.get("content_type") or uopz_artifact.get("request_content_type")
            if not content_type:
                content_type = request_params.get("content_type")
            if content_type and not any(str(key).lower() == "content-type" for key in request_headers):
                request_headers["Content-Type"] = content_type
            resolved = resolve_request_transport(
                name,
                request_method=zend_method or str(identity["resolved_method"]),
                request_params=request_params,
                headers=request_headers,
            )
            if resolved is None:
                continue
            source, location = resolved
        elif source not in {"GET", "POST", "COOKIE"}:
            continue
        request_has_key = _runtime_request_contains(
            name,
            source,
            request_method=zend_method or str(identity["resolved_method"]),
            request_params=request_params,
            headers=request_headers,
        )
        accept_absent_key = identity["entrypoint_type"] == "ajax"
        accepted = runtime_parameter_is_accepted(
            {**parameter, "source": source},
            uopz_artifact,
            zend_artifact,
            canonical_callback=canonical_callback,
            request_method=zend_method or str(identity["resolved_method"]),
            operations=operations,
            request_has_key=request_has_key,
            accept_absent_key=accept_absent_key,
        )
        row = {
            "name": name,
            "path": [name],
            "source": source,
            "location": location,
            "helper_depth": helper_depth,
            "observed_count": observed_count,
            "evidence_kind": "zend_runtime",
            "fuzzable": accepted,
            "run_id": str(candidate.get("legacy_run_id") or ""),
            "request_id": str(candidate.get("pass1_request_id") or ""),
            "plugin_slug": identity["plugin_slug"],
            "callback_id": identity["callback_identity"],
            "canonical_callback": canonical_callback,
            "request_method": zend_method,
        }
        if accepted and (runtime_source == "REQUEST" or "read" not in operations):
            row["access_forms"] = sorted(operations)
        if not accepted:
            row.update({
                "candidate_status": "pending_probe",
                "candidate_reason": (
                    "method_transition_required"
                    if accept_absent_key and source == "POST"
                    and str(zend_method or identity["resolved_method"]).upper() != "POST"
                    else "form_transport_required" if accept_absent_key and source == "POST"
                    else "request_key_missing" if "read" in operations and not request_has_key
                    else "guard_without_correlated_read"
                ),
                "access_forms": sorted(operations),
            })
        normalized.append(row)
    return sorted(normalized, key=lambda item: (item["source"], item["name"]))


def prepare_callback_registry(registry: Mapping[str, Any], plugin_slug: str) -> dict[str, Any]:
    registrations: list[dict[str, str]] = []
    for callback_id, raw in _registered(dict(registry)).items():
        if not isinstance(raw, Mapping) or not _target_owned(dict(raw), plugin_slug):
            continue
        canonical = _canonical_php_callback(raw, callback_id)
        if not canonical or not _zend_callback_name_supported(canonical):
            continue
        registrations.append(
            {
                "callback_id": str(raw.get("callback_id") or callback_id),
                "hook_name": str(raw.get("hook_name") or ""),
                "callback": str(raw.get("callback_repr") or canonical),
                "canonical_callback": canonical,
                "callback_type": _php_callable_type(raw, canonical),
                "wordpress_callback_type": str(raw.get("type") or raw.get("callback_type") or ""),
            }
        )
    callback_map = {row["callback_id"]: row["canonical_callback"] for row in registrations}
    return {
        "schema_version": 1,
        "plugin_slug": plugin_slug,
        "callback_map": callback_map,
        "registrations": registrations,
    }


def _zend_callback_name_supported(name: str) -> bool:
    """Mirror the opcode extension's callback-name grammar."""
    return re.fullmatch(r"[A-Za-z0-9_\\]+(?:::[A-Za-z0-9_\\]+)?", name) is not None


def _canonical_php_callback(raw: Mapping[str, Any], callback_id: str) -> str:
    class_name = str(raw.get("class_name") or "").strip()
    method_name = str(raw.get("method_name") or "").strip()
    if class_name and method_name:
        return f"{class_name}::{method_name}"
    return str(
        raw.get("canonical_callback")
        or raw.get("callback_repr")
        or raw.get("callback_name")
        or raw.get("function_name")
        or callback_id
    ).strip()


def _php_callable_type(raw: Mapping[str, Any], canonical: str) -> str:
    if str(raw.get("class_name") or "") and str(raw.get("method_name") or ""):
        return "static_method" if bool(raw.get("is_static")) else "object_method"
    if "::" in canonical:
        return "static_method"
    return "function"


def _callback_map(registry: Mapping[str, Any]) -> dict[str, str]:
    direct = registry.get("callback_map")
    if isinstance(direct, Mapping):
        return {str(key): str(value) for key, value in direct.items() if str(key) and str(value)}
    rows = registry.get("registrations")
    if not isinstance(rows, list):
        return {}
    mapped: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        callback_id = str(row.get("callback_id") or "").strip()
        canonical = str(row.get("canonical_callback") or "").strip()
        if callback_id and canonical:
            mapped[callback_id] = canonical
    return mapped


def enrich_current_run(
    candidate: Mapping[str, Any],
    callback: Mapping[str, Any],
    artifact: Mapping[str, Any],
    extractor: Any,
) -> dict[str, Any]:
    identity = canonical_identity(candidate)
    legacy_run_id = str(candidate.get("legacy_run_id") or "")
    pass1_request_id = str(candidate.get("pass1_request_id") or "")
    proof = (
        correlate_pass1_artifact(
            candidate,
            artifact,
            legacy_run_id=legacy_run_id,
            pass1_request_id=pass1_request_id,
            plugin_slug=identity["plugin_slug"],
        )
        if legacy_run_id and pass1_request_id
        else None
    )
    if str(callback.get("callback_id") or "") != identity["callback_identity"]:
        return {
            **identity,
            "canonical_identity_id": canonical_identity_id(candidate),
            "legacy_run_id": legacy_run_id,
            "pass1_request_id": pass1_request_id,
            "parameters": [],
            "blocked_parameters": [],
            "probe_replay_allowed": False,
            "final_fuzz_export_allowed": False,
            "source_resolution_status": "unresolved",
        }
    parameters, blocked = build_enriched_parameters(
        candidate,
        callback,
        proof or {},
        extractor,
        valid_pass1_proof=proof is not None,
    )
    result = {
        **identity,
        "canonical_identity_id": canonical_identity_id(candidate),
        "legacy_run_id": legacy_run_id,
        "pass1_request_id": pass1_request_id,
        "parameters": parameters,
        "blocked_parameters": blocked,
        "probe_replay_allowed": proof is not None,
        "final_fuzz_export_allowed": any(item["fuzzable"] for item in parameters),
        "source_resolution_status": "resolved" if any(item["fuzzable"] for item in parameters) else "unresolved",
    }
    return result


def _candidate_method(candidate: Mapping[str, Any]) -> str:
    method = candidate.get("resolved_method") or candidate.get("method")
    if not method:
        methods = candidate.get("methods")
        method = methods[0] if isinstance(methods, list) and methods else ""
    return str(method).upper()


def _candidate_auth_variant(candidate: Mapping[str, Any], entrypoint_type: str) -> str:
    value = str(candidate.get("auth_variant") or candidate.get("auth_mode") or "").lower()
    if value in {"authenticated", "auth"}:
        return "authenticated"
    if value in {"unauthenticated", "nopriv", "public", "unauth-capable", "unauth_capable"}:
        return "unauthenticated"
    hook_name = str(candidate.get("hook_name") or "")
    if hook_name.startswith("wp_ajax_nopriv_") or entrypoint_type.endswith("nopriv"):
        return "unauthenticated"
    return "unresolved"


def read_plugin_metadata(plugin_zip: Path, plugin_slug: str) -> dict[str, str]:
    if plugin_zip.name != f"{plugin_slug}.zip":
        raise ValueError("PLUGIN_ZIP_SLUG_MISMATCH")
    if not zipfile.is_zipfile(plugin_zip):
        raise ValueError("PLUGIN_ZIP_INVALID")
    with zipfile.ZipFile(plugin_zip) as archive:
        php_files = sorted(
            (name for name in archive.namelist() if name.startswith(f"{plugin_slug}/") and name.endswith(".php")),
            key=lambda value: (len(Path(value).parts), value),
        )
        main_file = next((name for name in php_files if Path(name).name == f"{plugin_slug}.php"), None)
        if main_file is None and php_files:
            main_file = php_files[0]
        if main_file is None:
            raise ValueError("PLUGIN_MAIN_FILE_MISSING")
        text = archive.read(main_file).decode("utf-8", errors="replace")
    version = re.search(r"^\s*\*?\s*Version:\s*(.+?)\s*$", text, re.MULTILINE | re.IGNORECASE)
    return {
        "slug": plugin_slug,
        "version": version.group(1).strip() if version is not None else "",
        "main_file": main_file,
        "sha256": hashlib.sha256(plugin_zip.read_bytes()).hexdigest(),
    }


def _registered(registry: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return registry.get("hook_coverage", registry.get("data", {})).get("registered_callbacks", {})


def _target_owned(entry: dict[str, Any], plugin_slug: str) -> bool:
    source = str(entry.get("source_file") or "").replace("\\", "/")
    return f"/wp-content/plugins/{plugin_slug}/" in source or f"/{plugin_slug}/" in source


def _ajax_action(hook_name: str) -> str | None:
    for prefix in ("wp_ajax_nopriv_", "wp_ajax_", "admin_post_nopriv_", "admin_post_"):
        if hook_name.startswith(prefix):
            return hook_name[len(prefix) :]
    return None


def build_catalog(registry: dict[str, Any], plugin_slug: str) -> list[dict[str, Any]]:
    catalog: list[dict[str, Any]] = []
    for callback_id, raw in _registered(registry).items():
        if not _target_owned(raw, plugin_slug):
            continue
        item = {"callback_id": raw.get("callback_id", callback_id), "callback": raw.get("callback_repr"), "source_file": raw.get("source_file"), "ownership": "target", "parameters": raw.get("input_params", [])}
        hook_name = str(raw.get("hook_name") or "")
        action = _ajax_action(hook_name)
        if raw.get("entrypoint_type") == "rest_route":
            namespace = str(raw.get("namespace") or "").strip("/")
            route = str(raw.get("route") or "").strip("/")
            item.update({"kind": "rest", "route": f"/wp-json/{namespace}/{route}".rstrip("/"), "methods": [str(method).upper() for method in raw.get("methods", [])], "hook_name": hook_name, "status": SKIPPED})
        elif action:
            item.update({"kind": "ajax", "action": action, "route": "/wp-admin/admin-ajax.php", "method": "POST", "hook_name": hook_name, "status": SKIPPED})
        else:
            continue
        catalog.append(item)
    return catalog


def select_auto_probes(catalog: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for item in catalog:
        if item["kind"] == "rest":
            safe_methods = [method for method in item["methods"] if method in {"GET", "HEAD"}]
            if safe_methods:
                probe = dict(item)
                probe["method"] = safe_methods[0]
                probe["status"] = SKIPPED
                selected.append(probe)
            else:
                item["status"] = BLOCKED_UNSAFE_AUTO_PROBE
        elif item["hook_name"].startswith("wp_ajax_nopriv_") and READ_ACTION.search(item["action"]):
            item["status"] = SKIPPED
            selected.append(item)
        else:
            item["status"] = BLOCKED_UNSAFE_AUTO_PROBE
    return selected


def _callback_executed(artifact: dict[str, Any], callback_id: str) -> bool:
    callbacks = artifact.get("hook_coverage", {}).get("executed_callbacks", {})
    if not isinstance(callbacks, dict):
        # PHP json_encode turns an empty map into []: no executed callback, no proof.
        return False
    return callback_id in callbacks or any(value.get("callback_id") == callback_id for value in callbacks.values() if isinstance(value, dict))


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def candidate_from_seed_item(
    seed_item: Mapping[str, Any],
    *,
    plugin_slug: str = "",
    legacy_run_id: str = "",
) -> dict[str, Any]:
    """Normalize one legacy seed item for the Task 1 canonical identity helper."""
    seed = seed_item.get("seed")
    seed = seed if isinstance(seed, Mapping) else {}
    raw_entrypoint_type = str(seed_item.get("entrypoint_type") or seed.get("entrypoint_type") or "").lower()
    body = seed.get("body") if isinstance(seed.get("body"), Mapping) else {}
    query = seed.get("query_params") if isinstance(seed.get("query_params"), Mapping) else {}
    cookies = seed.get("cookies") if isinstance(seed.get("cookies"), Mapping) else {}
    hook_name = str(seed_item.get("hook_name") or "")
    entrypoint_type = _canonical_entrypoint_type(raw_entrypoint_type, hook_name)
    action = str(seed_item.get("action") or body.get("action") or query.get("action") or _ajax_action(hook_name) or "")
    method = str(seed.get("resolved_method") or seed.get("method") or seed_item.get("resolved_method") or seed_item.get("method") or "").upper()
    fixed_bootstrap: dict[str, str] = {}
    fixed_params = seed.get("fixed_params")
    if isinstance(fixed_params, list):
        fixed_bootstrap.update({str(name): "legacy_fixed_param" for name in fixed_params if str(name)})
    raw_bootstrap = seed_item.get("fixed_bootstrap")
    if isinstance(raw_bootstrap, Mapping):
        fixed_bootstrap.update({str(name): str(value) for name, value in raw_bootstrap.items() if str(name)})
    return {
        "plugin_slug": str(seed_item.get("plugin_slug") or plugin_slug),
        "entrypoint_type": entrypoint_type,
        "action": action,
        "namespace": str(seed_item.get("namespace") or ""),
        "route_pattern": str(seed_item.get("route_pattern") or seed_item.get("route") or seed.get("path") or ""),
        "endpoint_definition_index": seed_item.get("endpoint_definition_index"),
        "materialized_route": str(seed_item.get("materialized_route") or seed.get("path") or seed_item.get("route") or ""),
        "path": str(seed_item.get("path") or seed.get("path") or ""),
        "fixed_selectors": seed_item.get("fixed_selectors", {}),
        "callback_id": str(seed_item.get("callback_id") or ""),
        "method": method,
        "auth_mode": str(seed.get("auth_mode") or seed_item.get("auth_mode") or _entrypoint_auth_variant(raw_entrypoint_type)),
        "legacy_run_id": legacy_run_id,
        "pass1_request_id": str(seed_item.get("pass1_request_id") or seed.get("pass1_request_id") or ""),
        "fixed_bootstrap": fixed_bootstrap,
        "configured_cookie_names": {str(name) for name in cookies if str(name)},
        "probe_variant": seed.get("probe_variant") is True,
    }


def _canonical_entrypoint_type(raw_entrypoint_type: str, hook_name: str) -> str:
    if hook_name.startswith(("admin_post_nopriv_", "admin_post_")) or raw_entrypoint_type in {"admin-post", "admin_post"}:
        return "admin-post"
    if hook_name.startswith(("wp_ajax_nopriv_", "wp_ajax_")) or raw_entrypoint_type.startswith("ajax"):
        return "ajax"
    if raw_entrypoint_type in {"rest", "rest_route", "rest_api", "wp_rest", "wp_rest_route"}:
        return "rest"
    return raw_entrypoint_type


def _entrypoint_auth_variant(raw_entrypoint_type: str) -> str:
    if raw_entrypoint_type in {"ajax_authenticated", "admin_post_authenticated"}:
        return "authenticated"
    if raw_entrypoint_type in {"ajax_unauthenticated", "admin_post_unauthenticated"}:
        return "unauth-capable"
    return ""


def _fixed_bootstrap(raw_item: Mapping[str, Any]) -> list[dict[str, str]]:
    seed = raw_item.get("seed") if isinstance(raw_item.get("seed"), Mapping) else {}
    names = list(seed.get("fixed_params", [])) if isinstance(seed.get("fixed_params"), list) else []
    bootstrap = raw_item.get("fixed_bootstrap")
    if isinstance(bootstrap, Mapping):
        names.extend(bootstrap.keys())
    return [
        {"name": str(name), "provenance": "legacy_fixed_param"}
        for name in dict.fromkeys(names)
        if str(name) and not PERSISTENCE_FORBIDDEN_KEY.search(str(name))
    ]


def _sanitize_persisted(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _sanitize_persisted(item)
            for key, item in value.items()
            if not PERSISTENCE_FORBIDDEN_KEY.search(str(key))
        }
    if isinstance(value, list):
        return [_sanitize_persisted(item) for item in value]
    return value


def _enriched_record(
    raw_item: Mapping[str, Any],
    candidate: Mapping[str, Any],
    runtime_registry: Mapping[str, Any],
    uopz_artifacts: list[Mapping[str, Any]],
    zend_artifacts: list[Mapping[str, Any]],
    plugin: Mapping[str, str],
) -> dict[str, Any]:
    identity = canonical_identity(candidate)
    identity_id = canonical_identity_id(candidate)
    canonical_callback = _callback_map(runtime_registry).get(identity["callback_identity"], "")
    proof = None
    proof_artifact: Mapping[str, Any] = {}
    for artifact in uopz_artifacts:
        matched = correlate_pass1_artifact(
            candidate,
            artifact,
            legacy_run_id=str(candidate["legacy_run_id"]),
            pass1_request_id=str(candidate["pass1_request_id"]),
            plugin_slug=str(candidate["plugin_slug"]),
        )
        if matched is not None:
            proof = matched
            proof_artifact = artifact
            break
    zend = next((item for item in zend_artifacts if str(item.get("request_id") or "") == str(candidate["pass1_request_id"])), {})
    runtime_block_reason = (
        rest_runtime_block_reason(zend, canonical_callback)
        if identity["entrypoint_type"] == "rest"
        else ""
    )
    parameters = normalize_runtime_evidence(candidate, proof_artifact, zend, runtime_registry)
    fuzzable_parameters = [
        {"name": str(row["name"]), "location": str(row["location"])}
        for row in parameters if row.get("fuzzable")
    ]
    fuzzable_params = [row["name"] for row in fuzzable_parameters]
    record: dict[str, Any] = {
        "canonical_identity": identity,
        "canonical_identity_id": identity_id,
        "legacy_run_id": candidate["legacy_run_id"],
        "pass1_request_id": candidate["pass1_request_id"],
        "plugin_slug": plugin["slug"],
        "plugin_sha256": plugin["sha256"],
        "method": identity["resolved_method"],
        "auth_variant": identity["auth_variant"],
        "entrypoint_type": identity["entrypoint_type"],
        "parameters": parameters,
        "runtime_block_reason": runtime_block_reason or None,
        "provenance": {
            "pass1": {
                "legacy_run_id": candidate["legacy_run_id"],
                "pass1_request_id": candidate["pass1_request_id"],
                "canonical_identity_id": identity_id,
                "callback_id": identity["callback_identity"],
                "method": identity["resolved_method"],
                "auth_variant": identity["auth_variant"],
            }
        },
        "accepted_pass1_proof": proof is not None,
        "probe_replay_allowed": proof is not None,
        "final_fuzz_export_allowed": bool(proof is not None and fuzzable_params),
        "fuzzable_params": fuzzable_params,
        "seed_patch": {
            "canonical_identity": identity,
            "canonical_identity_id": identity_id,
            "method": identity["resolved_method"],
            "auth_variant": identity["auth_variant"],
            "entrypoint_type": identity["entrypoint_type"],
            "canonical_callback": canonical_callback,
            "fuzzable_parameters": fuzzable_parameters,
            "run_id": candidate["legacy_run_id"],
            "request_id": candidate["pass1_request_id"],
            "request_method": identity["resolved_method"],
            "method_confidence": "runtime_observed",
            "method_source": "runtime_observed",
            "fixed_bootstrap": _fixed_bootstrap(raw_item),
            "runtime_block_reason": runtime_block_reason or None,
            "gates": {
                "accepted_pass1_proof": proof is not None,
                "probe_replay_allowed": proof is not None,
                "final_fuzz_export_allowed": bool(proof is not None and fuzzable_params),
                "runtime_block_reason": runtime_block_reason or None,
            },
        },
    }
    return _sanitize_persisted(record)


def run_enrichment(
    plugin_zip: Path,
    plugin_slug: str,
    legacy_run_id: str,
    registry: dict[str, Any],
    raw_seed_report: Mapping[str, Any],
    pass1_artifacts: list[dict[str, Any]],
    output_root: Path,
    zend_artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write value-free Zend enrichment artifacts from offline Pass 1 evidence."""
    plugin = read_plugin_metadata(Path(plugin_zip), plugin_slug)
    raw_items = raw_seed_report.get("suggested_seeds", [])
    if not isinstance(raw_items, list):
        raise ValueError("suggested_seeds.json must contain a suggested_seeds array")
    for raw_item in raw_items:
        if isinstance(raw_item, Mapping) and raw_item.get("plugin_slug") and raw_item["plugin_slug"] != plugin_slug:
            raise ValueError("RAW_CANDIDATE_PLUGIN_MISMATCH")
    output_dir = Path(output_root) / legacy_run_id
    if output_dir.exists():
        raise ValueError("RUN_OUTPUT_ALREADY_EXISTS")
    output_dir.mkdir(parents=True)
    seeds_dir = output_dir / "seeds"
    seeds_dir.mkdir()
    runtime_registry = (
        dict(registry)
        if registry.get("schema_version") == 1 and isinstance(registry.get("registrations"), list)
        else prepare_callback_registry(registry, plugin_slug)
    )
    artifacts = [artifact for artifact in pass1_artifacts if isinstance(artifact, Mapping)]
    zend_events = [artifact for artifact in zend_artifacts or [] if isinstance(artifact, Mapping)]
    enriched: list[dict[str, Any]] = []
    for raw_item in raw_items:
        if not isinstance(raw_item, Mapping):
            continue
        candidate = candidate_from_seed_item(raw_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
        record = _enriched_record(raw_item, candidate, runtime_registry, artifacts, zend_events, plugin)
        enriched.append(record)
        _write_json(seeds_dir / f"{record['canonical_identity_id']}--{record['method']}.json", record)
    catalog = [
        {
            "canonical_identity_id": row["canonical_identity_id"],
            "callback_id": row["canonical_identity"]["callback_identity"],
            "method": row["method"],
            "accepted_pass1_proof": row["accepted_pass1_proof"],
            "probe_replay_allowed": row["probe_replay_allowed"],
            "final_fuzz_export_allowed": row["final_fuzz_export_allowed"],
        }
        for row in enriched
    ]
    report = {"legacy_run_id": legacy_run_id, "callback_registry": runtime_registry, "enriched_seeds": enriched}
    summary = {
        "legacy_run_id": legacy_run_id,
        "plugin_slug": plugin_slug,
        "plugin_sha256": plugin["sha256"],
        "enriched_seed_count": len(enriched),
        "accepted_pass1_proof": sum(row["accepted_pass1_proof"] for row in enriched),
        "final_fuzz_export_allowed": sum(row["final_fuzz_export_allowed"] for row in enriched),
    }
    _write_json(output_dir / "zend_enriched_seeds.json", report)
    _write_json(output_dir / "zend-enrichment-summary.json", summary)
    _write_json(output_dir / "endpoint-catalog.json", catalog)
    return {**summary, "enriched_seeds": enriched}
