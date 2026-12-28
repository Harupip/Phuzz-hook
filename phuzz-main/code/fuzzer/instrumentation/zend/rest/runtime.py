from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any


_LOCATIONS = {
    "query": "REST_QUERY",
    "form": "REST_FORM",
    "json": "REST_JSON",
    "path": "REST_URL",
    "defaults": "REST_DEFAULT",
}
_BUCKET_LOCATIONS = {
    "GET": "query",
    "POST": "form",
    "JSON": "json",
    "URL": "path",
    "DEFAULTS": "defaults",
}
_FORBIDDEN_PARAMETER_NAME = re.compile(
    r"(?:nonce|cookie|secret|password|token|authorization)", re.IGNORECASE
)
_METHOD_LOCATIONS = {
    "GET": {"query", "path", "defaults"},
    "HEAD": {"query", "path", "defaults"},
    "POST": set(_LOCATIONS),
}
# TEMP MERGE-BACKPORT (2026-08-19): bridge_cli.py imports this helper, but the
# current branch was missing the corresponding Zend REST normalization change.
# Compare with the upstream/merged rest_runtime.py before replacing or removing.
_CANONICAL_BUCKETS = {"GET", "POST", "JSON", "URL", "DEFAULTS"}


def canonical_rest_parameter_name(bucket: str, path: Any, parameter: Any) -> str:
    """Return a fail-closed bracket-notation name for one REST bucket path."""
    bucket_name = str(bucket or "").strip().upper()
    if bucket_name not in _CANONICAL_BUCKETS or not isinstance(path, list) or len(path) < 2:
        return ""
    if str(path[0] or "").strip().upper() != bucket_name:
        return ""

    segments = [str(item).strip() for item in path[1:]]
    if any(not item for item in segments):
        return ""
    if not isinstance(parameter, str) or parameter.strip() != segments[0]:
        return ""
    return segments[0] + "".join(f"[{item}]" for item in segments[1:])


def rest_guard_names_without_location(guard_events: Sequence[Mapping[str, Any]]) -> list[str]:
    """Top-level get_params() keys that do not come from the request: Zend names them ANY, or their route default."""
    names: list[str] = []
    for event in guard_events:
        path = event.get("path")
        if isinstance(path, list) and len(path) == 2 and str(path[0]).upper() in {"ANY", "DEFAULTS"} and isinstance(path[1], str):
            names.append(path[1])
    return names


def _guard_locations(
    guard_events: Sequence[Mapping[str, Any]],
    uopz_artifact: Mapping[str, Any],
    method: str,
) -> dict[str, set[str]]:
    """Return where each key checked with isset/empty/`??` is taken from; defaults are not input."""
    locations: dict[str, set[str]] = {}
    for event in guard_events:
        path = event.get("path")
        if not isinstance(path, list) or len(path) < 2:
            continue
        bucket = str(path[0]).upper()
        name = canonical_rest_parameter_name(bucket, path, str(path[1]))
        location = _BUCKET_LOCATIONS.get(bucket, "")
        if name and location != "defaults":
            locations.setdefault(name, set()).add(location)

    # isset($request['k']) names no bucket: like get_param, it proves a sent query key and never a body.
    request_params = uopz_artifact.get("request_params")
    query_params = request_params.get("query_params") if isinstance(request_params, Mapping) else None
    events = uopz_artifact.get("rest_parameter_events")
    if method not in {"GET", "HEAD"} or not isinstance(query_params, Mapping):
        return locations
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, Mapping) or event.get("accessor") != "WP_REST_Request::offsetExists":
            continue
        name = event.get("name")
        if isinstance(name, str) and "[" not in name and "]" not in name and name in query_params:
            locations.setdefault(name, set()).add("query")
    return locations


def _unambiguous_guards(
    guards: Mapping[str, set[str]],
    read_locations: Mapping[str, set[str]],
) -> list[tuple[str, str]]:
    """Keep guards with one location that add to the reads without changing how those are sent."""
    kept = [
        (name, next(iter(locations))) for name, locations in guards.items()
        if len(locations) == 1 and name not in read_locations
    ]
    # A request has one body type: a JSON parameter turns the whole body into JSON.
    body = {"form", "json"}
    body_types = set().union(*read_locations.values()) & body or {location for _, location in kept} & body
    return [
        (name, location) for name, location in kept
        if location not in body or body_types == {location}
    ]


def normalize_rest_parameter_events(
    candidate: Mapping[str, Any],
    zend_artifact: Mapping[str, Any],
    *,
    uopz_artifact: Mapping[str, Any],
    canonical_callback: str,
    fixed_bootstrap: Mapping[str, Any],
    guard_events: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Normalize only correlated, top-level REST transport observations."""
    method = str(candidate.get("resolved_method") or candidate.get("method") or "").upper()
    allowed_locations = _METHOD_LOCATIONS.get(method)
    events = zend_artifact.get("rest_parameter_events")
    if not canonical_callback or not allowed_locations or not isinstance(events, list):
        return []

    expected = {
        "callback": canonical_callback,
        "namespace": str(candidate.get("namespace") or ""),
        "route_pattern": str(candidate.get("route_pattern") or candidate.get("route") or ""),
        "endpoint_definition_index": candidate.get("endpoint_definition_index"),
        "materialized_route": str(candidate.get("materialized_route") or candidate.get("route") or ""),
        "method": method,
    }
    transport_events: list[Mapping[str, Any]] = list(events)
    if method in {"GET", "HEAD"}:
        request_params = uopz_artifact.get("request_params")
        query_params = request_params.get("query_params") if isinstance(request_params, Mapping) else None
        uopz_events = uopz_artifact.get("rest_parameter_events")
        observed: dict[str, int] = {}
        if isinstance(query_params, Mapping) and isinstance(uopz_events, list):
            for event in uopz_events:
                if not isinstance(event, Mapping) or event.get("accessor") != "WP_REST_Request::get_param":
                    continue
                name = event.get("name")
                if isinstance(name, str) and "[" not in name and "]" not in name and name in query_params:
                    observed[name] = observed.get(name, 0) + 1
        transport_events.extend(
            {
                **expected,
                "name": name,
                "location": "query",
                "observed_count": count,
            }
            # A name seen twice proves nothing itself, but says nothing against the others.
            for name, count in observed.items() if count == 1
        )

    accepted_events: list[Mapping[str, Any]] = []
    locations_by_name: dict[str, set[str]] = {}
    seen: set[tuple[str, str]] = set()
    for event in transport_events:
        if not isinstance(event, Mapping) or str(event.get("callback") or "") != canonical_callback:
            continue
        if any(key in event and event.get(key) != value for key, value in expected.items() if key != "callback"):
            continue
        if str(event.get("source") or "").upper() == "REST":
            bucket = str(event.get("bucket") or "").upper()
            location = _BUCKET_LOCATIONS.get(bucket, "")
            path = event.get("path")
            name = canonical_rest_parameter_name(bucket, path, event.get("parameter"))
            if not name:
                continue
        else:
            name = event.get("name")
            location = str(event.get("location") or "")
        try:
            observed_count = int(event.get("observed_count") or 0)
        except (TypeError, ValueError):
            continue
        if (
            not isinstance(name, str)
            or not name
            or _FORBIDDEN_PARAMETER_NAME.search(name)
            or location not in allowed_locations
            or observed_count < 1
            or name in fixed_bootstrap
            or (name, location) in seen
        ):
            continue
        seen.add((name, location))
        accepted_events.append({**event, "name": name, "location": location})
        if location != "defaults":
            locations_by_name.setdefault(name, set()).add(location)
    if any(len(locations) != 1 for locations in locations_by_name.values()):
        return []

    guards = _guard_locations(guard_events, uopz_artifact, method)
    accepted_events.extend(
        {"name": name, "location": location, "observed_count": 1}
        for name, location in _unambiguous_guards(
            {
                name: locations & allowed_locations for name, locations in guards.items()
                if name not in fixed_bootstrap and not _FORBIDDEN_PARAMETER_NAME.search(name)
            },
            locations_by_name,
        )
    )

    normalized: list[dict[str, Any]] = []
    for event in accepted_events:
        name = str(event["name"])
        location = str(event.get("location") or "")
        row = {
                "name": name,
                "path": [name],
                "source": _LOCATIONS[location],
                "location": location,
                "helper_depth": 0,
                "observed_count": int(event.get("observed_count") or 0),
                "evidence_kind": "zend_rest_runtime",
                "fuzzable": location != "defaults",
                "run_id": str(candidate.get("legacy_run_id") or ""),
                "request_id": str(candidate.get("pass1_request_id") or ""),
                "plugin_slug": str(candidate.get("plugin_slug") or ""),
                "callback_id": str(candidate.get("callback_id") or ""),
                "canonical_callback": canonical_callback,
                "namespace": expected["namespace"],
                "route_pattern": expected["route_pattern"],
                "materialized_route": expected["materialized_route"],
                "endpoint_definition_index": expected["endpoint_definition_index"],
                "request_method": method,
            }
        if location == "defaults":
            row["observable"] = True
        normalized.append(row)
    return sorted(normalized, key=lambda item: (item["location"], item["name"]))
