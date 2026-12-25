"""Request values that pass the arg types a REST route declares.

WordPress checks declared args before it calls the plugin, so "fuzz" for an integer arg is
answered with 400 and the callback never runs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


_BUCKETS = {"REST_QUERY": "query_params", "REST_FORM": "body_params", "REST_JSON": "body_params"}
# The formats rest_validate_value_from_schema() checks; it accepts any text for the others.
_FORMAT_VALUES = {
    "hex-color": "#000000",
    "date-time": "2026-01-01T00:00:00",
    "email": "probe@example.com",
    "ip": "127.0.0.1",
    "uuid": "00000000-0000-4000-8000-000000000000",
}


def rest_schema_value(definition: Any) -> str | None:
    """Return a value the declared arg accepts, or None when plain text already passes."""
    if not isinstance(definition, Mapping):
        return None
    options = definition.get("enum")
    options = list(options.values()) if isinstance(options, Mapping) else options
    if isinstance(options, list):
        # A non-empty option also passes the plugin's own empty() check.
        option = next((item for item in options if isinstance(item, (str, int, float)) and item), None)
        if option is not None:
            return "1" if option is True else str(option)
    declared = definition.get("type")
    types = declared if isinstance(declared, list) else [declared]
    if "string" in types:
        return _FORMAT_VALUES.get(str(definition.get("format") or ""))
    kind = types[0] if types else None
    if kind in {"integer", "number"}:
        value: Any = 1
        minimum, maximum = definition.get("minimum"), definition.get("maximum")
        if isinstance(minimum, (int, float)) and minimum > value:
            value = minimum
        if isinstance(maximum, (int, float)) and maximum < value:
            value = maximum
        return str(value)
    if kind == "boolean":
        return "1"
    if kind == "array":
        # WordPress splits a plain value into a one-item list.
        return rest_schema_value(definition.get("items"))
    return "" if kind == "object" else None


def rest_schema_values(request: Any, callback_id: Any, method: str) -> dict[str, str]:
    """Return {arg: value} for the args this callback's route declares for `method`."""
    coverage = request.get("hook_coverage") if isinstance(request, Mapping) else None
    callbacks = coverage.get("registered_callbacks") if isinstance(coverage, Mapping) else None
    callback = callbacks.get(str(callback_id or "")) if isinstance(callbacks, Mapping) else None
    if not isinstance(callback, Mapping):
        return {}
    endpoints = callback.get("rest_endpoint_definitions")
    endpoint = next((
        row for row in endpoints if isinstance(row, Mapping) and method in (row.get("methods") or [])
    ), callback) if isinstance(endpoints, list) else callback
    definitions = endpoint.get("argument_definitions")
    if not isinstance(definitions, Mapping):
        return {}
    values = {str(name): rest_schema_value(definition) for name, definition in definitions.items()}
    return {name: value for name, value in values.items() if value is not None}


def rest_schema_fields(
    parameters: Sequence[Mapping[str, Any]], request: Any, callback_id: Any,
) -> list[dict[str, str]]:
    """Return the config fields of the REST `parameters` whose declared type needs its own value."""
    fields = []
    for parameter in parameters:
        bucket = _BUCKETS.get(str(parameter.get("source") or ""))
        name = str(parameter.get("name") or "")
        method = str(parameter.get("request_method") or "").upper()
        value = rest_schema_values(request, callback_id, method).get(name) if bucket else None
        if value is not None:
            fields.append({"bucket": bucket, "name": name, "value": value})
    return fields
