"""Redaction for every file Phase 1 writes or copies (spec 2026-12-18 section 8).

Values of sensitive params, headers and cookies become exactly "<redacted>" (no length, no hash). Other values
are kept only when they are string literals of the plugin's PHP code. Requests and traces are copied through a
whitelist of fields, so a field this module does not know is dropped rather than copied unredacted.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

REDACTED = "<redacted>"
SENSITIVE_PARTS = ("pass", "pwd", "nonce", "token", "secret", "key", "auth", "cookie", "session", "email", "card")
_SENSITIVE_HEADERS = {"cookie", "authorization"}
# PHP single- or double-quoted string literal without interpolation of escapes beyond backslash pairs.
_PHP_LITERAL = re.compile(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"")
_LITERAL_CACHE: dict[str, frozenset[str]] = {}


def is_sensitive(name: str, *, location: str = "") -> bool:
    if location.lower() == "cookie":
        return True
    lowered = str(name or "").lower()
    return lowered in _SENSITIVE_HEADERS or any(part in lowered for part in SENSITIVE_PARTS)


def plugin_literals(plugin_zip: Path) -> frozenset[str]:
    """Every '...' / "..." literal in the ZIP's .php files; cached by path."""
    key = str(Path(plugin_zip).resolve())
    if key not in _LITERAL_CACHE:
        literals: set[str] = set()
        with zipfile.ZipFile(plugin_zip) as archive:
            for info in archive.infolist():
                if not info.filename.lower().endswith(".php"):
                    continue
                text = archive.read(info).decode("utf-8", errors="replace")
                for single, double in _PHP_LITERAL.findall(text):
                    literals.add(single or double)
        literals.discard("")
        _LITERAL_CACHE[key] = frozenset(literals)
    return _LITERAL_CACHE[key]


def redact_value(name: str, value: Any, literals: frozenset[str], *, location: str = "") -> Any:
    if is_sensitive(name, location=location):
        return REDACTED
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Mapping):
        return {key: redact_value(str(key), item, literals, location=location) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(name, item, literals, location=location) for item in value]
    return value if str(value) in literals else REDACTED


def _redact_params(params: Any, literals: frozenset[str], location: str) -> Any:
    if isinstance(params, (Mapping, list)):
        return redact_value("", params, literals, location=location)
    return None if params is None else REDACTED


def _redact_headers(headers: Any, literals: frozenset[str]) -> Any:
    if not isinstance(headers, Mapping):
        return {}
    return {str(name): REDACTED if str(name).lower() in _SENSITIVE_HEADERS
            else redact_value(str(name), value, literals, location="header")
            for name, value in headers.items()}


def _redact_url(url: Any, literals: frozenset[str]) -> Any:
    if not isinstance(url, str):
        return None if url is None else REDACTED
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    netloc = parts.netloc.rsplit("@", 1)[-1]
    query = "&".join(f"{name}={redact_value(name, value, literals, location='query')}"
                     for name, value in parse_qsl(parts.query, keep_blank_values=True))
    return urlunsplit(parts._replace(netloc=netloc, query=query, fragment=""))


_REQUEST_FIELDS = ("schema_version", "request_id", "legacy_run_id", "run_id", "timestamp", "http_method",
                   "target_plugin", "callback_id", "hook_name", "auth_context", "seed_variant_id",
                   "executed_callback_ids")


def redact_request(request: Mapping, literals: frozenset[str]) -> dict:
    """Known fields only; params, headers, cookies and the target's query are redacted."""
    out = {key: request[key] for key in _REQUEST_FIELDS if key in request}
    for field in ("http_target", "endpoint"):
        if field in request:
            out[field] = _redact_url(request[field], literals)
    params = request.get("request_params")
    if isinstance(params, Mapping):
        cookies = params.get("cookies") or []
        if isinstance(cookies, Mapping):
            cookies = list(cookies)
        elif not isinstance(cookies, (list, tuple)):
            cookies = []
        out["request_params"] = {
            "query_params": _redact_params(params.get("query_params") or {}, literals, "query"),
            "body_params": _redact_params(params.get("body_params") or {}, literals, "body"),
            "headers": _redact_headers(params.get("headers"), literals),
            "cookies": [str(name).partition("=")[0] for name in cookies if isinstance(name, (str, int))],
        }
        if params.get("json_params") is not None:
            out["request_params"]["json_params"] = _redact_params(params.get("json_params"), literals, "json")
        if "json_params_status" in params:
            out["request_params"]["json_params_status"] = params["json_params_status"]
    response = request.get("response")
    if isinstance(response, Mapping) and "status_code" in response:
        out["response"] = {"status_code": response["status_code"]}
    return out


_EVENT_FIELDS = ("source", "path", "operation", "opcode", "line", "file", "function", "class", "bucket",
                 "parameter", "result", "strict", "provenance_operand", "link")
_CONTEXT_FIELDS = ("attributed", "root_callback", "current_function", "depth")
_VALUE_FIELDS = ("runtime_value", "comparison_value", "value")


def _redact_event(event: Any, literals: frozenset[str]) -> Any:
    if not isinstance(event, Mapping):
        return None
    path = event.get("path")
    names = [str(event.get("parameter") or "")]
    if isinstance(path, list):
        names.extend(str(part) for part in path)
    name = ".".join(names)
    location = "cookie" if str(event.get("source") or "").upper() == "COOKIE" else ""
    out = {key: event[key] for key in _EVENT_FIELDS if key in event and not isinstance(event[key], (dict, list))
           or key == "path" and isinstance(event.get(key), list)}
    if "result" in out and (is_sensitive(name, location=location) or isinstance(out["result"], str)):
        out["result"] = redact_value(name, out["result"], literals, location=location)
    context = event.get("callback_context")
    if isinstance(context, Mapping):
        out["callback_context"] = {key: context[key] for key in _CONTEXT_FIELDS if key in context}
    for key in _VALUE_FIELDS:
        if key in event:
            out[key] = redact_value(name, event[key], literals, location=location)
    if isinstance(event.get("allowed_values"), list):
        out["allowed_values"] = [redact_value(name, value, literals, location=location)
                                 for value in event["allowed_values"]]
    return out


def redact_trace(zend_payload: Mapping, literals: frozenset[str]) -> dict:
    """Known fields of a Zend payload; event values and comparison operands are redacted."""
    out = {key: zend_payload[key] for key in ("schema_version", "request_id", "run_id", "pid", "method",
                                              "callback", "event_count")
           if key in zend_payload and not isinstance(zend_payload[key], (dict, list))}
    if "uri" in zend_payload:
        out["uri"] = _redact_url(zend_payload["uri"], literals)
    for key in ("events", "comparison_events"):
        if isinstance(zend_payload.get(key), list):
            out[key] = [row for row in (_redact_event(event, literals) for event in zend_payload[key]) if row]
    return out
