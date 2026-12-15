"""Read legacy requests and immutable shared callback descriptors without losing JSON types."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path

SHARED_SCHEMAS = {"uopz-request-v5", "uopz-request-v6"}
REQUEST_CONTEXT_FIELDS = ("request_id", "endpoint", "input_signature")


def expand_request_artifact(payload: Any, *, artifact_path: Path | None = None,
                            descriptor_jsons: Mapping[str, str] | None = None) -> Any:
    if not isinstance(payload, Mapping) or payload.get("schema_version") not in SHARED_SCHEMAS:
        return payload
    result = copy.deepcopy(dict(payload))
    coverage = result.get("hook_coverage")
    if not isinstance(coverage, dict):
        raise ValueError("REQUEST_DESCRIPTOR_INVALID: missing hook_coverage")
    decoded: dict[str, dict] = {}
    for section in ("registered_callbacks", "executed_callbacks"):
        callbacks = coverage.get(section)
        if callbacks == []:  # PHP encodes an empty callback map as [].
            continue
        if not isinstance(callbacks, dict):
            raise ValueError(f"REQUEST_DESCRIPTOR_INVALID: {section}")
        for callback_id, state in callbacks.items():
            digest = state.get("descriptor_hash") if isinstance(state, dict) else None
            if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise ValueError(f"REQUEST_DESCRIPTOR_INVALID: {callback_id}")
            if digest not in decoded:
                if descriptor_jsons is None and artifact_path is None:
                    raise ValueError(f"REQUEST_DESCRIPTOR_MISSING: {digest}")
                try:
                    raw = (descriptor_jsons[digest] if descriptor_jsons is not None else
                           filesystem_path(Path(artifact_path).parent.parent / "callback-descriptors" /
                                           f"{digest}.json").read_text(encoding="utf-8"))
                except (KeyError, OSError, TypeError) as exc:
                    raise ValueError(f"REQUEST_DESCRIPTOR_MISSING: {digest}") from exc
                if not isinstance(raw, str) or hashlib.sha256(raw.encode("utf-8")).hexdigest() != digest:
                    raise ValueError(f"REQUEST_DESCRIPTOR_HASH_MISMATCH: {digest}")
                try:
                    descriptor = json.loads(raw)
                except ValueError as exc:
                    raise ValueError(f"REQUEST_DESCRIPTOR_INVALID: {digest}") from exc
                if not isinstance(descriptor, dict) or "descriptor_hash" in descriptor:
                    raise ValueError(f"REQUEST_DESCRIPTOR_INVALID: {digest}")
                decoded[digest] = descriptor
            record = decoded[digest]
            context_fields = []
            descriptor = record
            if payload["schema_version"] == "uopz-request-v6":
                descriptor = record.get("callback")
                context_fields = record.get("request_fields")
                if (not isinstance(descriptor, dict) or not isinstance(context_fields, list)
                    or any(not isinstance(field, str) or field not in REQUEST_CONTEXT_FIELDS
                           for field in context_fields)
                    or len(set(context_fields)) != len(context_fields)
                    or any(field not in result or field in descriptor or field in state for field in context_fields)):
                    raise ValueError(f"REQUEST_DESCRIPTOR_CONTEXT_INVALID: {callback_id}")
            if "descriptor_hash" in descriptor or descriptor.get("callback_id") != callback_id or (
                "callback_id" in state and state["callback_id"] != callback_id
            ):
                raise ValueError(f"REQUEST_DESCRIPTOR_IDENTITY_MISMATCH: {callback_id}")
            state_fields = {k: v for k, v in state.items() if k != "descriptor_hash"}
            state_fields.update({field: copy.deepcopy(result[field]) for field in context_fields})
            if isinstance(state_fields.get("parent_callback"), dict) and isinstance(descriptor.get("parent_callback"), dict):
                state_fields["parent_callback"] = {**descriptor["parent_callback"], **state_fields["parent_callback"]}
            callbacks[callback_id] = {**copy.deepcopy(descriptor), **state_fields}
    result["schema_version"] = "uopz-request-v4"
    return result


def load_request_artifact_file(path: Path) -> Any:
    path = filesystem_path(Path(path))
    return expand_request_artifact(json.loads(path.read_text(encoding="utf-8-sig")), artifact_path=path)


# Return descriptor bytes, not PHP-decoded values: evidence may contain integers larger than uint64.
PHP_DESCRIPTOR_COLLECTOR = r'''
$descriptorJsons = [];
$collectDescriptors = static function ($payload, string $requestDir) use (&$descriptorJsons): void {
    if (!in_array($payload->schema_version ?? '', ['uopz-request-v5', 'uopz-request-v6'], true)) { return; }
    foreach (['registered_callbacks', 'executed_callbacks'] as $section) {
        foreach ((array) ($payload->hook_coverage->{$section} ?? []) as $state) {
            $hash = $state->descriptor_hash ?? null;
            if (!is_string($hash) || preg_match('/\A[0-9a-f]{64}\z/D', $hash) !== 1) {
                throw new RuntimeException('REQUEST_DESCRIPTOR_INVALID');
            }
            if (!isset($descriptorJsons[$hash])) {
                $raw = @file_get_contents(dirname($requestDir) . '/callback-descriptors/' . $hash . '.json');
                if ($raw === false) { throw new RuntimeException('REQUEST_DESCRIPTOR_MISSING'); }
                $descriptorJsons[$hash] = $raw;
            }
        }
    }
};
'''

REQUEST_READ_SCRIPT = PHP_DESCRIPTOR_COLLECTOR + r'''
$path = $argv[1];
$raw = @file_get_contents($path);
if ($raw === false) { throw new RuntimeException('REQUEST_READ_FAILED'); }
$payload = json_decode($raw);
if (!in_array($payload->schema_version ?? '', ['uopz-request-v5', 'uopz-request-v6'], true)) { echo $raw; return; }
$collectDescriptors($payload, dirname($path));
echo json_encode(['request_json' => $raw, 'descriptor_jsons' => (object) $descriptorJsons]);
'''


def decode_request_transport(raw: str) -> Any:
    payload = json.loads(raw)
    if isinstance(payload, dict) and "request_json" in payload:
        return expand_request_artifact(json.loads(payload["request_json"]),
                                       descriptor_jsons=payload.get("descriptor_jsons", {}))
    return expand_request_artifact(payload, descriptor_jsons={})
