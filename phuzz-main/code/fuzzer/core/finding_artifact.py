from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

FINDING_ARTIFACT_ROOT = "/shared-tmpfs/fuzzer-findings"
_RUN_TOKEN = re.compile(r"[0-9a-f]{32}")


def is_finding_run_token(value: Any) -> bool:
    return isinstance(value, str) and _RUN_TOKEN.fullmatch(value) is not None


def finding_artifact_key(worker_run_id: str, run_token: str | None = None) -> str:
    """A worker's finding artifact path below FINDING_ARTIFACT_ROOT.

    A batch token is a folder of its own: one worker ID in two batches gets two files, and the
    file name keeps its length (a token in the name could pass the 255-byte limit).
    """
    name = f"{worker_run_id}.json"
    if not run_token:
        return name
    if not is_finding_run_token(run_token):
        raise ValueError(f"FINDING_RUN_TOKEN_INVALID: {run_token!r}")
    return f"{run_token}/{name}"


def build_finding_record(candidate: Any, *, vuln_type: str, run_id: str) -> dict[str, Any]:
    mutated_param_type = getattr(candidate, "mutated_param_type", None)
    mutated_param_name = getattr(candidate, "mutated_param_name", None)
    fuzz_params = getattr(candidate, "fuzz_params", {}) or {}
    bucket = fuzz_params.get(mutated_param_type, {}) if mutated_param_type else {}
    payload = bucket.get(mutated_param_name) if isinstance(bucket, dict) else None

    return {
        "vuln_type": str(vuln_type),
        "run_id": str(run_id),
        "coverage_id": str(getattr(candidate, "coverage_id", "")),
        "fuzzer_id": getattr(candidate, "fuzzer_id", None),
        "mutated_param_type": mutated_param_type,
        "mutated_param_name": mutated_param_name,
        "payload": payload,
        "mutation_source": getattr(candidate, "mutation_source", None),
        "http_target": getattr(candidate, "http_target", ""),
        "http_method": getattr(candidate, "http_method", ""),
        "hook_request_id": getattr(candidate, "hook_request_id", ""),
        "fuzz_params": fuzz_params,
        "fixed_params": getattr(candidate, "fixed_params", {}) or {},
    }


def write_finding_artifact(
    path: str | os.PathLike[str],
    *,
    run_id: str,
    fuzzer_id: Any,
    findings: Iterable[dict[str, Any]],
    run_token: str = "",
) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(f"{output_path.name}.{os.getpid()}.tmp")
    payload = {
        "schema_version": 1,
        "run_id": str(run_id),
        "fuzzer_id": fuzzer_id,
        "findings": list(findings),
    }
    if run_token:
        # Names the batch that started this worker: a run ID can be reused by another batch on the same tmpfs.
        payload["run_token"] = str(run_token)
    try:
        temporary_path.write_text(
            json.dumps(payload, indent=2, default=str),
            encoding="utf-8",
        )
        temporary_path.replace(output_path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
