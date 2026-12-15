from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from core.finding_artifact import FINDING_ARTIFACT_ROOT, is_finding_run_token
from artifacts.request_artifacts import PHP_DESCRIPTOR_COLLECTOR, expand_request_artifact


class RuntimeBatchTimeout(RuntimeError):
    """The bounded transport did not complete before its timeout."""


RUNTIME_BATCH_SCRIPT = PHP_DESCRIPTOR_COLLECTOR + r'''
$runId = (string) ($argv[1] ?? '');
$pluginSlug = (string) ($argv[2] ?? '');
$startedAt = microtime(true);
$stats = [
    'file_count' => 0,
    'run_plugin_matches' => 0,
    'paired_count' => 0,
    'missing_zend' => 0,
    'invalid_payloads' => 0,
    'temp_files' => 0,
    'last_reason' => '',
];
$pairs = [];
$requestDir = '/shared-tmpfs/hook-coverage/requests';
$zendDir = '/shared/opcode-events';

$validRequestId = static function ($value): bool {
    $value = (string) $value;
    return $value !== ''
        && $value !== '.'
        && $value !== '..'
        && preg_match('/\\A[A-Za-z0-9_.-]+\\z/D', $value) === 1
        && strpos($value, '.tmp') === false;
};
$firstNonEmpty = static function ($payload, array $fields): string {
    foreach ($fields as $field) {
        if (isset($payload->{$field}) && (string) $payload->{$field} !== '') {
            return (string) $payload->{$field};
        }
    }
    return '';
};
$invalid = static function (array &$stats, string $reason): void {
    $stats['invalid_payloads']++;
    $stats['last_reason'] = $reason;
};

$files = glob($requestDir . '/*') ?: [];
foreach ($files as $requestPath) {
    if (!is_file($requestPath)) {
        continue;
    }
    $stats['file_count']++;
    $requestName = basename($requestPath);
    if (preg_match('/\\.json\\.tmp(?:\\.|$)/', $requestName) === 1) {
        $stats['temp_files']++;
        continue;
    }
    if (substr($requestName, -5) !== '.json') {
        continue;
    }
    $requestId = substr($requestName, 0, -5);
    if (!$validRequestId($requestId)) {
        $invalid($stats, 'INVALID_REQUEST_FILENAME');
        continue;
    }
    $rawRequest = @file_get_contents($requestPath);
    if ($rawRequest === false) {
        $invalid($stats, 'REQUEST_READ_FAILED');
        continue;
    }
    try {
        $request = json_decode($rawRequest, false, 512, JSON_THROW_ON_ERROR);
    } catch (Throwable $error) {
        $invalid($stats, 'REQUEST_JSON_INVALID');
        continue;
    }
    if (!($request instanceof stdClass)) {
        $invalid($stats, 'REQUEST_JSON_NOT_OBJECT');
        continue;
    }
    if ((string) ($request->request_id ?? '') !== $requestId) {
        $invalid($stats, 'REQUEST_ID_MISMATCH');
        continue;
    }
    if ($firstNonEmpty($request, ['legacy_run_id', 'run_id']) !== $runId) {
        continue;
    }
    if ((string) ($request->target_plugin ?? '') !== $pluginSlug) {
        continue;
    }
    $stats['run_plugin_matches']++;
    $zendName = $requestId . '.json';
    $zendPath = $zendDir . '/' . $zendName;
    if (!is_file($zendPath)) {
        $stats['missing_zend']++;
        $stats['last_reason'] = 'MISSING_ZEND';
        continue;
    }
    $rawZend = @file_get_contents($zendPath);
    if ($rawZend === false) {
        $invalid($stats, 'ZEND_READ_FAILED');
        continue;
    }
    try {
        $zend = json_decode($rawZend, false, 512, JSON_THROW_ON_ERROR);
    } catch (Throwable $error) {
        $invalid($stats, 'ZEND_JSON_INVALID');
        continue;
    }
    if (!($zend instanceof stdClass)) {
        $invalid($stats, 'ZEND_JSON_NOT_OBJECT');
        continue;
    }
    if ((string) ($zend->request_id ?? '') !== $requestId) {
        $invalid($stats, 'ZEND_REQUEST_ID_MISMATCH');
        continue;
    }
    if ($firstNonEmpty($zend, ['run_id', 'legacy_run_id']) !== $runId) {
        $invalid($stats, 'ZEND_RUN_ID_MISMATCH');
        continue;
    }
    try {
        $collectDescriptors($request, $requestDir);
    } catch (Throwable $error) {
        $invalid($stats, $error->getMessage());
        continue;
    }
    $pairs[] = [
        'request_name' => $requestName,
        'request_json' => $rawRequest,
        'zend_name' => $zendName,
        'zend_json' => $rawZend,
    ];
}
$stats['paired_count'] = count($pairs);
$stats['duration_ms'] = round((microtime(true) - $startedAt) * 1000, 2);
echo json_encode(
    ['pairs' => $pairs, 'stats' => $stats, 'descriptor_jsons' => (object) $descriptorJsons],
    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION
);
'''


RUNTIME_PURGE_SCRIPT = r'''
$prefix = (string) ($argv[1] ?? '');
$pluginSlug = (string) ($argv[2] ?? '');
$requestDir = (string) ($argv[3] ?? '');
$zendDir = (string) ($argv[4] ?? '');
$stats = ['scanned' => 0, 'deleted_requests' => 0, 'deleted_zend' => 0, 'failed' => 0, 'freed_bytes' => 0];
// One run: the candidate run ID itself or a child run ID after a "-" boundary (v0, v2-n3, ...).
$ownedRun = function ($payload) use ($prefix): bool {
    foreach (['run_id', 'legacy_run_id'] as $field) {
        $value = (string) ($payload[$field] ?? '');
        if ($value === $prefix || strncmp($value, $prefix . '-', strlen($prefix) + 1) === 0) {
            return true;
        }
    }
    return false;
};
$remove = function (string $path, string $counter) use (&$stats): void {
    $size = @filesize($path);
    if (@unlink($path)) {
        $stats[$counter]++;
        $stats['freed_bytes'] += $size === false ? 0 : $size;
    } else {
        $stats['failed']++;
    }
};
$artifacts = function (string $dir): array {
    return array_values(array_filter(glob($dir . '/*.json') ?: [], 'is_file'));
};
if ($prefix !== '' && $pluginSlug !== '' && $requestDir !== '' && $zendDir !== '') {
    foreach ($artifacts($requestDir) as $path) {
        $stats['scanned']++;
        $payload = json_decode((string) @file_get_contents($path), true);
        if (!is_array($payload) || (string) ($payload['target_plugin'] ?? '') !== $pluginSlug || !$ownedRun($payload)) {
            continue;
        }
        $remove($path, 'deleted_requests');
    }
    // Each Zend file is judged by its own metadata, paired or not: a same-named file from
    // another run is never removed, and one whose request was never written still is.
    foreach ($artifacts($zendDir) as $path) {
        $payload = json_decode((string) @file_get_contents($path), true);
        if (!is_array($payload) || !$ownedRun($payload)) {
            continue;
        }
        $plugin = (string) ($payload['target_plugin'] ?? '');
        if ($plugin !== '' && $plugin !== $pluginSlug) {
            continue;
        }
        $remove($path, 'deleted_zend');
    }
}
echo json_encode($stats);
'''


def purge_runtime_artifacts(
    *,
    run_prefix: str,
    plugin_slug: str,
    timeout: float,
    run_command: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Delete one finished candidate's request/Zend artifacts from the shared tmpfs."""
    if not run_prefix or not plugin_slug:
        raise ValueError("RUNTIME_PURGE_SCOPE_MISSING")
    command = [
        "docker", "compose", "exec", "-T", "web", "php",
        "-d", "display_errors=0", "-d", "log_errors=1", "-r",
        RUNTIME_PURGE_SCRIPT, "--", str(run_prefix), str(plugin_slug),
        "/shared-tmpfs/hook-coverage/requests", "/shared/opcode-events",
    ]
    try:
        result = run_command(command, timeout=float(timeout), check=False, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"RUNTIME_PURGE_FAILED: {exc}") from exc
    if int(getattr(result, "returncode", 1)) != 0:
        detail = str(getattr(result, "stderr", "") or "").strip()
        raise RuntimeError(f"RUNTIME_PURGE_FAILED: {detail or 'docker command failed'}")
    try:
        stats = json.loads(getattr(result, "stdout", "") or "")
    except (TypeError, ValueError) as exc:
        raise RuntimeError("RUNTIME_PURGE_INVALID_OUTPUT") from exc
    if not isinstance(stats, Mapping):
        raise RuntimeError("RUNTIME_PURGE_INVALID_OUTPUT")
    return dict(stats)


FINDING_COLLECT_SCRIPT = r"""
$prefix = (string) ($argv[1] ?? '');
$dir = (string) ($argv[2] ?? '');
// With a batch token: read <dir>/<token>/ and only files carrying that token; optionally also flat
// files of the same token written before token folders existed.
$token = (string) ($argv[3] ?? '');
$withFlat = ($argv[4] ?? '0') === '1';
$out = ['scanned' => 0, 'unreadable' => 0];
// One candidate: its run ID itself or a worker run ID after a "-" boundary (v1, v1-n9, ...).
$owned = function (string $value) use ($prefix): bool {
    return $value === $prefix || strncmp($value, $prefix . '-', strlen($prefix) + 1) === 0;
};
// run ID => original text of each valid artifact of this candidate (with findings or not).
$scan = function (string $folder, bool $countUnreadable) use ($owned, $token, &$out): array {
    $found = [];
    foreach (glob($folder . '/*.json') ?: [] as $path) {
        if (!is_file($path) || !$owned(basename($path, '.json'))) {
            continue;
        }
        if ($countUnreadable) {
            $out['scanned']++;
        }
        // Decode only to validate. The original text is passed on untouched: re-encoding turns
        // {} into [] and loses large integers (18446744073709551615 -> 1.8446744073709552e+19).
        $raw = (string) @file_get_contents($path);
        $payload = json_decode($raw);
        // The file's own run ID decides ownership, never its name alone.
        if (!is_object($payload) || !is_array($payload->findings ?? null) || !is_string($payload->run_id ?? null)) {
            if ($countUnreadable) {
                $out['unreadable']++;
            }
            continue;
        }
        if (($token !== '' && ($payload->run_token ?? null) !== $token) || !$owned($payload->run_id)) {
            continue;
        }
        $found[$payload->run_id] = ['raw' => trim($raw), 'findings' => (bool) $payload->findings];
    }
    return $found;
};
$found = [];
if ($prefix !== '' && $dir !== '') {
    $found = $scan($token === '' ? $dir : $dir . '/' . $token, true);
    if ($token !== '' && $withFlat) {
        // Flat files may be any batch's: broken ones are not this candidate's problem, and a valid
        // token-folder copy of a worker always wins over its flat copy.
        $found += $scan($dir, false);
    }
}
$raws = [];
foreach ($found as $artifact) {
    if ($artifact['findings']) {
        $raws[] = $artifact['raw'];
    }
}
echo '{"artifacts":[' . implode(',', $raws) . '],"scanned":' . $out['scanned'] . ',"unreadable":' . $out['unreadable'] . '}';
"""


def collect_finding_artifacts(
    *,
    run_prefix: str,
    timeout: float,
    run_command: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    run_token: str | None = None,
    include_tokened_flat: bool = False,
) -> dict[str, Any]:
    """Read one candidate's worker finding artifacts from the shared tmpfs.

    With run_token only that batch's folder and token count; include_tokened_flat also accepts flat
    files with the same token (workers of a checkpoint from before token folders).
    """
    if not run_prefix:
        raise ValueError("FINDING_COLLECT_SCOPE_MISSING")
    if run_token is not None and not is_finding_run_token(run_token):
        raise ValueError("FINDING_RUN_TOKEN_INVALID")
    if include_tokened_flat and run_token is None:
        raise ValueError("FINDING_COLLECT_FLAT_NEEDS_TOKEN")
    command = [
        "docker", "compose", "exec", "-T", "web", "php",
        "-d", "display_errors=0", "-d", "log_errors=1", "-r",
        FINDING_COLLECT_SCRIPT, "--", str(run_prefix), FINDING_ARTIFACT_ROOT,
    ]
    if run_token is not None:
        command += [run_token, "1" if include_tokened_flat else "0"]
    try:
        # PHP prints UTF-8; the host default (cp1252 on Windows) would corrupt or reject payloads.
        result = run_command(command, timeout=float(timeout), check=False, capture_output=True, text=True,
                             encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"FINDING_COLLECT_FAILED: {exc}") from exc
    if int(getattr(result, "returncode", 1)) != 0:
        detail = str(getattr(result, "stderr", "") or "").strip()
        raise RuntimeError(f"FINDING_COLLECT_FAILED: {detail or 'docker command failed'}")
    try:
        collected = json.loads(getattr(result, "stdout", "") or "")
    except (TypeError, ValueError) as exc:
        raise RuntimeError("FINDING_COLLECT_INVALID_OUTPUT") from exc
    if not isinstance(collected, Mapping) or not isinstance(collected.get("artifacts"), list):
        raise RuntimeError("FINDING_COLLECT_INVALID_OUTPUT")
    return dict(collected)


def read_runtime_batch(
    *,
    run_id: str,
    plugin_slug: str,
    timeout: float,
    run_command: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Read one run/plugin-filtered request/Zend batch inside the web container."""
    if timeout <= 0:
        raise RuntimeError("RUNTIME_BATCH_BUDGET_EXPIRED")
    command = [
        "docker", "compose", "exec", "-T", "web", "php",
        "-d", "display_errors=0", "-d", "log_errors=1", "-r",
        RUNTIME_BATCH_SCRIPT, "--", str(run_id), str(plugin_slug),
    ]
    try:
        result = run_command(
            command,
            timeout=float(timeout),
            check=False,
            capture_output=True,
            text=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeBatchTimeout("RUNTIME_BATCH_TIMEOUT") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"RUNTIME_BATCH_FAILED: {exc}") from exc
    if int(getattr(result, "returncode", 1)) != 0:
        detail = str(getattr(result, "stderr", "") or "").strip()
        raise RuntimeError(f"RUNTIME_BATCH_FAILED: {detail or 'docker command failed'}")
    try:
        envelope = json.loads(getattr(result, "stdout", "") or "")
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT") from exc
    if not isinstance(envelope, Mapping) or not isinstance(envelope.get("pairs"), list):
        raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
    descriptors = envelope.pop("descriptor_jsons", {})
    if not isinstance(descriptors, Mapping):
        raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
    for pair in envelope["pairs"]:
        if not isinstance(pair, Mapping):
            raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
        if not all(isinstance(pair.get(field), str) and pair[field] for field in (
            "request_name", "zend_name",
        )):
            raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
        try:
            # Decode original bytes on the host: PHP numbers can lose precision.
            pair["request"] = expand_request_artifact(json.loads(pair.pop("request_json")),
                                                       descriptor_jsons=descriptors)
            pair["zend"] = json.loads(pair.pop("zend_json"))
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT") from exc
        if not isinstance(pair.get("request"), Mapping) or not isinstance(pair.get("zend"), Mapping):
            raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
    stats = envelope.get("stats")
    if stats is not None and not isinstance(stats, Mapping):
        raise RuntimeError("RUNTIME_BATCH_INVALID_OUTPUT")
    return dict(envelope)


def correlate_runtime_pair(
    version: Mapping[str, Any], pair: Mapping[str, Any], *, plugin_slug: str,
) -> dict[str, Any] | None:
    request_name = str(pair.get("request_name") or "")
    zend_name = str(pair.get("zend_name") or "")
    request_payload = pair.get("request")
    zend_payload = pair.get("zend")
    if (
        Path(request_name).name != request_name
        or Path(request_name).suffix != ".json"
        or Path(zend_name).suffix != ".json"
        or Path(zend_name).name != zend_name
        or not isinstance(request_payload, Mapping)
        or not isinstance(zend_payload, Mapping)
    ):
        return None
    request_id = str(request_payload.get("request_id") or "").strip()
    if (
        not request_id
        or Path(request_name).stem != request_id
        or Path(zend_name).stem != request_id
        or ".tmp" in request_id
        or re.fullmatch(r"[A-Za-z0-9_.-]+", request_id) is None
    ):
        return None
    worker_run_id = str(version.get("worker_run_id") or "")
    request_run_id = str(request_payload.get("legacy_run_id") or request_payload.get("run_id") or "").strip()
    if request_run_id != worker_run_id:
        return None
    if str(request_payload.get("target_plugin") or "").strip() != plugin_slug:
        return None
    if str(zend_payload.get("request_id") or "").strip() != request_id:
        return None
    zend_run_id = str(zend_payload.get("run_id") or zend_payload.get("legacy_run_id") or "").strip()
    if zend_run_id != worker_run_id:
        return None
    return {
        "version": str(version["version"]),
        "worker_run_id": worker_run_id,
        "request_name": request_name,
        "request_id": request_id,
        "request": dict(request_payload),
        "zend_name": zend_name,
        "zend": dict(zend_payload),
    }
