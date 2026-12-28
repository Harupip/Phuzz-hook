from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    from seed_generation.config.config_exporter import export_seed_configs
    from seed_generation.convergence.convergence import advance_convergence_state, canonical_runtime_parameter_identity, materialize_convergence_seeds, merge_enriched_seeds
    from zend_discovery.engine import _rest_guard_events, _runtime_request_contains, _runtime_request_details, candidate_from_seed_item, canonical_identity, canonical_identity_id, correlate_pass1_artifact, is_wordpress_auth_cookie, normalize_runtime_evidence, prepare_callback_registry, rest_runtime_block_reason, run_enrichment
else:
    from seed_generation.config.config_exporter import export_seed_configs
    from seed_generation.convergence.convergence import advance_convergence_state, canonical_runtime_parameter_identity, materialize_convergence_seeds, merge_enriched_seeds
    from zend_discovery.engine import _rest_guard_events, _runtime_request_contains, _runtime_request_details, candidate_from_seed_item, canonical_identity, canonical_identity_id, correlate_pass1_artifact, is_wordpress_auth_cookie, normalize_runtime_evidence, prepare_callback_registry, rest_runtime_block_reason, run_enrichment


from filesystem_paths import filesystem_path
from instrumentation.zend.rest.runtime import rest_guard_names_without_location
from instrumentation.zend.rest.schema import rest_schema_values


def _read_json(path: Path) -> Any:
    return json.loads(filesystem_path(Path(path)).read_text(encoding="utf-8-sig"))


def _write_json(path: Path, value: Any) -> None:
    filesystem_path(Path(path).parent).mkdir(parents=True, exist_ok=True)
    filesystem_path(Path(path)).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _seed_key(item: Mapping[str, Any]) -> tuple[str, str, str]:
    seed = item.get("seed") if isinstance(item.get("seed"), Mapping) else {}
    return (
        str(item.get("hook_name") or ""),
        str(item.get("callback_id") or ""),
        str(seed.get("seed_variant_id") or ""),
    )


def _run_key(row: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(row.get("hook_name") or ""),
        str(row.get("callback_id") or ""),
        str(row.get("seed_variant_id") or ""),
    )


def _artifact_name(row: Mapping[str, Any]) -> str:
    matched = str(row.get("matched_artifact") or "")
    if matched:
        return matched
    artifacts = row.get("request_artifacts")
    if isinstance(artifacts, list) and artifacts:
        return str(artifacts[0])
    return ""


def _variant_suffix(seed_item: Mapping[str, Any]) -> str:
    seed = seed_item.get("seed")
    if isinstance(seed, Mapping):
        variant = str(seed.get("seed_variant_id") or "")
        if variant:
            return f"::{variant}"
    return ""


def _candidate_iteration_key(
    seed_item: Mapping[str, Any],
    *,
    plugin_slug: str,
    legacy_run_id: str,
) -> str:
    candidate = candidate_from_seed_item(seed_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
    return canonical_identity_id(candidate) + _variant_suffix(seed_item)


def _candidate_base_key(
    seed_item: Mapping[str, Any],
    *,
    plugin_slug: str,
    legacy_run_id: str,
) -> str:
    candidate = candidate_from_seed_item(seed_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
    return canonical_identity_id(candidate)


def build_enrichment_inputs(
    raw_report: Mapping[str, Any],
    pass1_run_summary: Mapping[str, Any],
    pass1_artifacts_dir: Path,
    *,
    plugin_slug: str,
    legacy_run_id: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_copy = deepcopy(dict(raw_report))
    raw_items = raw_copy.get("suggested_seeds", [])
    if not isinstance(raw_items, list):
        raise ValueError("suggested_seeds.json must contain a suggested_seeds array")
    by_key = {_seed_key(item): item for item in raw_items if isinstance(item, Mapping)}
    matched_items: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    for row in pass1_run_summary.get("runs", []):
        if not isinstance(row, Mapping) or row.get("callback_reached") is not True:
            continue
        raw_item = by_key.get(_run_key(row))
        artifact_name = _artifact_name(row)
        if raw_item is None or not artifact_name:
            continue
        artifact_path = pass1_artifacts_dir / artifact_name
        if not filesystem_path(artifact_path).is_file():
            continue
        artifact = _read_json(artifact_path)
        if not isinstance(artifact, dict):
            continue
        request_id = str(artifact.get("request_id") or Path(artifact_name).stem)
        seed = raw_item.get("seed")
        if isinstance(seed, dict):
            seed["pass1_request_id"] = request_id
        raw_item["pass1_request_id"] = request_id
        candidate = candidate_from_seed_item(raw_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
        matched_items.append(raw_item)
        artifacts.append(artifact)
    raw_copy["suggested_seeds"] = matched_items
    return raw_copy, artifacts


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run offline Zend enrichment for a generated Pass 1 run.")
    parser.add_argument("--operation", choices=("prepare-registry", "correlate-enrich", "converge-iteration", "combine-final", "list-targets"), default="correlate-enrich")
    parser.add_argument("--plugin-zip")
    parser.add_argument("--plugin-slug")
    parser.add_argument("--legacy-run-id")
    parser.add_argument("--registry")
    parser.add_argument("--callback-registry-output")
    parser.add_argument("--raw-suggested-seeds")
    parser.add_argument("--pass1-run-summary")
    parser.add_argument("--pass1-artifacts-dir")
    parser.add_argument("--zend-events-dir")
    parser.add_argument("--zend-output-root")
    parser.add_argument("--merged-suggested-seeds")
    parser.add_argument("--output-config-dir")
    parser.add_argument("--generated-config-summary")
    parser.add_argument("--convergence-state")
    parser.add_argument("--convergence-state-output")
    parser.add_argument("--convergence-merged-seeds")
    parser.add_argument("--candidate-key")
    parser.add_argument("--targets-output")
    parser.add_argument("--final-seed-report", action="append", default=[])
    parser.add_argument("--expected-count", type=int)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_argument_parser().parse_args(argv)
    try:
        if args.operation == "prepare-registry":
            _require(args, "registry", "plugin_slug", "callback_registry_output")
            registry = prepare_callback_registry(_read_json(Path(args.registry)), args.plugin_slug)
            _write_json(Path(args.callback_registry_output), registry)
            print(f"Zend callback registry prepared: registrations={len(registry['registrations'])} output={args.callback_registry_output}")
            return 0
        if args.operation == "converge-iteration":
            _require(
                args, "plugin_slug", "legacy_run_id", "registry", "raw_suggested_seeds",
                "pass1_run_summary", "pass1_artifacts_dir", "zend_events_dir", "convergence_state",
                "convergence_state_output", "convergence_merged_seeds", "output_config_dir",
                "generated_config_summary",
            )
            result = converge_iteration(
                raw_report=_read_json(Path(args.raw_suggested_seeds)),
                pass_run_summary=_read_json(Path(args.pass1_run_summary)),
                pass_artifacts_dir=Path(args.pass1_artifacts_dir),
                zend_events_dir=Path(args.zend_events_dir),
                registry=_read_json(Path(args.registry)),
                plugin_slug=args.plugin_slug,
                legacy_run_id=args.legacy_run_id,
                known_state=_read_json(Path(args.convergence_state)),
                candidate_key=args.candidate_key,
            )
            _write_json(Path(args.convergence_state_output), result)
            _write_json(Path(args.convergence_merged_seeds), _redacted_probe_seed_report(result["merged_suggested_seeds"]))
            if result["status"] == "REPLAY_FAILED":
                print(f"Zend convergence iteration: status={result['status']} missing={len(result.get('missing_parameters', []))}")
                return 2
            export_seed_configs(
                result["merged_suggested_seeds"],
                output_config_dir=Path(args.output_config_dir),
                summary_path=Path(args.generated_config_summary),
                replay_only=True,
                rest_route_fallback=True,
            )
            print(f"Zend convergence iteration: status={result['status']} new={len(result['new_parameters'])}")
            return 0
        if args.operation == "combine-final":
            _require(args, "merged_suggested_seeds")
            combined = combine_final_seed_reports(
                [Path(item) for item in args.final_seed_report],
                expected_count=args.expected_count,
            )
            _write_json(Path(args.merged_suggested_seeds), _redacted_probe_seed_report(combined))
            print(f"Zend final seed reports combined: total={len(combined['suggested_seeds'])}")
            return 0
        if args.operation == "list-targets":
            _require(args, "raw_suggested_seeds", "plugin_slug", "legacy_run_id", "targets_output")
            targets = list_convergence_targets(
                _read_json(Path(args.raw_suggested_seeds)),
                plugin_slug=args.plugin_slug,
                legacy_run_id=args.legacy_run_id,
                generated_summary=_read_json(Path(args.generated_config_summary)) if args.generated_config_summary else None,
                pass1_run_summary=_read_json(Path(args.pass1_run_summary)) if args.pass1_run_summary else None,
            )
            _write_json(Path(args.targets_output), {"targets": targets})
            print(f"Zend convergence targets listed: total={len(targets)}")
            return 0

        _require(
            args,
            "plugin_zip",
            "plugin_slug",
            "legacy_run_id",
            "registry",
            "raw_suggested_seeds",
            "pass1_run_summary",
            "pass1_artifacts_dir",
            "zend_events_dir",
            "zend_output_root",
            "merged_suggested_seeds",
            "output_config_dir",
            "generated_config_summary",
        )
        raw_report = _read_json(Path(args.raw_suggested_seeds))
        registry = _read_json(Path(args.registry))
        pass1_run_summary = _read_json(Path(args.pass1_run_summary))
        raw_for_enrichment, pass1_artifacts = build_enrichment_inputs(
            raw_report,
            pass1_run_summary,
            Path(args.pass1_artifacts_dir),
            plugin_slug=args.plugin_slug,
            legacy_run_id=args.legacy_run_id,
        )
        zend_artifacts = [
            item for path in sorted(filesystem_path(Path(args.zend_events_dir)).glob("*.json"))
            if isinstance((item := _read_json(path)), dict)
        ]
        summary = run_enrichment(
            plugin_zip=Path(args.plugin_zip),
            plugin_slug=args.plugin_slug,
            legacy_run_id=args.legacy_run_id,
            registry=registry,
            raw_seed_report=raw_for_enrichment,
            pass1_artifacts=pass1_artifacts,
            output_root=Path(args.zend_output_root),
            zend_artifacts=zend_artifacts,
        )
        enriched_path = Path(args.zend_output_root) / args.legacy_run_id / "zend_enriched_seeds.json"
        merged = merge_enriched_seeds(raw_for_enrichment, _read_json(enriched_path))
        _write_json(Path(args.merged_suggested_seeds), _redacted_probe_seed_report(merged))
        config_summary = export_seed_configs(
            merged,
            output_config_dir=Path(args.output_config_dir),
            summary_path=Path(args.generated_config_summary),
            rest_route_fallback=True,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(
        "Zend bridge summary: "
        f"accepted_pass1_proof={summary['accepted_pass1_proof']} "
        f"final_fuzz_export_allowed={summary['final_fuzz_export_allowed']} "
        f"generated={len(config_summary['generated'])}"
    )
    return 0


def _require(args: argparse.Namespace, *names: str) -> None:
    missing = [name.replace("_", "-") for name in names if not getattr(args, name, None)]
    if missing:
        raise ValueError("missing required arguments: " + ", ".join(f"--{name}" for name in missing))


def converge_iteration(
    *,
    raw_report: Mapping[str, Any],
    pass_run_summary: Mapping[str, Any],
    pass_artifacts_dir: Path,
    zend_events_dir: Path,
    registry: Mapping[str, Any],
    plugin_slug: str,
    legacy_run_id: str,
    known_state: Mapping[str, Any],
    candidate_key: str | None = None,
    probe_unsent_guards: bool = False,
    method_unverified: bool = False,
) -> dict[str, Any]:
    """Correlate one replay and materialize its direct runtime discoveries.

    With ``probe_unsent_guards`` (AJAX), an isset()/empty() guard on a new GET/POST
    field this request never sent becomes a probe proposal instead of accepted input.
    With ``method_unverified`` the replayed GET got a non-success response, so it does
    not prove GET and a POST read may still become a GET-to-POST method probe.
    """
    raw_report, pass_run_summary = _filter_iteration_inputs(
        raw_report,
        pass_run_summary,
        plugin_slug=plugin_slug,
        legacy_run_id=legacy_run_id,
        candidate_key=str(candidate_key or ""),
    )
    raw_for_iteration, uopz_artifacts = build_enrichment_inputs(
        raw_report, pass_run_summary, pass_artifacts_dir,
        plugin_slug=plugin_slug, legacy_run_id=legacy_run_id,
    )
    raw_items = raw_for_iteration.get("suggested_seeds", [])
    rows = pass_run_summary.get("runs", [])
    if not isinstance(raw_items, list) or len(raw_items) != 1 or not isinstance(rows, list) or len(rows) != 1:
        raise RuntimeError("REPLAY_FAILED: Phase 2 requires exactly one generated candidate and one replay row")
    row = rows[0]
    if not isinstance(row, Mapping) or row.get("callback_reached") is not True:
        raise RuntimeError("REPLAY_FAILED: callback was not reached")
    artifact_name = str(row.get("matched_artifact") or "")
    if not artifact_name or Path(artifact_name).name != artifact_name:
        raise RuntimeError("REPLAY_FAILED: matched request artifact is missing")
    request_id = Path(artifact_name).stem
    if not request_id or len(uopz_artifacts) != 1:
        raise RuntimeError("REPLAY_FAILED: matched request artifact correlation failed")
    uopz = uopz_artifacts[0]
    if str(uopz.get("request_id") or "") != request_id or uopz.get("compat_request_id_matches") is False:
        raise RuntimeError("REPLAY_FAILED: request-ID headers are incompatible")
    zend_path = zend_events_dir / artifact_name
    if not filesystem_path(zend_path).is_file():
        raise RuntimeError("REPLAY_FAILED: matched Zend artifact is missing")
    zend = _read_json(zend_path)
    if not isinstance(zend, Mapping) or str(zend.get("request_id") or "") != request_id:
        raise RuntimeError("REPLAY_FAILED: Zend request correlation failed")
    raw_item = raw_items[0]
    if not isinstance(raw_item, Mapping):
        raise RuntimeError("REPLAY_FAILED: generated candidate is invalid")
    candidate = candidate_from_seed_item(
        _normalization_seed_item(raw_item),
        plugin_slug=plugin_slug,
        legacy_run_id=legacy_run_id,
    )
    candidate_key = _candidate_iteration_key(raw_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
    base_candidate_key = _candidate_base_key(raw_item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
    callback_map = registry.get("callback_map") if isinstance(registry.get("callback_map"), Mapping) else {}
    canonical_callback = str(callback_map.get(candidate.get("callback_id")) or "")
    runtime_block_reason = (
        rest_runtime_block_reason(zend, canonical_callback)
        if candidate.get("entrypoint_type") == "rest"
        else ""
    )
    raw_runtime_candidate_count, rejected_reasons = _runtime_candidate_diagnostics(
        zend,
        canonical_callback,
        fixed_parameters=(candidate.get("fixed_bootstrap") if isinstance(candidate.get("fixed_bootstrap"), Mapping) else {}),
    )
    # The referer override passes any nonce: on a 2xx its _ajax_nonce/_wpnonce reads are not inputs.
    # Other codes keep them, so a redirect handler still sends the field its gate matches.
    # AJAX only: elsewhere a known field missing from the trace reads as another branch.
    response = uopz.get("response") if isinstance(uopz.get("response"), Mapping) else {}
    try:
        skip_override_nonce_reads = (
            candidate.get("entrypoint_type") == "ajax" and 200 <= int(response.get("status_code")) < 300
        )
    except (TypeError, ValueError):
        skip_override_nonce_reads = False
    observed = normalize_runtime_evidence(
        candidate, uopz, zend, registry, skip_override_nonce_reads=skip_override_nonce_reads,
    )
    prior = known_state.get("known_parameters", [])
    if not isinstance(prior, list):
        raise ValueError("convergence state known_parameters must be a list")
    if probe_unsent_guards and candidate.get("entrypoint_type") == "ajax":
        observed = _unsent_guards_as_probe_candidates(observed, prior, uopz)
    advanced = advance_convergence_state(prior, observed)
    missing = _missing_known_parameters(prior, observed)
    unobserved: list[dict[str, Any]] = []
    if candidate.get("entrypoint_type") == "ajax":
        # AJAX keeps the union: a known field this trace did not touch only
        # describes the path taken, so it is reported but never dropped.
        unobserved, missing = missing, []
    pending_candidates = [
        dict(parameter) for parameter in observed
        if isinstance(parameter, Mapping) and parameter.get("candidate_status") == "pending_probe"
        # A $_POST read under a JSON request stays reported only: a probe child
        # would still inherit the JSON seed and never reach $_POST.
        and parameter.get("candidate_reason") != "form_transport_required"
    ]
    transition_candidates = [
        parameter for parameter in pending_candidates
        if parameter.get("candidate_reason") == "method_transition_required"
    ]
    if transition_candidates:
        # One POST request reveals every POST access; probing per field would
        # only repeat the same method transition.
        pending_candidates = [
            parameter for parameter in pending_candidates if parameter not in transition_candidates
        ] + [{
            "name": "", "source": "POST", "location": "form", "method_probe": True,
            "request_method": "GET", "request_id": request_id, "run_id": legacy_run_id,
            "plugin_slug": plugin_slug, "callback_id": candidate.get("callback_id"),
            "canonical_callback": canonical_callback,
        }]
    probe_parameter_names = (
        _rest_get_param_probe_names(candidate, uopz, zend, canonical_callback) if not runtime_block_reason else []
    )
    seed = raw_item.get("seed")
    is_probe_variant = isinstance(seed, Mapping) and seed.get("probe_variant") is True
    rest_follow_up: dict[str, Any] | None = None
    if is_probe_variant and candidate.get("entrypoint_type") == "rest" and not runtime_block_reason:
        probe_parameter_names, rest_follow_up = _next_rest_probe(
            raw_item.get("probe_request") or {}, probe_parameter_names, observed,
        )
    elif not all(
        # A default comes from the route, not from the request, so it is not an input found yet.
        isinstance(parameter, Mapping) and parameter.get("source") == "REST_DEFAULT"
        for parameter in [*prior, *observed]
    ):
        probe_parameter_names = []
    pending_probes: list[dict[str, Any]] = []
    status = (
        "REPLAY_FAILED" if missing
        else "CONTINUE" if probe_parameter_names or pending_candidates
        else "CONVERGED" if not advanced["new_parameters"]
        else "CONTINUE"
    )
    method_fallback = bool(
        not prior and not observed and not is_probe_variant
        and candidate.get("entrypoint_type") == "ajax"
        and candidate.get("method") == "GET"
        and isinstance(seed, Mapping) and seed.get("method_source") == "bootstrap_probe"
        and str(zend.get("request_method") or zend.get("method") or "").upper() == "GET"
        and correlate_pass1_artifact(
            candidate, uopz, legacy_run_id=legacy_run_id,
            pass1_request_id=request_id, plugin_slug=plugin_slug,
        ) is not None
    )
    if method_fallback:
        pending_candidates = [{
            "name": "", "source": "POST", "location": "form", "method_probe": True,
            "request_method": "GET", "request_id": request_id, "run_id": legacy_run_id,
            "plugin_slug": plugin_slug, "callback_id": candidate.get("callback_id"),
            "canonical_callback": canonical_callback,
        }]
        status = "CONTINUE"
    merged = materialize_convergence_seeds(
        raw_for_iteration,
        plugin_slug=plugin_slug,
        candidate_key=base_candidate_key,
        known_parameters=advanced["known_parameters"],
        for_replay=status == "CONTINUE" and not is_probe_variant and not pending_candidates,
    )
    if probe_parameter_names:
        request_method = str(candidate.get("resolved_method") or candidate.get("method") or "").upper()
        merged = _materialize_rest_get_param_probe(
            # The next probe starts from the request before this one, not from the names this one sent.
            merged if rest_follow_up is None else _without_rest_probe_names(raw_for_iteration),
            probe_parameter_names, rest_schema_values(uopz, candidate.get("callback_id"), request_method),
        )
        probe_item = merged["suggested_seeds"][0]
        if rest_follow_up is not None:
            probe_item["probe_request"].update(rest_follow_up["tried"])
        location = probe_item["probe_request"]["location"]
        # One request sends every name, so it is one probe, listed under the name the callback asked for first.
        pending_probes = [{
            "name": probe_parameter_names[0],
            "source": "REST_QUERY" if location == "query" else "REST_FORM",
            "location": location,
            "helper_depth": 0,
            "seed_variant_id": str(probe_item["seed"].get("seed_variant_id") or ""),
            "request_id": request_id,
            "run_id": legacy_run_id,
            "plugin_slug": plugin_slug,
            "callback_id": candidate.get("callback_id"),
            "canonical_callback": canonical_callback,
            "request_method": request_method,
            **({"nested": rest_follow_up["nested"]} if rest_follow_up is not None else {}),
        }]
    elif pending_candidates and candidate.get("entrypoint_type") == "ajax":
        merged, pending_probes = _materialize_ajax_runtime_probes(
            raw_for_iteration, pending_candidates, method_unverified=method_unverified,
        )
        query = seed.get("query_params") if isinstance(seed, Mapping) else None
        if isinstance(query, Mapping) and "action" in query and "action" in candidate.get("fixed_bootstrap", {}):
            # Fixed selectors remain fixed, but a POST guard needs their value in the body.
            selector_reads = normalize_runtime_evidence(
                {**candidate, "fixed_bootstrap": {}}, uopz, zend, registry,
                skip_override_nonce_reads=skip_override_nonce_reads,
            )
            if any(parameter.get("name") == "action" and parameter.get("source") == "POST"
                   and parameter.get("helper_depth") == 0 for parameter in selector_reads):
                for probe_item in merged["suggested_seeds"]:
                    if probe_item["seed"].get("method") == "POST":
                        probe_item["seed"].setdefault("body", {}).setdefault("action", query["action"])
    runtime_candidate_reasons = dict(rejected_reasons)
    for parameter in observed:
        reason = parameter.get("candidate_reason")
        if reason:
            runtime_candidate_reasons[str(reason)] = runtime_candidate_reasons.get(str(reason), 0) + 1
    unexplained_rejections = max(raw_runtime_candidate_count - len(observed) - sum(rejected_reasons.values()), 0)
    if unexplained_rejections:
        runtime_candidate_reasons["correlation_or_attribution_failed"] = unexplained_rejections
    return {
        "status": status,
        "legacy_run_id": legacy_run_id,
        "candidate_key": candidate_key,
        "request_id": request_id,
        "known_before": prior,
        "observed_parameters": observed,
        "runtime_block_reason": runtime_block_reason or None,
        "probe_parameter_names": probe_parameter_names,
        "pending_probes": pending_probes,
        "runtime_candidate_count": raw_runtime_candidate_count,
        "runtime_pending_count": len(pending_candidates),
        "runtime_accepted_count": sum(1 for parameter in observed if parameter.get("fuzzable") is True),
        "runtime_rejected_count": max(raw_runtime_candidate_count - len(observed), 0),
        "runtime_candidate_reasons": dict(sorted(runtime_candidate_reasons.items())),
        "runtime_candidate_status": (
            "awaiting_probe" if probe_parameter_names or pending_candidates else
            "accepted" if any(parameter.get("fuzzable") is True for parameter in observed) else
            "all_rejected" if raw_runtime_candidate_count else
            "no_raw_candidate"
        ),
        "new_parameters": advanced["new_parameters"],
        "missing_parameters": missing,
        "unobserved_known_parameters": unobserved,
        "known_parameters": advanced["known_parameters"],
        "merged_suggested_seeds": merged,
    }


def _unsent_guards_as_probe_candidates(
    observed: Sequence[Mapping[str, Any]],
    prior: Sequence[Any],
    uopz: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Seeing a guard on an absent key proves the access, not a value or branch."""
    known = {
        canonical_runtime_parameter_identity(parameter)
        for parameter in prior if isinstance(parameter, Mapping)
    }
    request_params, headers = _runtime_request_details(uopz)
    rows: list[dict[str, Any]] = []
    for parameter in observed:
        row = dict(parameter)
        source = str(row.get("source") or "").upper()
        forms = row.get("access_forms")
        if (
            row.get("fuzzable") is True
            and source in {"GET", "POST"}
            and isinstance(forms, list) and forms
            and {str(form).lower() for form in forms} <= {"isset", "empty", "null_coalesce"}
            and canonical_runtime_parameter_identity(row) not in known
            and not _runtime_request_contains(
                str(row.get("name") or ""), source,
                request_method=str(row.get("request_method") or ""),
                request_params=request_params, headers=headers,
            )
        ):
            row.update(fuzzable=False, candidate_status="pending_probe", candidate_reason="unsent_guard")
        rows.append(row)
    return rows


def _normalization_seed_item(seed_item: Mapping[str, Any]) -> Mapping[str, Any]:
    seed = seed_item.get("seed")
    probe = seed_item.get("probe_request")
    if not isinstance(seed, Mapping) or not seed.get("probe_variant") or not isinstance(probe, Mapping):
        return seed_item
    parameters = probe.get("parameters")
    parameter_names = (
        [str(value) for value in parameters if str(value)]
        if isinstance(parameters, list)
        else [str(probe.get("parameter") or "")]
    )
    fixed = seed.get("fixed_params")
    if not parameter_names or not isinstance(fixed, list):
        return seed_item
    normalized = deepcopy(dict(seed_item))
    normalized_seed = normalized.get("seed")
    if not isinstance(normalized_seed, dict):
        return seed_item
    normalized_seed["fixed_params"] = [name for name in fixed if str(name) not in parameter_names]
    return normalized


def _rest_get_param_probe_names(
    candidate: Mapping[str, Any], uopz: Mapping[str, Any], zend: Mapping[str, Any], canonical_callback: str,
) -> list[str]:
    if candidate.get("entrypoint_type") != "rest":
        return []
    method = str(candidate.get("resolved_method") or candidate.get("method") or "").upper()
    if method not in {"GET", "HEAD", "POST"}:
        return []
    request_params = uopz.get("request_params")
    if method in {"GET", "HEAD"}:
        existing = request_params.get("query_params") if isinstance(request_params, Mapping) else {}
    else:
        existing = request_params.get("body_params") if isinstance(request_params, Mapping) else {}
    existing = existing if isinstance(existing, Mapping) else {}
    events = uopz.get("rest_parameter_events")
    requested = [
        str(event.get("name") or "") for event in (events if isinstance(events, list) else [])
        if isinstance(event, Mapping) and event.get("accessor") in {
            "WP_REST_Request::get_param", "WP_REST_Request::offsetExists",
        }
    ]
    names: list[str] = []
    for name in [*requested, *rest_guard_names_without_location(_rest_guard_events(zend, canonical_callback))]:
        if not name or "[" in name or "]" in name or _security_name(name) or name in existing or name in names:
            continue
        names.append(name)
    return names


def _next_rest_probe(
    probe_request: Mapping[str, Any], unsent: Sequence[str], observed: Sequence[Mapping[str, Any]],
) -> tuple[list[str], dict[str, Any] | None]:
    """Names for the request after a REST probe that proved something.

    A guard first seen now sits behind a name this request sent, so it is sent together with the proven
    names (``nested``). Otherwise the names that were sent but not proven go alone: one of the proven
    names may hide them. A name is new only once and the ones sent alone get fewer each time, so the
    rounds end.
    """
    sent = [str(name) for name in probe_request.get("parameters") or []]
    read = {
        str(parameter.get("name") or "").split("[", 1)[0]
        for parameter in observed if parameter.get("fuzzable") is True
    }
    proven = [name for name in sent if name in read]
    if not proven:
        return [], None
    confirmed = list(dict.fromkeys([*(probe_request.get("confirmed") or []), *proven]))
    tried = list(dict.fromkeys([*(probe_request.get("unconfirmed") or []), *sent]))
    unconfirmed = [name for name in tried if name not in confirmed]
    behind = [name for name in unsent if name not in confirmed and name not in unconfirmed]
    names = [*behind, *proven] if behind else unconfirmed
    return names, {"nested": bool(behind), "tried": {"confirmed": confirmed, "unconfirmed": unconfirmed}}


def _without_rest_probe_names(report: Mapping[str, Any]) -> dict[str, Any]:
    """The probe's own seed without the names it added."""
    merged = deepcopy(dict(report))
    item = merged["suggested_seeds"][0]
    names = {str(name) for name in item["probe_request"]["parameters"]}
    for bucket in ("query_params", "body"):
        item["seed"][bucket] = {
            name: value for name, value in (item["seed"].get(bucket) or {}).items() if name not in names
        }
    item["seed"]["fixed_params"] = [name for name in item["seed"]["fixed_params"] if name not in names]
    return merged


def _materialize_rest_get_param_probe(
    report: Mapping[str, Any], names: list[str], values: Mapping[str, str],
) -> dict[str, Any]:
    merged = deepcopy(dict(report))
    items = merged.get("suggested_seeds")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise ValueError("REST get_param probe requires exactly one candidate")
    item = items[0]
    seed = item.get("seed")
    if not isinstance(seed, dict):
        raise ValueError("REST get_param probe candidate is invalid")
    method = str(seed.get("resolved_method") or seed.get("method") or "").upper()
    if method in {"GET", "HEAD"}:
        target = seed.setdefault("query_params", {})
        location = "query"
        content_type = ""
        missing_requirement = "correlated_runtime_query_observation"
    elif method == "POST":
        target = seed.setdefault("body", {})
        location = "form"
        content_type = "application/x-www-form-urlencoded"
        missing_requirement = "correlated_runtime_form_observation"
        headers = seed.setdefault("headers", {})
        if not isinstance(headers, dict):
            raise ValueError("REST post probe headers must be an object")
        headers["Content-Type"] = content_type
        seed["content_type"] = content_type
    else:
        raise ValueError("REST get_param probe requires GET, HEAD, or POST")
    if not isinstance(target, dict):
        raise ValueError(f"REST {location} probe target must be an object")
    for name in names:
        target[name] = values.get(name, "probe")
    fixed = seed.get("fixed_params") if isinstance(seed.get("fixed_params"), list) else []
    seed["fixed_params"] = list(dict.fromkeys([str(value) for value in fixed if str(value)] + names))
    seed["fuzzable_params"] = []
    seed["input_params"] = []
    seed["export_allowed"] = True
    seed["replay_allowed"] = True
    seed["probe_variant"] = True
    item["fuzzing_ready"] = False
    probe_status = "rest_post_param_runtime_probe" if method == "POST" else "rest_get_param_runtime_probe"
    item["generation_status"] = probe_status
    item["generated_reason"] = probe_status
    item["missing_requirements"] = [missing_requirement]
    item["probe_request"] = {
        "parameters": names,
        "location": location,
        "content_type": content_type,
        "candidate_value_redacted": True,
    }
    return merged


def _materialize_ajax_runtime_probes(
    report: Mapping[str, Any],
    candidates: Sequence[Mapping[str, Any]],
    *,
    method_unverified: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Create one replay-only probe seed per flat runtime candidate."""
    items = report.get("suggested_seeds")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], Mapping):
        raise ValueError("AJAX runtime probe requires exactly one candidate")
    raw_item = items[0]
    raw_seed = raw_item.get("seed")
    if not isinstance(raw_seed, Mapping):
        raise ValueError("AJAX runtime probe candidate is invalid")
    prior_probe = raw_item.get("probe_request")
    prior_parameters = prior_probe.get("parameters") if isinstance(prior_probe, Mapping) else []
    prior_parameters = prior_parameters if isinstance(prior_parameters, list) else []
    probes: list[dict[str, Any]] = []
    probe_rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for candidate in candidates:
        source = str(candidate.get("source") or "").upper()
        name = str(candidate.get("name") or "")
        location = str(candidate.get("location") or "")
        method_probe = candidate.get("method_probe") is True
        if (
            source not in {"GET", "POST", "COOKIE"}
            or location not in {"query", "form", "cookie"}
            or (not name and not method_probe)
        ):
            continue
        identity = (source, name)
        if identity in seen:
            continue
        seen.add(identity)
        seed = deepcopy(dict(raw_seed))
        if source == "POST" and str(seed.get("method") or "").upper() == "GET":
            if seed.get("method_source") != "bootstrap_probe" and not method_unverified:
                continue
            seed.update({
                "method": "POST", "resolved_method": "POST", "candidate_methods": ["POST"],
                "method_source": "bootstrap_probe", "method_confidence": "bootstrap_probe",
                "method_evidence": {"reason": "bounded_post_discovery_probe",
                                    "request_id": candidate.get("request_id")},
            })
            seed["method_transition"] = {"from": "GET", "to": "POST"}
            seed.pop("observed_request_method", None)
            # An empty($_POST) guard dies before any field read; the same fixed
            # selector keeps WordPress routing and makes $_POST non-empty.
            query = seed.get("query_params")
            fixed = seed.get("fixed_params") if isinstance(seed.get("fixed_params"), list) else []
            if isinstance(query, Mapping) and "action" in query and "action" in fixed:
                seed.setdefault("body", {}).setdefault("action", query["action"])
        if source == "POST":
            seed.setdefault("headers", {})["Content-Type"] = "application/x-www-form-urlencoded"
        variant = re.sub(r"[^A-Za-z0-9_.-]+", "-", f"zend_probe_{source.lower()}_{name}").strip("-.")
        seed["seed_variant_id"] = variant or f"zend_probe_{source.lower()}"
        bucket_name = (
            "query_params" if location == "query"
            else "body" if location == "form"
            else "cookies"
        )
        target = seed.setdefault(bucket_name, {})
        if not isinstance(target, dict):
            raise ValueError(f"AJAX {location} probe target must be an object")
        # A sent field's numeric retry carries its own value; an unsent-guard probe the literal.
        probe_value = candidate.get("probe_value")
        if name:
            target[name] = (
                str(probe_value) if probe_value is not None
                else "HOOKPHUZZ_COOKIE_PROBE" if source == "COOKIE" else "probe"
            )
        fixed = seed.get("fixed_params") if isinstance(seed.get("fixed_params"), list) else []
        seed["fixed_params"] = list(dict.fromkeys([str(value) for value in fixed if str(value)] + ([name] if name else [])))
        seed["fuzzable_params"] = []
        seed["input_params"] = []
        seed["export_allowed"] = True
        seed["replay_allowed"] = True
        seed["probe_variant"] = True
        item = deepcopy(dict(raw_item))
        item["seed"] = seed
        item["fuzzing_ready"] = False
        item["generation_status"] = "zend_runtime_parameter_probe"
        item["generated_reason"] = "zend_runtime_parameter_probe"
        item["missing_requirements"] = ["correlated_runtime_read"]
        item["probe_request"] = {
            "parameters": list(dict.fromkeys(
                [str(value) for value in prior_parameters if str(value)] + ([name] if name else [])
            )),
            "method_probe": method_probe,
            "probe_method": seed.get("resolved_method") or seed.get("method"),
            "source": source,
            "location": location,
            "content_type": "",
            "candidate_value_redacted": True,
            "value_origin": "generated_probe",
            "helper_depth": candidate.get("helper_depth"),
            "run_id": candidate.get("run_id"),
            "request_id": candidate.get("request_id"),
            "plugin_slug": candidate.get("plugin_slug"),
            "callback_id": candidate.get("callback_id"),
            "canonical_callback": candidate.get("canonical_callback"),
            "request_method": candidate.get("request_method"),
        }
        if probe_value is not None:
            item["probe_request"]["probe_value"] = str(probe_value)
        probes.append(item)
        probe_rows.append({
            "method_probe": method_probe,
            "probe_method": seed.get("resolved_method") or seed.get("method"),
            "name": name,
            "source": source,
            "location": location,
            "helper_depth": candidate.get("helper_depth"),
            "seed_variant_id": seed["seed_variant_id"],
            "request_id": candidate.get("request_id"),
            "run_id": candidate.get("run_id"),
            "plugin_slug": candidate.get("plugin_slug"),
            "callback_id": candidate.get("callback_id"),
            "canonical_callback": candidate.get("canonical_callback"),
            "request_method": candidate.get("request_method"),
            **({"probe_value": str(probe_value)} if probe_value is not None else {}),
        })
    merged = deepcopy(dict(report))
    merged["suggested_seeds"] = probes
    return merged, probe_rows


def _filter_iteration_inputs(
    raw_report: Mapping[str, Any],
    pass_run_summary: Mapping[str, Any],
    *,
    plugin_slug: str,
    legacy_run_id: str,
    candidate_key: str,
) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    if not candidate_key:
        return raw_report, pass_run_summary
    raw_items = raw_report.get("suggested_seeds", [])
    rows = pass_run_summary.get("runs", [])
    if not isinstance(raw_items, list) or not isinstance(rows, list):
        return raw_report, pass_run_summary
    selected = [
        item for item in raw_items
        if isinstance(item, Mapping)
        and _candidate_iteration_key(item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id) == candidate_key
    ]
    selected_keys = {_seed_key(item) for item in selected}
    filtered_rows = [row for row in rows if isinstance(row, Mapping) and _run_key(row) in selected_keys]
    raw_copy = deepcopy(dict(raw_report))
    summary_copy = deepcopy(dict(pass_run_summary))
    raw_copy["suggested_seeds"] = selected
    summary_copy["runs"] = filtered_rows
    return raw_copy, summary_copy


def _missing_known_parameters(
    known_parameters: list[Mapping[str, Any]],
    observed_parameters: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    observed = {
        identity for parameter in observed_parameters
        if (identity := canonical_runtime_parameter_identity(parameter)) is not None
    }
    missing: list[dict[str, Any]] = []
    for parameter in known_parameters:
        identity = canonical_runtime_parameter_identity(parameter)
        if identity is not None and identity not in observed:
            missing.append(dict(parameter))
    return missing


def _runtime_candidate_diagnostics(
    zend: Mapping[str, Any],
    canonical_callback: str,
    *,
    fixed_parameters: Mapping[str, Any],
) -> tuple[int, dict[str, int]]:
    """Count valid direct candidates and classify simple pre-normalization rejects."""
    summaries = zend.get("callback_summaries")
    if not isinstance(summaries, list):
        return 0, {}
    matched = [
        summary for summary in summaries
        if isinstance(summary, Mapping) and str(summary.get("callback") or "") == canonical_callback
    ]
    if len(matched) != 1 or not isinstance(matched[0].get("unique_parameters"), list):
        return 0, {}
    count = 0
    reasons: dict[str, int] = {}
    for parameter in matched[0]["unique_parameters"]:
        if not isinstance(parameter, Mapping):
            continue
        source = str(parameter.get("source") or "").upper()
        path = parameter.get("path")
        try:
            observed_count = int(parameter.get("observed_count") or 0)
        except (TypeError, ValueError):
            continue
        if (
            source not in {"GET", "POST", "REQUEST", "COOKIE"}
            or not isinstance(path, list)
            or len(path) != 1
            or not isinstance(path[0], str)
            or not path[0]
            or (source == "COOKIE" and is_wordpress_auth_cookie(path[0]))
            or observed_count < 1
        ):
            continue
        count += 1
        name = path[0]
        if name in fixed_parameters:
            reason = "fixed_parameter"
        else:
            forms = parameter.get("access_forms")
            operations = {
                str(value).strip().lower()
                for value in forms
                if str(value).strip()
            } if isinstance(forms, list) else set()
            reason = "unsupported_access_operation" if not operations.intersection(
                {"empty", "isset", "null_coalesce", "read"}) else ""
        if reason:
            reasons[reason] = reasons.get(reason, 0) + 1
    return count, reasons


def _security_name(name: str) -> bool:
    lowered = name.lower()
    return any(part in lowered for part in ("nonce", "cookie", "secret", "password", "token", "authorization"))


def combine_final_seed_reports(paths: Sequence[Path], *, expected_count: int | None = None) -> dict[str, Any]:
    if expected_count is not None and len(paths) != expected_count:
        raise ValueError(f"expected {expected_count} final seed reports, got {len(paths)}")
    combined: dict[str, Any] = {"suggested_seeds": []}
    for path in paths:
        payload = _read_json(Path(path))
        items = payload.get("suggested_seeds") if isinstance(payload, Mapping) else None
        if not isinstance(items, list):
            raise ValueError(f"{path} must contain a suggested_seeds array")
        combined["suggested_seeds"].extend(item for item in items if isinstance(item, Mapping))
    return _block_ambiguous_probe_locations(combined)


def _redacted_probe_seed_report(seed_report: Mapping[str, Any]) -> dict[str, Any]:
    report = deepcopy(dict(seed_report))
    items = report.get("suggested_seeds")
    if not isinstance(items, list):
        return report
    redacted: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        row = deepcopy(dict(item))
        seed = row.get("seed")
        if isinstance(seed, dict) and seed.get("probe_variant"):
            seed["body"] = _redact_probe_mapping(seed.get("body"))
            seed["query_params"] = _redact_probe_mapping(seed.get("query_params"))
            seed["cookies"] = _redact_probe_mapping(seed.get("cookies"))
        redacted.append(row)
    report["suggested_seeds"] = redacted
    return report


def _redact_probe_mapping(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): "redacted" for key in value.keys()}
    return value


def _block_ambiguous_probe_locations(seed_report: Mapping[str, Any]) -> dict[str, Any]:
    report = deepcopy(dict(seed_report))
    items = report.get("suggested_seeds")
    if not isinstance(items, list):
        return report
    grouped: dict[tuple[str, str], set[str]] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        seed = item.get("seed")
        if not isinstance(seed, Mapping) or not seed.get("probe_variant"):
            continue
        identity = _candidate_base_key(
            item,
            plugin_slug=str(item.get("plugin_slug") or ""),
            legacy_run_id="",
        )
        for param in seed.get("input_params", []):
            if not isinstance(param, Mapping) or param.get("fuzzable") is False:
                continue
            name = str(param.get("name") or "")
            location = str(param.get("location") or "")
            if not name or location not in {"form", "json"}:
                continue
            grouped.setdefault((identity, name), set()).add(location)
    ambiguous = {key for key, locations in grouped.items() if locations == {"form", "json"}}
    if not ambiguous:
        return report
    for item in items:
        if not isinstance(item, Mapping):
            continue
        seed = item.get("seed")
        if not isinstance(seed, dict):
            continue
        identity = _candidate_base_key(
            item,
            plugin_slug=str(item.get("plugin_slug") or ""),
            legacy_run_id="",
        )
        parameter_keys = {
            (identity, str(param.get("name") or ""))
            for param in seed.get("input_params", [])
            if isinstance(param, Mapping)
            and param.get("fuzzable") is not False
            and str(param.get("name") or "")
        }
        blocked_names = {
            name for item_identity, name in parameter_keys.intersection(ambiguous)
            if item_identity == identity
        }
        if not blocked_names:
            continue
        input_params = seed.get("input_params")
        if isinstance(input_params, list):
            updated_input_params: list[Any] = []
            for param in input_params:
                if not isinstance(param, Mapping):
                    updated_input_params.append(param)
                    continue
                name = str(param.get("name") or "")
                if name not in blocked_names:
                    updated_input_params.append(param)
                    continue
                blocked_param = dict(param)
                blocked_param["fuzzable"] = False
                blocked_param["block_reason"] = "ambiguous_runtime_probe_location"
                updated_input_params.append(blocked_param)
            seed["input_params"] = updated_input_params
        fuzzable_params = seed.get("fuzzable_params")
        remaining_fuzzable = [
            str(name) for name in fuzzable_params
            if str(name) and str(name) not in blocked_names
        ] if isinstance(fuzzable_params, list) else []
        seed["fuzzable_params"] = list(dict.fromkeys(remaining_fuzzable))
        fixed_params = seed.get("fixed_params") if isinstance(seed.get("fixed_params"), list) else []
        seed["fixed_params"] = list(dict.fromkeys(
            [str(name) for name in fixed_params if str(name)] + sorted(blocked_names)
        ))
        existing_blocked = seed.get("blocked_parameters") if isinstance(seed.get("blocked_parameters"), list) else []
        seed["blocked_parameters"] = list(dict.fromkeys(
            [str(name) for name in existing_blocked if str(name)] + sorted(blocked_names)
        ))
        if seed["fuzzable_params"]:
            continue
        seed["export_allowed"] = False
        seed["replay_allowed"] = True
        seed["block_reason"] = "ambiguous_runtime_probe_location"
        item["generation_status"] = "ambiguous_runtime_probe_location"
        item["generated_reason"] = "ambiguous_runtime_probe_location"
        item["fuzzing_ready"] = False
        item["missing_requirements"] = ["unique_runtime_bucket_location"]
    return report


def list_convergence_targets(
    raw_report: Mapping[str, Any],
    *,
    plugin_slug: str,
    legacy_run_id: str,
    generated_summary: Mapping[str, Any] | None = None,
    pass1_run_summary: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    items = raw_report.get("suggested_seeds", [])
    if not isinstance(items, list):
        raise ValueError("suggested_seeds.json must contain a suggested_seeds array")
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    generated_keys: set[tuple[str, str, str]] | None = None
    pass1_callback_keys: set[tuple[str, str, str]] | None = None
    expected_auth_skip_keys: set[tuple[str, str, str]] = set()
    if generated_summary is not None:
        rows = generated_summary.get("generated")
        if not isinstance(rows, list):
            raise ValueError("generated_config_summary.json must contain a generated array")
        generated_keys = {_run_key(row) for row in rows if isinstance(row, Mapping)}
    if pass1_run_summary is not None:
        rows = pass1_run_summary.get("runs")
        if not isinstance(rows, list):
            raise ValueError("pass1-generated_config_run_summary.json must contain a runs array")
        pass1_callback_keys = {
            _run_key(row)
            for row in rows
            if isinstance(row, Mapping) and row.get("callback_reached") is True
        }
        expected_auth_skip_keys = {
            _run_key(row)
            for row in rows
            if isinstance(row, Mapping) and row.get("expected_auth_skip") is True
        }
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if generated_keys is not None and _seed_key(item) not in generated_keys:
            continue
        if pass1_callback_keys is not None and _seed_key(item) not in pass1_callback_keys:
            continue
        if _seed_key(item) in expected_auth_skip_keys:
            continue
        candidate = candidate_from_seed_item(item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
        key = _candidate_iteration_key(item, plugin_slug=plugin_slug, legacy_run_id=legacy_run_id)
        if key in seen:
            continue
        seen.add(key)
        targets.append({
            "candidate_key": key,
            "hook_name": str(item.get("hook_name") or ""),
            "callback_id": str(item.get("callback_id") or ""),
            "entrypoint_type": str(candidate.get("entrypoint_type") or ""),
            "method": str(candidate.get("method") or ""),
            "route": str(candidate.get("materialized_route") or candidate.get("route") or candidate.get("path") or ""),
        })
    return targets


if __name__ == "__main__":
    raise SystemExit(main())
