"""Gate v0, replay guard discovery and v0 selection for the online-linked coordinator.

``GateRunner`` holds no state of its own: every dependency and piece of campaign
state stays on the coordinator and is read through ``self._host`` each time it is
needed, so overrides assigned on a built coordinator still apply.
"""

from __future__ import annotations

import copy
import json
import zipfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol

from filesystem_paths import filesystem_path
from hook_energy.seed_generation.online_common import config_hash, select_v0, validate_v0_config
from hook_energy.seed_generation.zend_runtime.bridge_cli import _materialize_ajax_runtime_probes
from online_linked.coordination.candidate_identity import _candidate_context_key, _candidate_identity
from online_linked.coordination.errors import OnlineLinkedError
from online_linked.coordination.gate_replay import (
    _RETRY_SECTIONS,
    function_guard_retry_candidates,
    gate_replay_name,
    gate_replay_row,
    guard_replay_summary,
    load_gate_evidence,
    numeric_retry_candidates,
    static_branch_candidates,
    unsent_guard_probes,
)
from online_linked.coordination.request_matching import _parameter_key, _safe_parameter_identity
from online_linked.coordination.worker import CommandRunner
from online_linked.export import PARAMETER_REPLAY_POLICY, parameter_replay_failures
from online_linked.redirect_gate import replay_http_admitted
from seed_generation.config.config_exporter import SeedConfigSkip


class GateHost(Protocol):
    """The coordinator members ``GateRunner`` reads, writes or calls."""

    state: dict[str, Any]
    clock: Callable[[], float]
    resume: bool
    registry: dict[str, Any]
    service: str
    run_command: CommandRunner
    list_artifacts: Callable[[], set[str]]
    load_artifact: Callable[[str], Any]
    list_zend_artifacts: Callable[[], set[str]]
    replay_runner: Callable[..., dict[str, Any]]
    force_replay_only_fn: Callable[[dict[str, Any]], None]
    converge_fn: Callable[..., dict[str, Any]]
    build_config_fn: Callable[..., tuple[str, dict[str, Any]]]
    list_targets_fn: Callable[..., list[dict[str, Any]]]
    config_root: Path
    run_dir: Path
    static_params_zip: Path | None
    plugin_slug: str
    legacy_run_id: str
    suggested_seeds: Path
    bootstrap_config: Path | None
    _reports: dict[str, dict[str, Any]]
    _target_key: str
    _active_container: str
    _replay_evidence: dict[str, dict[str, Any]]
    _gate_evidence: dict[str, Any] | None
    _gate_convergence: dict[str, Any] | None
    _replay_discovery_active: bool
    _raw_report: dict[str, Any] | None
    _targets: list[dict[str, Any]]

    def _record_event(self, event: Mapping[str, Any], *, checkpoint: bool = True) -> dict[str, Any]: ...
    def _write_config(self, version: str, config: Mapping[str, Any], *, replay: bool = False) -> Path: ...
    def _save_replay_artifacts(
        self,
        row: Mapping[str, Any],
        request_dir: Path,
        zend_dir: Path,
        *,
        strict_correlation: bool | None = None,
    ) -> None: ...
    def _baseline_identity_complete(
        self, request: Mapping[str, Any], zend: Mapping[str, Any], parent: Mapping[str, Any],
    ) -> bool: ...
    def _baseline_evidence(self, evidence: Mapping[str, Any], version: Mapping[str, Any]) -> dict[str, str]: ...
    def _parameter_replay_fields(
        self, parent: Mapping[str, Any], child: Mapping[str, Any], baseline: Mapping[str, Any] | None,
    ) -> list[dict[str, str]]: ...
    def _run_pending_probe(
        self,
        *,
        parent: dict[str, Any],
        evidence: Mapping[str, Any],
        raw_report: Mapping[str, Any],
        convergence: Mapping[str, Any],
        probe: Mapping[str, Any],
        seed: Mapping[str, Any],
        deadline: float | None,
    ) -> dict[str, Any] | None: ...


class GateRunner:
    __slots__ = ("_host",)

    def __init__(self, host: GateHost) -> None:
        self._host = host

    def gate_v0(self, version: dict[str, Any], config: Mapping[str, Any], *, deadline: float) -> bool:
        """Require a correlated replay before starting any v0 worker."""
        if deadline - self._host.clock() < 1:
            version["terminal_reason"] = "BUDGET_EXPIRED"
            return False
        replay = copy.deepcopy(dict(config))
        self._host.force_replay_only_fn(replay)
        gate_name, reactivation = gate_replay_name(
            version, resume=self._host.resume, resume_count=self._host.state.get("resume_count", 0),
        )
        path = self._host._write_config(gate_name, replay, replay=True)
        # A child's handoff replay is the proof the exporter rechecks: store reactivations apart.
        child_proof = version.get("replay_result") if str(version.get("version")) != "v0" else None
        child_proof = child_proof if isinstance(child_proof, Mapping) else None
        if child_proof is None:
            version["replay_config_path"] = str(path)
            version["replay_config_hash"] = config_hash(replay)
        parameter_policy = bool(child_proof) and child_proof.get("verification_policy") == PARAMETER_REPLAY_POLICY
        row = gate_replay_row(version, path, config_root=self._host.config_root)
        reason = "V0_CALLBACK_NOT_REACHED"
        readiness: dict[str, Any] = {
            "passed": False, "verification_policy": "callback_baseline_v1",
            "config_path": str(path), "config_hash": config_hash(replay),
        }
        version["readiness"] = readiness
        try:
            if not self._host.registry.get("callback_map", {}).get(version["callback_id"]):
                raise OnlineLinkedError("V0_REGISTRY_MISSING")
            timeout = min(30, int(deadline - self._host.clock()))
            if timeout < 1:
                raise OnlineLinkedError("BUDGET_EXPIRED")
            report = self._host.replay_runner(
                [row], timeout_seconds=timeout, service=self._host.service,
                legacy_run_id=version["worker_run_id"], run_command=self._host.run_command,
                list_artifacts=self._host.list_artifacts, load_artifact=self._host.load_artifact,
                list_zend_artifacts=self._host.list_zend_artifacts, poll_interval_seconds=0, fuzzer_node_id=100,
                # replay_only: one request, redirects not followed, so a finished error response is final.
                stop_on_callback=True, stop_on_error_response=True,
            )
            readiness["runner"] = report
            rows = report.get("runs", [])
            result_row = rows[0] if len(rows) == 1 else {}
            if result_row.get("process_status") == "vuln_found":
                self._host.state.update(terminal_status="VULN_FOUND", terminal_reason="VULN_FOUND")
                return False
            # A failed replay process or a missing artifact says nothing about the callback:
            # report them apart so a full tmpfs or a stalled Docker is not read as plugin behaviour.
            if result_row.get("process_status") in {"failed", "runner_error"}:
                raise OnlineLinkedError("V0_REPLAY_PROCESS_FAILED")
            if result_row.get("validation_status") == "no_artifact":
                raise OnlineLinkedError("V0_REPLAY_NO_ARTIFACT")
            if result_row.get("callback_reached") is not True or result_row.get("validation_status") != "callback_reached":
                raise OnlineLinkedError(reason)
            probe_dir = gate_name + "-probe" if reactivation else "probe"
            request_dir = self._host.run_dir / "versions" / str(version["version"]) / probe_dir / "request"
            zend_dir = request_dir.parent / "zend"
            self._host._save_replay_artifacts(
                {**result_row, "_strict_correlation": False}, request_dir, zend_dir,
            )
            reason = "V0_PROVENANCE_NOT_VERIFIED"
            observation = self._host.converge_fn(
                raw_report=self._host._reports[str(version["version"])], pass_run_summary=report,
                pass_artifacts_dir=request_dir, zend_events_dir=zend_dir, registry=self._host.registry,
                plugin_slug=self._host.plugin_slug, legacy_run_id=version["worker_run_id"],
                known_state={"known_parameters": version.get("known_parameters", [])}, candidate_key=self._host._target_key,
            )
            readiness["convergence"] = observation
            if observation.get("runtime_block_reason") or (observation.get("status") == "REPLAY_FAILED" and not observation.get("missing_parameters")):
                reason = str(observation.get("runtime_block_reason") or "V0_PROVENANCE_NOT_VERIFIED")
                self._host._record_event({"kind": "V0_READINESS", "status": "REJECTED", "reason": reason,
                                    "missing_parameters": observation.get("missing_parameters", [])})
                raise OnlineLinkedError(reason)
            if version["config_type"] != "fuzzing_ready":
                readiness["probe_only"] = True
            gate_evidence = load_gate_evidence(
                version, result_row, request_dir, zend_dir, observation,
                plugin_slug=self._host.plugin_slug,
            )
            if gate_evidence is None or not self._host._baseline_identity_complete(
                gate_evidence["request"], gate_evidence["zend"], version,
            ):
                raise OnlineLinkedError("V0_PROVENANCE_NOT_VERIFIED")
            result_row.update(request_payload=gate_evidence["request"], zend_payload=gate_evidence["zend"])
            self._host._gate_evidence = gate_evidence
            self._host._gate_convergence = copy.deepcopy(dict(observation))
            version["gate_evidence"] = {
                "origin": "v0_gate",
                "request_id": gate_evidence["request_id"],
                "request_name": gate_evidence["request_name"],
                "zend_name": gate_evidence["zend_name"],
                "consumed": False,
            }
            response = gate_evidence["request"].get("response")
            status = response.get("status_code") if isinstance(response, Mapping) else None
            if parameter_policy:
                # Same policy as the handoff that admitted this config: status is diagnostic.
                fields = list(child_proof.get("verified_parameters") or [])
                missing = parameter_replay_failures(fields, gate_evidence["request"], gate_evidence["zend"])
                readiness.update(verification_policy=PARAMETER_REPLAY_POLICY, verified_parameters=fields,
                                 response_status=status)
                if not fields or missing:
                    readiness.update(reason="PARAMETER_REPLAY_NOT_VERIFIED", unverified_parameters=missing)
                    self._host.state.update(terminal_status="PARTIAL", terminal_reason="PARAMETER_REPLAY_NOT_VERIFIED")
                    return False
            elif version["config_type"] == "fuzzing_ready":
                if not replay_http_admitted(
                    gate_evidence["request"], gate_evidence["zend"], callback_id=version["callback_id"],
                    request_id=gate_evidence["request_id"], run_id=version["worker_run_id"], target=config.get("target"),
                ):
                    readiness.update(guard_status="unknown", reason="GUARD_SATISFACTION_UNKNOWN",
                                     response_status=status)
                    if version.get("static_params") and type(status) is int and 300 <= status < 600:
                        # PHUZZ old fuzzes its config whatever the first answer is; an open redirect even answers
                        # 3xx by nature. "passed" stays False, so the config is never exported as proven.
                        return True
                    self._host.state.update(terminal_status="PARTIAL", terminal_reason="GUARD_SATISFACTION_UNKNOWN")
                    return False
            if self._host.clock() >= deadline:
                raise OnlineLinkedError("BUDGET_EXPIRED")
            readiness["baseline_evidence"] = self._host._baseline_evidence(gate_evidence, version)
            readiness["passed"] = True
            return True
        except (OSError, RuntimeError, ValueError) as exc:
            readiness.update(reason=str(exc), passed=False)
            self._host.state.update(terminal_status="NOT_VERIFIED", terminal_reason=str(exc) if isinstance(exc, OnlineLinkedError) else reason)
            return False

    def discover_replay_guards(
        self, child: dict[str, Any], evidence: Mapping[str, Any], *, deadline: float | None,
        running_parent: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Probe guards that a passed AJAX replay hit on fields it never sent.

        A round with no such guard retries each sent non-numeric field with ``"1"``
        and later as an array, and keeps a retry only when its trace shows a field
        the version lacks.
        The running parent sends each probe and child baseline. A descendant replaces
        ``child`` only after its own callback baseline passes; every round adds one
        version, so the loop is bounded by the version and probe caps.
        """
        current = child
        while not (deadline is not None and self._host.clock() >= deadline):
            if self._host.state.get("terminal_status") or not self._host._active_container:
                break
            version_name = str(current["version"])
            raw_report = self._host._reports.get(version_name)
            if raw_report is None or not current.get("replay_config_path"):
                break
            replay_run_id = str(evidence["worker_run_id"])
            replay_dir = self._host.run_dir / "versions" / version_name / "replay"
            try:
                result = self._host.converge_fn(
                    raw_report=raw_report,
                    pass_run_summary=guard_replay_summary(
                        current, evidence, config_root=self._host.config_root, replay_run_id=replay_run_id,
                    ),
                    pass_artifacts_dir=replay_dir / "request",
                    zend_events_dir=replay_dir / "zend",
                    registry=self._host.registry,
                    plugin_slug=self._host.plugin_slug,
                    legacy_run_id=replay_run_id,
                    known_state={"known_parameters": current.get("known_parameters", [])},
                    candidate_key=None,
                    probe_unsent_guards=True,
                    # A 4xx GET child did not prove GET; a passed one keeps its method.
                    method_unverified=current.get("status") == "guard_unverified",
                )
            except (OSError, RuntimeError, ValueError) as exc:
                self._host._record_event({
                    "kind": "REPLAY_GUARD_DISCOVERY", "status": "REJECTED",
                    "reason": "CORRELATION_OR_PROVENANCE_INCOMPLETE", "version": version_name,
                    "request_id": evidence.get("request_id"), "detail": str(exc),
                })
                break
            probes, reason, numeric_seeds = unsent_guard_probes(result), "UNSENT_GUARD", None
            if not probes and current.get("status") == "guard_unverified":
                # A 4xx GET child stopped at a $_POST field (SiteOrigin: empty($_POST['widget'])):
                # only a POST request can carry it. A passed child's worker reports these itself.
                probes = [
                    dict(row) for row in (result.get("pending_probes") or [])
                    if isinstance(row, Mapping) and row.get("method_probe") is True
                ][:1]
                reason = "METHOD_TRANSITION"
            # Without a guard to probe, a sent value is retried: function-guard values, then "1", then the
            # allowlist values static code puts above a read Zend never saw, then an array.
            stages = [reason] if probes else ["FUNCTION_GUARD", "NUMERIC_RETRY", "STATIC_BRANCH", "ARRAY_RETRY"]
            next_child, sent, unavailable = None, False, False
            for stage in stages:
                if sent and (
                    self._host.state.get("terminal_status") or not self._host._active_container
                    or (deadline is not None and self._host.clock() >= deadline)
                ):
                    break
                if stage in {"FUNCTION_GUARD", "NUMERIC_RETRY", "STATIC_BRANCH", "ARRAY_RETRY"}:
                    try:
                        numeric_seeds, probes = (
                            self.function_guard_probes(current, evidence, raw_report) if stage == "FUNCTION_GUARD"
                            else self.numeric_retry_probes(current, evidence, raw_report, result)
                            if stage == "NUMERIC_RETRY" else self.static_branch_probes(current, evidence, raw_report)
                            if stage == "STATIC_BRANCH" else self.array_retry_probes(current, evidence, raw_report, result)
                        )
                    except (OSError, ValueError, zipfile.BadZipFile) as exc:
                        self._host._record_event({
                            "kind": "REPLAY_GUARD_DISCOVERY", "status": "REJECTED", "reason": f"{stage}_UNAVAILABLE",
                            "version": version_name, "request_id": evidence.get("request_id"), "detail": str(exc),
                        })
                        unavailable = True
                        break
                    if not probes:
                        continue
                sent = True
                self._host._record_event({
                    "kind": "REPLAY_GUARD_DISCOVERY", "status": "PENDING", "reason": stage,
                    "version": version_name, "worker_run_id": replay_run_id,
                    "request_id": evidence.get("request_id"),
                    "parameters": [_safe_parameter_identity(row) for row in probes],
                })
                convergence = {
                    **result, "new_parameters": [], "pending_probes": probes,
                    "known_parameters": current.get("known_parameters", []),
                    **({"merged_suggested_seeds": numeric_seeds} if numeric_seeds is not None else {}),
                }
                self._host._replay_discovery_active = True
                try:
                    next_child = self._host._run_pending_probe(
                        parent={**current, "worker_run_id": replay_run_id}, evidence=evidence,
                        raw_report=raw_report, convergence=convergence, probe=probes[0],
                        seed=current.get("seed_item") or {}, deadline=deadline,
                    )
                finally:
                    self._host._replay_discovery_active = False
                if next_child is not None:
                    break
            if unavailable:
                break
            if not sent:
                if current.get("status") == "guard_unverified":
                    # This child ends PARTIAL; say the round found nothing to send.
                    self._host._record_event({
                        "kind": "REPLAY_GUARD_DISCOVERY", "status": "STOPPED", "reason": "NO_PROBE",
                        "version": version_name, "request_id": evidence.get("request_id"),
                    })
                break
            next_evidence = self._host._replay_evidence.pop(str((next_child or {}).get("version") or ""), None)
            if (
                next_child is None or next_evidence is None
                or (next_child.get("replay_result") or {}).get("passed") is not True
            ):
                break
            if running_parent is not None and not self.descendant_proves_batch(running_parent, next_child):
                break  # keep the verified ancestor as the handoff target
            current["worker_status"] = "not_started_superseded"
            current["terminal_reason"] = f"SUPERSEDED_BY_{next_child['version']}"
            covered = {
                _parameter_key(parameter) for parameter in next_child.get("known_parameters") or []
                if isinstance(parameter, Mapping)
            }
            superseded = {
                str(version.get("version")) for version in self._host.state["versions"]
                if version.get("worker_status") == "not_started_superseded"
            }
            if running_parent is not None:
                superseded.add(str(running_parent.get("version")))  # it hands off to the descendant
            transitioned = str(((next_child.get("seed_item") or {}).get("seed") or {}).get("method") or "").upper() == "POST"

            def is_covered(candidate: Mapping[str, Any]) -> bool:
                if candidate.get("method_probe") is True:
                    return transitioned  # the descendant already sends POST
                return _parameter_key(candidate) in covered

            queue = self._host.state.get("pending_probe_queue", [])
            for row in [row for row in queue if row.get("parent_version") in superseded
                        and is_covered(row.get("candidate") or {})]:
                # Otherwise a later drain would stop the descendant to restart this version.
                queue.remove(row)
                self._host._record_event({
                    "kind": "PARAMETER_PROBE", "status": "SKIPPED", "reason": "ADMITTED_FROM_TRACE",
                    "version": row.get("parent_version"), "request_id": (row.get("candidate") or {}).get("request_id"),
                    "candidate": dict(row.get("candidate") or {}),
                })
            self._host._record_event({
                # A 4xx/5xx child is searched for guards but never passes.
                "kind": "CHILD_REPLAY",
                "status": "DEFERRED" if current.get("status") == "guard_unverified" else "PASS",
                "reason": current["terminal_reason"],
                "hook_name": current.get("hook_name"), "version": version_name,
                "probe_id": None, "parameter": None,
                "timing": dict((current.get("replay_result") or {}).get("timing") or {}),
            })
            current, evidence = next_child, next_evidence
        if child.get("status") == "guard_unverified":
            # A 4xx/5xx child can never pass a gate again: a drain that restarted it for a queued
            # sibling probe would stop the handed-off descendant and end the campaign.
            queue = self._host.state.get("pending_probe_queue", [])
            for row in [row for row in queue if row.get("parent_version") == child["version"]]:
                queue.remove(row)
                self._host._record_event({
                    "kind": "PARAMETER_PROBE", "status": "SKIPPED", "reason": "PARENT_NOT_VERIFIED",
                    "version": row.get("parent_version"), "request_id": (row.get("candidate") or {}).get("request_id"),
                    "candidate": dict(row.get("candidate") or {}),
                })
        return current

    def _text_field_candidates(
        self, current: Mapping[str, Any], evidence: Mapping[str, Any], replay_result: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Sent fields whose text value this replay reads and no earlier retry has proven."""
        config = json.loads(filesystem_path(Path(str(current["config_path"]))).read_text(encoding="utf-8-sig"))
        # A field already sent with a function-guard value keeps it: "1" would undo that flip.
        retried = {
            (str(field.get("bucket")), str(field.get("name")))
            for field in current.get("numeric_retry_fields") or [] if isinstance(field, Mapping)
        }
        return [
            candidate for candidate in numeric_retry_candidates(
                current.get("known_parameters"), replay_result.get("observed_parameters"), config, evidence,
            ) if (
                _RETRY_SECTIONS.get((str(candidate.get("source") or "").upper(), str(candidate.get("location") or ""))),
                str(candidate.get("name")),
            ) not in retried
        ]

    def numeric_retry_probes(
        self, current: Mapping[str, Any], evidence: Mapping[str, Any], raw_report: Mapping[str, Any],
        replay_result: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Materialize one ``"1"`` probe per sent field a number guard may stop (see the spec of 2026-12-08)."""
        candidates = self._text_field_candidates(current, evidence, replay_result)
        if not candidates:
            return None, []
        return _materialize_ajax_runtime_probes(raw_report, candidates)

    def array_retry_probes(
        self, current: Mapping[str, Any], evidence: Mapping[str, Any], raw_report: Mapping[str, Any],
        replay_result: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Materialize one ``name[0][0]=1`` probe per top-level field, unless an array already showed nothing new.

        Two levels, because ``$item["key"]`` on a string is an error in PHP 8.
        """
        tried = {
            (str(candidate.get("source") or "").upper(), str(candidate.get("name")))
            for attempt in self._host.state.get("probe_attempts", [])
            if isinstance(candidate := attempt.get("candidate"), Mapping) and candidate.get("probe_name")
            and attempt.get("reason") == "NUMERIC_PROBE_NO_NEW_PARAMETER"
        }
        candidates = [
            candidate for candidate in self._text_field_candidates(current, evidence, replay_result)
            if "[" not in str(candidate["name"])
            and (str(candidate["source"]).upper(), str(candidate["name"])) not in tried
        ]
        if not candidates:
            return None, []
        merged, rows = _materialize_ajax_runtime_probes(raw_report, candidates)
        return merged, [{**row, "probe_name": f"{row['name']}[0][0]"} for row in rows]

    def function_guard_probes(
        self, current: Mapping[str, Any], evidence: Mapping[str, Any], raw_report: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Materialize one probe per value expected to flip a function guard of this replay (spec 2026-12-09 §5)."""
        config = json.loads(filesystem_path(Path(str(current["config_path"]))).read_text(encoding="utf-8-sig"))
        candidates = function_guard_retry_candidates(
            current.get("known_parameters"), config, evidence, list(current.get("flipped_guard_keys") or []),
        )
        return self._guard_value_probes(raw_report, candidates)

    def static_branch_probes(
        self, current: Mapping[str, Any], evidence: Mapping[str, Any], raw_report: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Materialize one probe per allowlist value that static code puts above an untouched read (spec 2026-12-17)."""
        from online_linked.static_params import classify_sites, load_callback_source, static_read_sites, touched_inputs

        # A worker_poll chain must prove every new field in its last replay; a new branch stops reading the old ones.
        if self._host.static_params_zip is None or current.get("evidence_origin", "worker_poll") == "worker_poll":
            return None, []
        config_path = Path(str(current["config_path"]))
        config = json.loads(filesystem_path(config_path).read_text(encoding="utf-8-sig"))
        metadata = config.get("metadata") if isinstance(config.get("metadata"), Mapping) else {}
        source = load_callback_source(self._host.static_params_zip, self._host.plugin_slug, metadata)
        if source is None:
            return None, []
        touched = touched_inputs(self._host.run_dir, str(metadata.get("callback_repr") or ""))
        # Static primary rows sit in the config before any read; only a Zend read proves them.
        unproven = [(f"{location}_params", str(name)) for location, name in current.get("static_params") or []
                    if location in {"body", "query"}]
        untouched = classify_sites(static_read_sites(source), config_path, touched, unproven=unproven)["untouched"]
        tried = {
            (str(candidate.get("source") or "").upper(), str(candidate.get("name")), str(candidate["probe_value"]))
            for attempt in self._host.state.get("probe_attempts", [])
            if isinstance(candidate := attempt.get("candidate"), Mapping) and candidate.get("probe_value") is not None
        }
        candidates = static_branch_candidates(
            current.get("known_parameters"), config, evidence, source, untouched, tried,
        )
        return self._guard_value_probes(raw_report, candidates)

    def _guard_value_probes(
        self, raw_report: Mapping[str, Any], candidates: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """One probe seed per field; each candidate's value is applied to the probe config on its own."""
        if not candidates:
            return None, []
        merged, rows = _materialize_ajax_runtime_probes(raw_report, candidates)
        # One probe seed per field; each value is applied to the probe config on its own.
        by_field = {(str(row.get("source") or "").upper(), str(row.get("name"))): row for row in rows}
        probes = [
            {**by_field[field], "probe_value": str(candidate["probe_value"]), "guard_key": candidate["guard_key"],
             "expected_result": candidate["expected_result"], "guard_ambiguous": candidate["guard_ambiguous"],
             **({"static_branch": True} if candidate.get("static_branch") is True else {})}
            for candidate in candidates
            if (field := (str(candidate.get("source") or "").upper(), str(candidate.get("name")))) in by_field
        ]
        return (merged, probes) if probes else (None, [])

    def descendant_proves_batch(self, running_parent: Mapping[str, Any], descendant: dict[str, Any]) -> bool:
        """The worker gets the last descendant: its own replay must prove every field new over the parent."""
        replay_result = descendant["replay_result"]
        if descendant.get("evidence_origin", "worker_poll") != "worker_poll":
            return True
        rows = (replay_result.get("runner") or {}).get("runs") or [{}]
        proof = {"request": rows[0].get("request_payload") or {}, "zend": rows[0].get("zend_payload") or {}}
        batch = self._host._parameter_replay_fields(running_parent, descendant, proof)
        if not batch:
            return True
        replay_result.update(verification_policy=PARAMETER_REPLAY_POLICY, verified_parameters=batch)
        missing = parameter_replay_failures(batch, proof["request"], proof["zend"])
        if not missing:
            return True
        replay_result.update(passed=False, unverified_parameters=missing)
        descendant.update(status="replay_failed", worker_status="not_started_replay_failed",
                          terminal_reason="PARAMETER_REPLAY_NOT_VERIFIED")
        self._host._record_event({
            "kind": "CHILD_REPLAY", "status": "REJECTED", "reason": "PARAMETER_REPLAY_NOT_VERIFIED",
            "hook_name": descendant.get("hook_name"), "version": descendant.get("version"),
            "probe_id": None, "parameter": None, "timing": dict(replay_result.get("timing") or {}),
        })
        return False

    def select_v0(self) -> tuple[Mapping[str, Any], dict[str, Any], str] | None:
        payload = json.loads(filesystem_path(self._host.suggested_seeds).read_text(encoding="utf-8-sig"))
        if not isinstance(payload, Mapping) or not isinstance(payload.get("suggested_seeds"), list):
            raise ValueError("suggested_seeds.json must contain a suggested_seeds array")
        self._host._raw_report = copy.deepcopy(dict(payload))
        selected: tuple[Mapping[str, Any], dict[str, Any]] | None = None
        for item in payload["suggested_seeds"]:
            if not isinstance(item, Mapping):
                continue
            try:
                _, config = self._host.build_config_fn(item, target_base="http://web", rest_route_fallback=True)
            except SeedConfigSkip:
                try:
                    _, config = self._host.build_config_fn(
                        item,
                        target_base="http://web",
                        replay_only=True,
                        rest_route_fallback=True,
                    )
                except SeedConfigSkip:
                    continue
            valid, _ = validate_v0_config(config, require_fuzzing_ready=False)
            if valid:
                selected = (item, config)
                break
        if selected is None:
            if self._host.bootstrap_config is None or not filesystem_path(self._host.bootstrap_config).is_file():
                return None
            selected = select_v0(self._host.suggested_seeds, self._host.bootstrap_config)
            if selected is None:
                return None
        self._host._targets = self._host.list_targets_fn(
            self._host._raw_report,
            plugin_slug=self._host.plugin_slug,
            legacy_run_id=f"{self._host.legacy_run_id}-v0",
        )
        item = selected[0]
        matches = [
            target for target in self._host._targets
            if str(target.get("hook_name") or "") == str(item.get("hook_name") or "")
            and str(target.get("callback_id") or "") == str(item.get("callback_id") or "")
            and str(target.get("method") or "").upper() == str(selected[1].get("metadata", {}).get("resolved_method") or "").upper()
        ]
        if len(matches) != 1:
            return None
        context_key = _candidate_context_key(item, self._host.plugin_slug)
        self._host.state["candidate_context_key"] = context_key
        if context_key not in self._host.state["queued_candidate_context_keys"]:
            self._host.state["queued_candidate_context_keys"].append(context_key)
        identity = _candidate_identity(item, self._host.plugin_slug)
        if identity not in self._host.state["queued_candidate_ids"]:
            self._host.state["queued_candidate_ids"].append(identity)
        return selected[0], selected[1], str(matches[0].get("candidate_key") or "")
