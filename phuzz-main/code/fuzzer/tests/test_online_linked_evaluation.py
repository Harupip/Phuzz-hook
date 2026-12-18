"""Phase 1 reach evidence: which input each handler first read, in which phase, with redacted proof.

The experiment compares runs by what they reached, so a read credited to the wrong
handler, a later phase overwriting an earlier one, or an unredacted copy on disk would
each make the comparison lie.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import tests.test_online_linked_coordinator as coordinator_tests
import tests.test_online_linked_static_primary as static_primary_tests
from online_linked.evaluation import (
    CONTRIBUTION_LIMIT,
    changed_param_names,
    classify_contribution,
    comparable,
    compare_runs,
    handler_executed,
    main,
    phase_of_trace,
    reached_inputs,
    record_reach,
    run_validity,
    write_evaluation,
)
from online_linked.static_params import write_static_params_report


def ev(source, path, operation, callback, line=10):
    return {"source": source, "path": path, "operation": operation, "line": line,
            "callback_context": {"attributed": True, "root_callback": callback, "depth": 0}}


def zend(events, comparison=()):
    return {"request_id": "r1", "events": list(events), "comparison_events": list(comparison)}


class ReachedInputsTests(unittest.TestCase):
    def test_read_by_right_handler_counts(self):
        z = zend([ev("POST", ["plan"], "read", "Demo::run"), ev("POST", ["x"], "in_array", "Demo::run"),
                  ev("POST", ["y"], "read", "Other::run")],
                 comparison=[ev("POST", ["z"], "read", "Demo::run")])
        self.assertEqual(set(reached_inputs(z, "Demo::run")), {("POST", "plan")})

    def test_isset_and_empty_count_and_keep_first_line(self):
        z = zend([ev("GET", ["a"], "isset", "Demo::run", line=4), ev("GET", ["a"], "read", "Demo::run", line=9),
                  ev("COOKIE", ["c"], "empty", "Demo::run", line=5), ev("SERVER", ["s"], "read", "Demo::run")])
        self.assertEqual(reached_inputs(z, "Demo::run"), {("GET", "a"): 4, ("COOKIE", "c"): 5})

    def test_unattributed_read_does_not_count(self):
        event = ev("POST", ["plan"], "read", "Demo::run")
        event["callback_context"]["attributed"] = False
        self.assertEqual(reached_inputs(zend([event]), "Demo::run"), {})

    def test_handler_executed_needs_an_event_of_that_handler(self):
        z = zend([ev("POST", ["x"], "in_array", "Demo::run")])
        self.assertTrue(handler_executed(z, "Demo::run"))
        self.assertFalse(handler_executed(z, "Other::run"))


class RecordReachTests(unittest.TestCase):
    def record(self, reach, phase, timestamp, request_id):
        return record_reach(reach, zend([ev("POST", ["plan"], "read", "Demo::run", line=7)]), "Demo::run",
                            phase=phase, version="v1", request_id=request_id,
                            trace_file=f"evidence/{request_id}.json", timestamp=timestamp)

    def test_first_reached_keeps_earliest_phase(self):
        # Replay ran first in time; the fuzz read later must not take its place.
        reach = {}
        self.assertEqual(self.record(reach, "replay", "2026-12-18 10:00:01", "rep"), [("POST", "plan")])
        self.assertEqual(self.record(reach, "fuzz", "2026-12-18 10:00:05", "fz"), [])
        self.assertEqual(reach["params"]["POST:plan"]["phase"], "replay")

    def test_earlier_trace_recorded_later_still_wins(self):
        # Replay and probe traces are scanned when the candidate ends, after the worker polls.
        reach = {}
        self.record(reach, "fuzz", "2026-12-18 10:00:05", "fz")
        self.assertEqual(self.record(reach, "replay", "2026-12-18 10:00:01", "rep"), [("POST", "plan")])
        self.assertEqual(reach["params"]["POST:plan"]["phase"], "replay")
        self.assertEqual(reach["params"]["POST:plan"]["request_id"], "rep")

    def test_fuzz_only_trace_gives_phase_fuzz(self):
        reach = {}
        self.record(reach, "fuzz", "2026-12-18 10:00:05", "fz")
        self.assertEqual(reach, {"executed": True, "params": {"POST:plan": {
            "phase": "fuzz", "version": "v1", "request_id": "fz", "trace_file": "evidence/fz.json",
            "line": 7, "timestamp": "2026-12-18 10:00:05"}}})

    def test_trace_without_reads_marks_executed_only(self):
        reach = {}
        self.assertEqual(record_reach(reach, zend([ev("POST", ["x"], "in_array", "Demo::run")]), "Demo::run",
                                      phase="fuzz", version="v0", request_id="r", trace_file="t"), [])
        self.assertEqual(reach, {"executed": True, "params": {}})


class PhaseOfTraceTests(unittest.TestCase):
    def test_phase_of_trace_names(self):
        table = {
            "versions/v1/replay/zend/r.json": "replay",
            "versions/v0/probe/zend/r.json": "replay",
            "versions/v2/reactivation-probe/zend/r.json": "replay",
            "versions/v0/probe/p1/zend/r.json": "probe",
            "versions/v0/contribution/1/zend/r.json": "contribution",
            "versions/v0/observation/zend/r.json": "fuzz",
            "versions/v0/zend/r.json": "",
            "other/zend/r.json": "",
        }
        for path, phase in table.items():
            with self.subTest(path=path):
                self.assertEqual(phase_of_trace(path), phase)
        self.assertEqual(phase_of_trace("versions\\v0\\probe\\p1\\zend\\r.json"), "probe")


class CoordinatorReachTests(unittest.TestCase):
    make_coordinator = coordinator_tests.OnlineLinkedCoordinatorTests.make_coordinator
    make_probe_context = coordinator_tests.OnlineLinkedCoordinatorTests.make_probe_context

    def poll(self, root: Path, *, record: bool):
        coordinator, _, _, _ = self.make_probe_context(root, [])
        coordinator.record_reach = record
        callback = coordinator._version("v0")["canonical_callback"]
        comparison = ev("POST", ["pass"], "===", callback)
        comparison.update(runtime_value="secret123", comparison_value="secret123")
        coordinator.runtime_batch_reader = lambda **kwargs: {"pairs": [{
            "request_name": "req-v0.json",
            "request": {
                "request_id": "req-v0", "legacy_run_id": "run-v0", "target_plugin": "fixture",
                "http_method": "POST", "timestamp": "2026-12-18 10:00:05",
                "request_params": {"body_params": {"action": "fixture", "plan": "gold", "pass": "secret123"}},
            },
            "zend_name": "req-v0.json",
            "zend": {"request_id": "req-v0", "run_id": "run-v0",
                     "events": [ev("POST", ["plan"], "read", callback), ev("POST", ["pass"], "read", callback)],
                     "comparison_events": [comparison]},
        }], "stats": {}}
        with patch.object(coordinator, "_discover_runtime_candidates", return_value=[]):
            coordinator.read_new_runtime_evidence(deadline=10.0)
        return coordinator

    def test_worker_poll_records_reach_in_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = self.poll(Path(tmp), record=True)
            reach = coordinator.state["reach"]
            self.assertTrue(reach["executed"])
            self.assertEqual(reach["params"]["POST:plan"]["phase"], "fuzz")
            self.assertEqual(reach["params"]["POST:plan"]["version"], "v0")
            self.assertEqual(reach["params"]["POST:plan"]["request_id"], "req-v0")
            self.assertEqual(reach["params"]["POST:plan"]["trace_file"], "evidence/req-v0.json")
            # cost.requests of evaluation.json counts the traces folded into reach.
            self.assertEqual(reach["traces"], 1)
            saved = json.loads(coordinator.state_path.read_text(encoding="utf-8"))
            self.assertIn("POST:plan", saved["reach"]["params"])

    def test_reach_failure_never_changes_the_candidate(self):
        # Evidence is a side record: a bad plugin ZIP or a failed write must not abort fuzzing.
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                coordinator, _, _, _ = self.make_probe_context(Path(tmp), [])
                coordinator.record_reach = True
                coordinator.plugin_zip = Path(tmp) / "missing.zip"
                callback = coordinator._version("v0")["canonical_callback"]
                coordinator.runtime_batch_reader = lambda **kwargs: {"pairs": [{
                    "request_name": "req-v0.json",
                    "request": {"request_id": "req-v0", "legacy_run_id": "run-v0", "target_plugin": "fixture",
                                "http_method": "POST", "request_params": {"body_params": {"plan": "gold"}}},
                    "zend_name": "req-v0.json",
                    "zend": {"request_id": "req-v0", "run_id": "run-v0",
                             "events": [ev("POST", ["plan"], "read", callback)]}}], "stats": {}}
                with patch.object(coordinator, "_discover_runtime_candidates", return_value=[]):
                    evidence = coordinator.read_new_runtime_evidence(deadline=10.0)
            self.assertEqual([item["request_id"] for item in evidence], ["req-v0"])
            self.assertIsNone(coordinator.state["terminal_status"])
            self.assertIn("REACH_RECORD_FAILED", stderr.getvalue())

    def test_options_off_no_reach_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = self.poll(Path(tmp), record=False)
            self.assertNotIn("reach", coordinator.state)
            self.assertFalse((coordinator.run_dir / "evidence").exists())

    def test_evidence_copy_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = self.poll(Path(tmp), record=True)
            text = (coordinator.run_dir / "evidence" / "req-v0.json").read_text(encoding="utf-8")
            self.assertNotIn("secret123", text)
            # No plugin ZIP: no literal is known, so even the plain value is hidden.
            self.assertNotIn("gold", text)
            evidence = json.loads(text)
            self.assertEqual(evidence["request"]["request_params"]["body_params"]["pass"], "<redacted>")
            self.assertEqual(evidence["phase"], "fuzz")

    def test_replay_and_probe_traces_are_scanned_when_the_candidate_ends(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = self.poll(Path(tmp), record=True)
            callback = coordinator._version("v0")["canonical_callback"]
            for folder, request_id, stamp, name in (
                    ("replay", "rep-1", "2026-12-18 10:00:01", "plan"),
                    ("probe/p1", "prb-1", "2026-12-18 10:00:02", "extra")):
                base = coordinator.run_dir / "versions" / "v0" / folder
                (base / "zend").mkdir(parents=True)
                (base / "request").mkdir(parents=True)
                (base / "zend" / f"{request_id}.json").write_text(json.dumps(
                    {"request_id": request_id, "events": [ev("POST", [name], "read", callback)]}), encoding="utf-8")
                (base / "request" / f"{request_id}.json").write_text(json.dumps(
                    {"request_id": request_id, "timestamp": stamp}), encoding="utf-8")
            with patch.object(coordinator, "_run_candidate", return_value=0), \
                    patch.object(coordinator, "_timeline_fuzz_rows"):
                coordinator.run()
            saved = json.loads(coordinator.state_path.read_text(encoding="utf-8"))["reach"]["params"]
            self.assertEqual(saved["POST:plan"]["phase"], "replay")
            self.assertEqual(saved["POST:plan"]["request_id"], "rep-1")
            self.assertEqual(saved["POST:extra"]["phase"], "probe")
            self.assertTrue((coordinator.run_dir / "evidence" / "prb-1.json").is_file())


class ContributionTests(unittest.TestCase):
    """A fuzz-first read only counts as the fuzzer's contribution when fuzz-baseline-fuzz says so."""

    make_coordinator = coordinator_tests.OnlineLinkedCoordinatorTests.make_coordinator
    make_probe_context = coordinator_tests.OnlineLinkedCoordinatorTests.make_probe_context

    def test_classification_table(self):
        self.assertEqual(classify_contribution(True, False, True), "contribution_evidence")
        self.assertEqual(classify_contribution(True, True, False), "reproduced_baseline_also")
        self.assertEqual(classify_contribution(False, True, True), "reproduced_baseline_also")
        self.assertEqual(classify_contribution(True, True, True), "reproduced_baseline_also")
        self.assertEqual(classify_contribution(True, False, False), "reproduced_unstable")
        self.assertEqual(classify_contribution(False, False, True), "reproduced_unstable")
        self.assertEqual(classify_contribution(False, False, False), "not_reproduced")
        self.assertEqual(classify_contribution(False, True, False), "not_reproduced")

    def test_changed_param_names_names_only(self):
        config = {"query_params": {"data": [{"name": "q", "value": "1"}]},
                  "body_params": {"data": [{"name": "action", "value": "fixture"}, {"name": "seed", "value": "base"},
                                           {"name": "plan", "value": "basic"}]}}
        request = {"request_params": {"query_params": {"q": "1"},
                                      "body_params": {"action": "fixture", "seed": "s3cr3t-value", "plan": "basic",
                                                      "extra": "zzz"}}}
        names = changed_param_names(request, config)
        self.assertEqual(names, ["seed"])
        self.assertNotIn("s3cr3t-value", json.dumps(names))

    def context(self, root: Path, params: int, budget: list[int], *, seen: list[str] | None = None,
                reached_when: str = "mutated"):
        coordinator, _, _, _ = self.make_probe_context(root, [])
        coordinator.record_reach = True
        coordinator.contribution_budget = budget
        callback = coordinator._version("v0")["canonical_callback"]
        names = [f"p{i}" for i in range(params)]
        coordinator.state["reach"] = {"executed": True, "params": {
            f"POST:{name}": {"phase": "fuzz", "version": "v0", "request_id": "req-v0",
                             "trace_file": "evidence/req-v0.json", "line": 3, "timestamp": "t"}
            for name in names}}
        coordinator._reach_requests = {"req-v0": {
            "request_id": "req-v0", "http_method": "POST",
            "request_params": {"body_params": {"action": "fixture", "seed": "mutated"}}}}

        def replay(rows, **kwargs):
            config = json.loads((coordinator.config_root / (rows[0]["config_slug"] + ".json")).read_text(encoding="utf-8"))
            seed = {row["name"]: row["value"] for row in config["body_params"]["data"]}["seed"]
            if seen is not None:
                seen.append(seed)
            request_id = kwargs["legacy_run_id"].rsplit("-", 1)[-1] + "-" + str(len(seen or []))
            events = [ev("POST", [name], "read", callback) for name in names] if seed == reached_when else []
            return {"runs": [{**rows[0], "process_status": "exited", "callback_reached": True,
                              "validation_status": "callback_reached",
                              "matched_artifact": f"{request_id}.json", "zend_artifact": f"{request_id}.json",
                              "request_payload": {"request_id": request_id, "timestamp": "t2"},
                              "zend_payload": {"request_id": request_id, "events": events}}]}

        coordinator.replay_runner = replay
        return coordinator

    def test_order_is_fuzz_baseline_fuzz(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen: list[str] = []
            coordinator = self.context(Path(tmp), 1, [0], seen=seen)
            coordinator._run_contribution_checks(coordinator._version("v0"))
            self.assertEqual(seen, ["mutated", "base", "mutated"])
            check = coordinator.state["reach"]["params"]["POST:p0"]["contribution_check"]
            self.assertEqual(check, {"result": "contribution_evidence", "changed_params": ["seed"]})
            traces = sorted(path.relative_to(coordinator.run_dir).as_posix()
                            for path in (coordinator.run_dir / "versions" / "v0" / "contribution").rglob("*.json"))
            self.assertEqual(len([t for t in traces if "/zend/" in t]), 3)
            self.assertTrue(all(t.startswith("versions/v0/contribution/1/") for t in traces))

    def test_baseline_that_also_reaches_is_not_contribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = self.context(Path(tmp), 1, [0], reached_when="base")
            coordinator._run_contribution_checks(coordinator._version("v0"))
            self.assertEqual(coordinator.state["reach"]["params"]["POST:p0"]["contribution_check"]["result"],
                             "not_reproduced")

    def test_limit_twenty_per_run_then_not_run(self):
        budget = [0]
        results = []
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for root, params in ((Path(first), 11), (Path(second), 10)):
                coordinator = self.context(root, params, budget)
                coordinator._run_contribution_checks(coordinator._version("v0"))
                results += [entry["contribution_check"] for entry in coordinator.state["reach"]["params"].values()]
        self.assertEqual(CONTRIBUTION_LIMIT, 20)
        self.assertEqual(budget, [20])
        skipped = [check for check in results if check["result"] == "not_run"]
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["reason"], "CONTRIBUTION_LIMIT_REACHED")

    def test_missing_request_is_not_run_and_uses_no_budget(self):
        # A resumed candidate lost the unredacted fuzz request (it is never written to disk).
        with tempfile.TemporaryDirectory() as tmp:
            budget = [0]
            coordinator = self.context(Path(tmp), 1, budget)
            coordinator._reach_requests = {}
            coordinator._run_contribution_checks(coordinator._version("v0"))
            check = coordinator.state["reach"]["params"]["POST:p0"]["contribution_check"]
            self.assertEqual((check["result"], check["reason"]), ("not_run", "REQUEST_ARTIFACT_MISSING"))
            self.assertEqual(budget, [0])

    def test_replay_first_param_is_not_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen: list[str] = []
            coordinator = self.context(Path(tmp), 1, [0], seen=seen)
            coordinator.state["reach"]["params"]["POST:p0"]["phase"] = "replay"
            coordinator._run_contribution_checks(coordinator._version("v0"))
            self.assertEqual(seen, [])
            self.assertNotIn("contribution_check", coordinator.state["reach"]["params"]["POST:p0"])

    def test_candidate_end_runs_checks_after_the_replay_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen: list[str] = []
            coordinator = self.context(Path(tmp), 1, [0], seen=seen)
            with patch.object(coordinator, "_run_candidate", return_value=0), \
                    patch.object(coordinator, "_timeline_fuzz_rows"):
                coordinator.run()
            saved = json.loads(coordinator.state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["reach"]["params"]["POST:p0"]["contribution_check"]["result"],
                             "contribution_evidence")


AJAX = "/wp-admin/admin-ajax.php"
BUDGET = {"max_seconds": 600, "max_versions": 8, "campaign_seconds": 3600, "parallel": False, "parallel_nodes": 10}


def conditions(**extra):
    values = {"zip_sha256": "z" * 64, "code_commit": "c0ffee", "experiment": True, "experiment_seed": 7,
              "budget": dict(BUDGET), "arm": {"agt_all_gateways": 1, "static_primary": 1},
              "environment_reset": True, "tmpfs_percent_start": 3.0}
    values.update(extra)
    return values


def candidate(index, hook, *, source=None, callback="H", terminal="BOUNDED_ONLINE_COMPLETE", reason="",
              method="POST", route=""):
    item = {"hook_name": hook, "callback_id": f"cb-{callback}", "callback_repr": callback,
            "seed": {"path": "/wp-json/" if route else AJAX, "method": method, "resolved_method": method,
                     "query_params": {}}}
    if route:
        item["route"] = route
    record = {"index": index, "hook_name": hook, "callback_id": f"cb-{callback}", "identity": f"id-{index}",
              "run_id": f"run-{index}", "item": item, "terminal_status": terminal, "terminal_reason": reason}
    if source:
        record["discovery_source"] = item["discovery_source"] = source
    return record


class BatchFixture:
    """A finished batch on disk: batch-state.json, one state.json per candidate, final-config-summary.json."""

    def __init__(self, root: Path, *, static_status: str | None = "ok"):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.candidates, self.summaries = [], []
        self.static_status = static_status
        self.extra: dict = {}

    def add(self, record, *, reach=None, final_body=(), v0_body=None, versions=1, events=(), probes=0,
            seconds=10.0, readiness=False, static_params=()):
        run = self.root / f"c{record['index']}"
        run.mkdir()
        config = run / "final.json"
        config.write_text(json.dumps({"body_params": {"data": [{"name": n, "value": "v"} for n in final_body],
                                                      "fuzz": [], "fixed": []}}), encoding="utf-8")
        v0 = run / "v0.json"
        v0.write_text(json.dumps({"body_params": {"data": [{"name": n, "value": "v"}
                                                           for n in (final_body if v0_body is None else v0_body)],
                                                  "fuzz": [], "fixed": []}}), encoding="utf-8")
        state = {"versions": [{"version": f"v{i}", "config_path": str(v0 if i == 0 else config),
                               "known_parameters": [], "readiness": {"passed": readiness and i == 0}}
                              for i in range(versions)],
                 "probe_attempts": [{} for _ in range(probes)], "events": list(events),
                 "budget": {"elapsed_seconds": seconds}}
        if reach is not None:
            state["reach"] = {"executed": bool(reach.pop("_executed", True)), "params": reach, "traces": 4}
        (run / "state.json").write_text(json.dumps(state), encoding="utf-8")
        record["state_path"] = str(run / "state.json")
        if static_params:
            record["item"]["static_params"] = [list(row) for row in static_params]
        self.candidates.append(record)
        self.summaries.append({"identity": record["identity"], "hook_name": record["hook_name"],
                               "selected_version": f"v{versions - 1}", "config_path": str(config)})

    def write(self, **batch_extra) -> Path:
        batch = {"plugin_slug": "demo", "candidates": self.candidates, "campaign_status": "complete",
                 "resume_context": {"budgets": [600, None, 8, None, 50, None, 3600, None]}, **batch_extra}
        if self.static_status is not None:
            batch["static_primary"] = {"status": self.static_status, "reason": ""}
        path = self.root / "batch-state.json"
        path.write_text(json.dumps(batch), encoding="utf-8")
        (self.root / "final-config-summary.json").write_text(json.dumps({"candidates": self.summaries}),
                                                            encoding="utf-8")
        return path


def first(phase, timestamp="2026-12-18 10:00:00", check=None):
    entry = {"phase": phase, "version": "v0", "request_id": "r", "trace_file": "evidence/r.json", "line": 1,
             "timestamp": timestamp}
    if check:
        entry["contribution_check"] = check
    return entry


def validity(batch=None, **kwargs):
    values = {"php_log_text": "", "tmpfs_percent": (3.0, 4.0), "agt_report": None, "environment_reset": True}
    values.update(kwargs)
    return run_validity(batch if batch is not None else {"candidates": []}, **values)


class RunValidityTests(unittest.TestCase):
    """A run is valid only when nothing outside the arm under test could have changed its numbers."""

    def test_clean_run_is_valid(self):
        self.assertEqual(validity(), {"status": "completed", "validity": "valid", "invalid_reasons": []})

    def test_static_primary_unavailable(self):
        for status in ("failed", "no_input"):
            result = validity({"candidates": [], "static_primary": {"status": status, "reason": "x"}})
            self.assertEqual(result["invalid_reasons"], ["STATIC_PRIMARY_UNAVAILABLE"])
        # An empty static result is a real answer of PHUZZ, not a broken run.
        self.assertEqual(validity({"candidates": [], "static_primary": {"status": "empty"}})["validity"], "valid")

    def test_candidate_cap_exceeded(self):
        batch = {"candidates": [], "candidate_cap": {"cap": 2, "queued": 2, "dropped": ["id-x"]}}
        self.assertEqual(validity(batch)["invalid_reasons"], ["CANDIDATE_CAP_EXCEEDED"])
        self.assertEqual(validity({"candidates": [], "candidate_cap": {"dropped": []}})["validity"], "valid")

    def test_disk_full_from_log_or_tmpfs(self):
        self.assertIn("DISK_FULL", validity(php_log_text="fwrite(): No space left on device")["invalid_reasons"])
        self.assertIn("DISK_FULL", validity(tmpfs_percent=(96.0, 10.0))["invalid_reasons"])
        self.assertIn("DISK_FULL", validity(tmpfs_percent=(10.0, 95.5))["invalid_reasons"])
        self.assertEqual(validity(tmpfs_percent=(95.0, 95.0))["validity"], "valid")

    def test_twenty_percent_is_not_invalid_but_above_is(self):
        def batch(failures):
            return {"candidates": [candidate(i, f"wp_ajax_{i}", reason="V0_REPLAY_NO_ARTIFACT" if i < failures
                                             else "BUDGET_EXPIRED") for i in range(5)]}
        self.assertEqual(validity(batch(1))["validity"], "valid")
        self.assertEqual(validity(batch(2))["invalid_reasons"], ["REPLAY_INFRA_FAILURE"])

    def test_worker_start_failure_from_reason_or_event(self):
        batch = {"candidates": [candidate(0, "wp_ajax_a", reason="CHILD_WORKER_START_FAILED")]}
        self.assertEqual(validity(batch)["invalid_reasons"], ["WORKER_START_FAILURE"])
        with tempfile.TemporaryDirectory() as tmp:
            fixture = BatchFixture(Path(tmp))
            fixture.add(candidate(0, "wp_ajax_a"), events=[{"kind": "HANDOFF", "reason": "CHILD_WORKER_START_FAILED"}])
            batch = json.loads(fixture.write().read_text(encoding="utf-8"))
            self.assertEqual(validity(batch)["invalid_reasons"], ["WORKER_START_FAILURE"])

    def test_agt_gateway_failure_on_5xx_or_timeout(self):
        ok = {"probes": [{"probe_id": "home", "status_code": 200, "error": ""}]}
        self.assertEqual(validity(agt_report=ok)["validity"], "valid")
        server = {"probes": [{"probe_id": "feed", "status_code": 502, "error": ""}]}
        self.assertEqual(validity(agt_report=server)["invalid_reasons"], ["AGT_GATEWAY_FAILURE"])
        timeout = {"probes": [{"probe_id": "feed", "status_code": None, "error": "ReadTimeout: timed out"}]}
        self.assertEqual(validity(agt_report=timeout)["invalid_reasons"], ["AGT_GATEWAY_FAILURE"])

    def test_environment_not_reset(self):
        self.assertEqual(validity(environment_reset=False)["invalid_reasons"], ["ENVIRONMENT_NOT_RESET"])


class EvaluationMetricsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def evaluate(self, fixture, run_conditions=None, **batch_extra):
        path = write_evaluation(fixture.write(**batch_extra), run_conditions=run_conditions or conditions(),
                                agt_report=None)
        self.assertEqual(path.name, "evaluation.json")
        return json.loads(path.read_text(encoding="utf-8"))

    def test_empty_static_is_valid_and_counts_runtime_endpoints(self):
        fixture = BatchFixture(self.root / "b", static_status="empty")
        fixture.add(candidate(0, "wp_ajax_a", source="runtime", callback="H1"))
        fixture.add(candidate(1, "wp_ajax_a", source="runtime", callback="H2"))
        fixture.add(candidate(2, "rest_route:/b", source="runtime", callback="H3", method="GET", route="/b"))
        batch = json.loads(fixture.write().read_text(encoding="utf-8"))
        self.assertEqual(validity(batch)["validity"], "valid")
        metrics = self.evaluate(fixture)["metrics"]
        self.assertEqual(metrics["not_in_static_output"], {"endpoints": 1, "candidates": 2})
        self.assertEqual(metrics["beyond_static_scope"], {"endpoints": 1, "candidates": 1})
        self.assertEqual(metrics["added_by_runtime"], {"endpoints": 2, "candidates": 3})
        self.assertEqual(metrics["queued"], {"endpoints": 2, "candidates": 3})

    def test_difference_metrics_null_when_static_failed_or_off(self):
        for status in ("failed", None):
            with self.subTest(status=status):
                fixture = BatchFixture(self.root / f"b-{status}", static_status=status)
                fixture.add(candidate(0, "wp_ajax_a", source="runtime" if status else None))
                metrics = self.evaluate(fixture)["metrics"]
                for key in ("not_in_static_output", "beyond_static_scope", "added_by_runtime"):
                    self.assertIsNone(metrics[key])

    def test_executed_counts_an_endpoint_once(self):
        fixture = BatchFixture(self.root / "b")
        fixture.add(candidate(0, "wp_ajax_a", callback="H1"), reach={"_executed": True})
        fixture.add(candidate(1, "wp_ajax_a", callback="H2"), reach={"_executed": False})
        fixture.add(candidate(2, "wp_ajax_b", callback="H3"), readiness=True)
        fixture.add(candidate(3, "wp_ajax_c", callback="H4"))
        evaluation = self.evaluate(fixture)
        self.assertEqual(evaluation["metrics"]["executed"], {"endpoints": 2, "candidates": 2})
        self.assertEqual([c["executed"] for c in evaluation["candidates"]], [True, False, True, False])

    def test_observation_ratio_catches_bloated_config(self):
        def ratio(name, params, observed):
            fixture = BatchFixture(self.root / name)
            names = [f"p{i}" for i in range(params)]
            fixture.add(candidate(0, "wp_ajax_a"), final_body=names,
                        reach={f"POST:{n}": first("fuzz") for n in names[:observed]})
            return self.evaluate(fixture)["metrics"]

        bloated, lean = ratio("bloated", 150, 70), ratio("lean", 100, 80)
        self.assertEqual((bloated["final_config_params"], bloated["observed_params"]), (150, 70))
        self.assertAlmostEqual(bloated["observation_ratio"], 70 / 150)
        self.assertLess(bloated["observation_ratio"], lean["observation_ratio"])

    def test_params_by_origin_phase_contribution_and_cost(self):
        fixture = BatchFixture(self.root / "b")
        fixture.add(candidate(0, "wp_ajax_a", source="static+runtime"), final_body=["mode", "nonce", "terms"],
                    v0_body=["mode", "nonce"], static_params=[("body", "mode")], versions=2, probes=3, seconds=12.5,
                    reach={"POST:mode": first("replay"), "REQUEST:terms": first("fuzz", check={
                        "result": "contribution_evidence", "changed_params": ["seed"]}),
                           "GET:x": first("fuzz", check={"result": "not_run", "reason": "CONTRIBUTION_LIMIT_REACHED",
                                                         "changed_params": []})})
        evaluation = self.evaluate(fixture)
        metrics = evaluation["metrics"]
        self.assertEqual(evaluation["param_count_key"], ["endpoint", "location", "name"])
        self.assertEqual(metrics["params_by_origin"],
                         {"static": 1, "zend_discovered": 0, "seed": 1, "unattributed": 1})
        self.assertEqual(metrics["by_phase"], {"replay": 1, "probe": 0, "fuzz": 2})
        self.assertEqual(metrics["contribution"]["fuzz_first"], 2)
        self.assertEqual(metrics["contribution"]["contribution_evidence"], 1)
        self.assertEqual(metrics["contribution"]["not_run"], 1)
        self.assertEqual(metrics["cost"], {"seconds": 12.5, "versions": 2, "probes": 3, "requests": 4})
        row = evaluation["candidates"][0]
        self.assertEqual(row["observed_params"], ["GET:x", "POST:mode", "REQUEST:terms"])
        self.assertEqual(row["final_config_params"], [{"key": "body:mode", "param_origin": "static"},
                                                      {"key": "body:nonce", "param_origin": "seed"},
                                                      {"key": "body:terms", "param_origin": "unattributed"}])
        self.assertEqual(metrics["observed_params"], 2)

    def test_run_conditions_and_validity_are_copied(self):
        fixture = BatchFixture(self.root / "b")
        fixture.add(candidate(0, "wp_ajax_a"))
        experiment = {"status": "completed", "validity": "valid", "invalid_reasons": []}
        evaluation = self.evaluate(fixture, experiment=experiment)
        self.assertEqual(evaluation["experiment"], experiment)
        self.assertEqual(evaluation["run_conditions"]["code_commit"], "c0ffee")


def evaluation_file(root: Path, name: str, *, arm=(1, 1), valid=True, executed=(3, 4), seed=7, **conditions_extra):
    path = root / f"{name}.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "run_conditions": conditions(arm={"agt_all_gateways": arm[0], "static_primary": arm[1]},
                                     experiment_seed=seed, **conditions_extra),
        "experiment": {"status": "completed", "validity": "valid" if valid else "invalid",
                       "invalid_reasons": [] if valid else ["DISK_FULL"]},
        "metrics": {"executed": {"endpoints": executed[0], "candidates": executed[1]}, "observed_params": executed[0] * 5,
                    "observation_ratio": 0.5, "not_in_static_output": {"endpoints": 1, "candidates": 2}
                    if arm[1] else None},
        "notes": {"not_in_static_output": "absent from PHUZZ static config output; hook detection not checked"}
        if arm[1] else {},
    }), encoding="utf-8")
    return path


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def load(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def test_comparable_rejects_budget_difference_but_runs_stay_valid(self):
        a = self.load(evaluation_file(self.root, "a", arm=(1, 0)))
        b = self.load(evaluation_file(self.root, "b", budget={**BUDGET, "max_seconds": 900}))
        ok, reasons = comparable(a, b)
        self.assertFalse(ok)
        self.assertEqual(reasons, ["BUDGET_DIFFERS: max_seconds"])
        self.assertEqual((a["experiment"]["validity"], b["experiment"]["validity"]), ("valid", "valid"))

    def test_comparable_rejects_matching_incomplete_budgets(self):
        for budget in (None, {}, {**BUDGET, "parallel_nodes": None}):
            a = self.load(evaluation_file(self.root, "a", budget=budget))
            b = self.load(evaluation_file(self.root, "b", budget=budget))
            ok, reasons = comparable(a, b)
            self.assertFalse(ok)
            self.assertIn("BUDGET_MISSING: parallel_nodes", reasons)

    def test_comparable_allows_only_arm_and_seed_to_differ(self):
        a = self.load(evaluation_file(self.root, "a", arm=(0, 0), seed=1))
        self.assertEqual(comparable(a, self.load(evaluation_file(self.root, "b", arm=(1, 1), seed=2))), (True, []))
        self.assertEqual(comparable(a, self.load(evaluation_file(self.root, "c", code_commit="beef")))[1],
                         ["CODE_COMMIT_DIFFERS"])
        self.assertEqual(comparable(a, self.load(evaluation_file(self.root, "d", zip_sha256="y" * 64)))[1],
                         ["ZIP_SHA256_DIFFERS"])
        self.assertEqual(comparable(a, self.load(evaluation_file(self.root, "e", experiment=False)))[1],
                         ["NOT_EXPERIMENT"])

    def test_compare_refuses_invalid_run(self):
        paths = [evaluation_file(self.root, "a"), evaluation_file(self.root, "b", valid=False)]
        with self.assertRaises(ValueError) as raised:
            compare_runs(paths)
        self.assertIn("RUN_INVALID", str(raised.exception))

    def test_compare_reports_endpoint_and_candidate_units(self):
        paths = [evaluation_file(self.root, f"c{i}", executed=(i, i + 2)) for i in (2, 3, 5)]
        paths.append(evaluation_file(self.root, "b1", arm=(1, 0), executed=(1, 1)))
        result = compare_runs(paths)
        self.assertEqual(result["arms"]["C"]["runs"], 3)
        self.assertEqual(result["arms"]["C"]["metrics"]["executed"],
                         {"endpoints": {"min": 2, "median": 3, "max": 5}, "candidates": {"min": 4, "median": 5, "max": 7}})
        self.assertIsNone(result["arms"]["B"]["metrics"]["not_in_static_output"])
        self.assertEqual(result["notes"]["not_in_static_output"],
                         "absent from PHUZZ static config output; hook detection not checked")

    def test_cli_prints_table_and_writes_json(self):
        paths = [evaluation_file(self.root, "a"), evaluation_file(self.root, "b", arm=(1, 0))]
        output = self.root / "out.json"
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = main(["compare", *map(str, paths), "--output", str(output)])
        self.assertEqual(code, 0)
        self.assertIn("executed", printed.getvalue())
        self.assertEqual(set(self.load(output)["arms"]), {"B", "C"})

    def test_cli_refusal_exits_non_zero(self):
        paths = [evaluation_file(self.root, "a"), evaluation_file(self.root, "b", code_commit="beef")]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["compare", *map(str, paths), "--output", str(self.root / "o.json")]), 2)
        self.assertFalse((self.root / "o.json").exists())


class NoSecretTests(unittest.TestCase):
    """Review Focus 3: every Phase 1 output is a candidate thesis appendix; no secret may reach it."""

    make_coordinator = coordinator_tests.OnlineLinkedCoordinatorTests.make_coordinator
    make_probe_context = coordinator_tests.OnlineLinkedCoordinatorTests.make_probe_context

    def test_no_secret_in_any_phase1_output(self):
        secret, nonce = "secret123", "n0nce987"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            coordinator, _, _, _ = self.make_probe_context(root, [])
            coordinator.record_reach = True
            version = coordinator._version("v0")
            callback = version["canonical_callback"]
            leak = ev("POST", ["pass"], "===", callback)
            leak.update(runtime_value=secret, comparison_value=nonce)
            body = {"action": "fixture", "seed": "mutated", "pass": secret, "_wpnonce": nonce}
            events = [ev("POST", [name], "read", callback) for name in ("seed", "pass", "_wpnonce")]
            coordinator.runtime_batch_reader = lambda **kwargs: {"pairs": [{
                "request_name": "req-v0.json",
                "request": {"request_id": "req-v0", "legacy_run_id": "run-v0", "target_plugin": "fixture",
                            "http_method": "POST", "timestamp": "2026-12-18 10:00:05",
                            "http_target": f"/wp-admin/admin-ajax.php?_wpnonce={nonce}",
                            "request_params": {"body_params": body, "headers": {"Cookie": f"s={secret}"}}},
                "zend_name": "req-v0.json",
                "zend": {"request_id": "req-v0", "run_id": "run-v0", "uri": f"/x?pass={secret}",
                         "events": events, "comparison_events": [leak]}}], "stats": {}}
            with patch.object(coordinator, "_discover_runtime_candidates", return_value=[]):
                coordinator.read_new_runtime_evidence(deadline=10.0)
            # Inputs of the version config get the fuzz request's values in the contribution replay.
            config_path = Path(version["config_path"])
            config = json.loads(config_path.read_text(encoding="utf-8"))
            config["body_params"]["data"] += [{"name": "pass", "value": "x"}, {"name": "_wpnonce", "value": "x"}]
            config_path.write_text(json.dumps(config), encoding="utf-8")
            coordinator.replay_runner = lambda rows, **kwargs: {"runs": [{
                **rows[0], "process_status": "exited", "matched_artifact": "rp.json", "zend_artifact": "rp.json",
                "request_payload": {"request_id": "rp", "request_params": {"body_params": body}},
                "zend_payload": {"request_id": "rp", "events": events, "comparison_events": [leak]}}]}
            coordinator._run_contribution_checks(version)
            coordinator._write_state()

            plugin_zip = root / "demo.zip"
            with zipfile.ZipFile(plugin_zip, "w") as archive:
                archive.writestr("demo/demo.php", "<?php echo 'fixture';\n")
            batch_dir = coordinator.run_dir.parent
            item = {**version["seed_item"], "discovery_source": "static+runtime",
                    "registration": "registered_at_start", "static_params": [["body", "pass"], ["body", "seed"]]}
            batch_state = batch_dir / "batch-state.json"
            batch_state.write_text(json.dumps({
                "plugin_slug": "fixture", "static_primary": {"status": "ok", "reason": ""},
                "resume_context": {"budgets": [600, None, 8, None, 50, None, 3600, None]},
                "experiment": {**validity(), "run_conditions": conditions()},
                "candidates": [{"index": 0, "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                                "identity": "id-0", "run_id": "run", "item": item,
                                "discovery_source": "static+runtime", "registration": "registered_at_start",
                                "state_path": str(coordinator.state_path)}]}), encoding="utf-8")
            (batch_dir / "final-config-summary.json").write_text(json.dumps({"candidates": [{
                "identity": "id-0", "hook_name": item["hook_name"], "selected_version": "v0",
                "config_path": version["config_path"]}]}), encoding="utf-8")
            write_static_params_report(batch_state, plugin_zip, schema=2)
            write_evaluation(batch_state, run_conditions=conditions(), agt_report=None)

            scope = [batch_dir / "static-params.json", batch_dir / "evaluation.json", batch_state,
                     *(coordinator.run_dir / "evidence").glob("*.json"),
                     *(coordinator.run_dir / "versions").glob("*/contribution/**/*.json"),
                     # The replay configs of the contribution check are built from the fuzz request.
                     *(coordinator.config_dir / "versions").glob("*/contribution/**/*.json")]
            self.assertGreaterEqual(len([path for path in scope if "contribution" in path.parts]), 2)
            for path in scope:
                text = path.read_text(encoding="utf-8")
                with self.subTest(path=path.name):
                    self.assertNotIn(secret, text)
                    self.assertNotIn(nonce, text)


class CampaignExperimentTests(unittest.TestCase):
    """--experiment ends the run with batch_state["experiment"] and evaluation.json; off writes neither."""

    setUp = static_primary_tests.CampaignMergeTests.setUp
    tearDown = static_primary_tests.CampaignMergeTests.tearDown
    args = static_primary_tests.CampaignMergeTests.args
    run_campaign = static_primary_tests.CampaignMergeTests.run_campaign
    static_dir = static_primary_tests.CampaignMergeTests.static_dir
    good_dir = static_primary_tests.CampaignMergeTests.good_dir

    def test_experiment_writes_validity_and_evaluation(self):
        from online_linked.coordination import campaign
        zip_path = self.root / "p.zip"
        zip_path.write_bytes(b"")
        run_conditions = self.root / "run_conditions.json"
        run_conditions.write_text(json.dumps(conditions(environment_reset=False)), encoding="utf-8")
        with patch.object(campaign, "read_run_environment", return_value=("", 4.0)) as environment:
            state, _ = self.run_campaign(experiment=True, plugin_zip=str(zip_path),
                                         run_conditions=str(run_conditions))
        environment.assert_called_once()
        self.assertEqual(state["experiment"]["validity"], "invalid")
        self.assertEqual(state["experiment"]["invalid_reasons"], ["ENVIRONMENT_NOT_RESET"])
        self.assertEqual(state["experiment"]["run_conditions"]["code_commit"], "c0ffee")
        evaluation = json.loads((self.root / "output/online-linked/run/evaluation.json").read_text(encoding="utf-8"))
        self.assertEqual(evaluation["experiment"]["validity"], "invalid")

    def test_experiment_needs_an_existing_plugin_zip(self):
        from online_linked.coordination import campaign
        for extra in ({}, {"plugin_zip": str(self.root / "missing.zip")}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                campaign.run_online_linked(self.args(experiment=True, **extra))
        self.assertFalse((self.root / "output/online-linked/run/batch-state.json").exists())

    def test_off_writes_no_experiment(self):
        from online_linked.coordination import campaign
        with patch.object(campaign, "read_run_environment") as environment:
            state, _ = self.run_campaign()
        environment.assert_not_called()
        self.assertNotIn("experiment", state)
        self.assertFalse((self.root / "output/online-linked/run/evaluation.json").exists())


if __name__ == "__main__":
    unittest.main()
