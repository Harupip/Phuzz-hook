import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(FUZZER_DIR))

from online_linked.coordination.campaign import run_online_linked
from online_linked.coordination.timeline import append_timeline_row, render_timeline_markdown
from online_linked.coordinator import OnlineLinkedCoordinator


def row(step, seconds, result, reason="", run_id="run-a"):
    return {"run_id": run_id, "step": step, "started_at": 1_800_000_000.0, "seconds": seconds,
            "result": result, "reason": reason, "note": ""}


def bare_coordinator(root: Path, now: float = 100.0) -> OnlineLinkedCoordinator:
    # Coordinator tests build instances without __init__; the timeline must work the same way.
    coordinator = object.__new__(OnlineLinkedCoordinator)
    coordinator.record_reach = False
    coordinator.state = {"events": [], "versions": [], "terminal_status": None, "terminal_reason": None}
    coordinator.events_path = root / "events.jsonl"
    coordinator.timeline_path = root / "timeline.jsonl"
    coordinator.legacy_run_id = "run-a"
    coordinator.clock = lambda: now
    coordinator._active_version = None
    coordinator._timeline_worker_starts = []
    return coordinator


def read_rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class TimelineRenderTests(unittest.TestCase):
    def render(self, rows, titles=None) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            jsonl, md = Path(tmp) / "timeline.jsonl", Path(tmp) / "timeline.md"
            for item in rows:
                append_timeline_row(jsonl, item)
            render_timeline_markdown(jsonl, md, titles=titles or {})
            return md.read_text(encoding="utf-8")

    def test_trial_without_result_and_without_reason_is_flagged_not_hidden(self):
        # The point of the table is to see wasted trials; an unexplained one must stand out.
        text = self.render([row("probe item_id", 30.0, "no_result", reason="")])
        self.assertIn("MISSING_REASON", text)

    def test_footer_shows_time_spent_on_steps_that_gave_nothing(self):
        text = self.render([
            row("gate v0", 10.0, "useful"),
            row("fuzz (1 worker)", 30.0, "no_result", "NO_NEW_PROGRESS"),
            row("start worker", 5.0, "error", "V0_WORKER_START_FAILED"),
        ])
        self.assertIn("Total 45.0s", text)
        self.assertIn("no_result/error 35.0s", text)

    def test_each_candidate_gets_its_own_table_with_its_title(self):
        text = self.render([row("gate v0", 1.0, "useful", run_id="run-a"),
                            row("gate v0", 2.0, "useful", run_id="run-b")],
                           titles={"run-a": "#1 wp_ajax_a", "run-b": "#2 wp_ajax_b"})
        self.assertLess(text.index("#1 wp_ajax_a"), text.index("#2 wp_ajax_b"))
        self.assertEqual(text.count("| # | Step |"), 2)

    def test_parallel_that_produced_findings_is_not_counted_as_wasted(self):
        # Workers keep fuzzing after a finding, so the verdict is not VULN_FOUND; the collected
        # findings decide whether fuzz/parallel time was useful (real fixture run, 2026-11-27).
        fuzz = {**row("fuzz (1 worker)", 60.0, "useful", "NO_NEW_PROGRESS"), "started_at": 1_800_000_010.0}
        parallel = {**row("parallel", 277.0, "no_result", "NO_NEW_PROGRESS"), "started_at": 1_800_000_070.0}
        collect = {**row("collect findings + purge", 3.0, "ok"), "started_at": 1_800_000_350.0,
                   "findings_fuzz": 2, "findings_parallel": 3}
        text = self.render([fuzz, parallel, collect])
        self.assertIn("| parallel |", text)
        self.assertIn("| useful | NO_NEW_PROGRESS; 3 finding(s) from extra nodes |", text)
        self.assertIn("no_result/error 0.0s", text)

    def test_parallel_without_findings_stays_wasted(self):
        parallel = row("parallel", 277.0, "no_result", "NO_NEW_PROGRESS")
        collect = {**row("collect findings + purge", 3.0, "ok"), "findings_fuzz": 0, "findings_parallel": 0}
        self.assertIn("no_result/error 277.0s", self.render([parallel, collect]))

    def test_steps_inside_fuzz_are_shown_in_start_order_and_not_counted_twice(self):
        fuzz = {**row("fuzz (1 worker)", 60.0, "useful"), "started_at": 1_800_000_000.0}
        # Written after fuzz started but before fuzz ended, so it comes first in the JSONL.
        replay = {**row("replay handoff from v0", 5.0, "useful"), "started_at": 1_800_000_002.0}
        probe = {**row("probe item_id", 30.0, "no_result", "window_elapsed"), "started_at": 1_800_000_010.0}
        text = self.render([replay, probe, fuzz])
        self.assertLess(text.index("fuzz (1 worker)"), text.index("replay handoff"))
        self.assertIn("| ↳ probe item_id |", text)
        self.assertIn("Total 60.0s; no_result/error 0.0s; inside fuzz: no_result/error 30.0s", text)

    def test_unwritable_timeline_warns_but_never_stops_the_run(self):
        # Notes are diagnostics: a disk problem here must not fail a fuzzing candidate.
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                append_timeline_row(Path(tmp), row("gate v0", 1.0, "useful"))  # a directory, not a file
            self.assertIn("TIMELINE_WRITE_FAILED", stderr.getvalue())

    def test_unreadable_timeline_warns_without_raising(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for error in (PermissionError("locked"), UnicodeDecodeError("utf-8", b"\xc3", 0, 1, "truncated")):
                with self.subTest(error=type(error).__name__), redirect_stderr(io.StringIO()) as stderr, \
                        patch.object(Path, "read_text", side_effect=error):
                    try:
                        render_timeline_markdown(root / "timeline.jsonl", root / "timeline.md", titles={})
                    except (OSError, UnicodeError) as exc:
                        self.fail(f"diagnostic read error escaped: {exc}")
                    self.assertIn("TIMELINE_READ_FAILED", stderr.getvalue())

    def test_resume_findings_are_assigned_to_the_invocation_that_found_them(self):
        for first_count, second_count, expected in ((0, 1, ["no_result", "useful"]),
                                                     (1, 1, ["useful", "no_result"])):
            with self.subTest(first=first_count, second=second_count):
                rows = []
                for attempt, count in enumerate((first_count, second_count)):
                    rows += [{**row("fuzz (1 worker)", 10, "no_result", "NO_NEW_PROGRESS"),
                              "started_at": 100 + attempt * 100},
                             {**row("collect findings + purge", 1, "ok"),
                              "started_at": 110 + attempt * 100, "findings_fuzz": count, "findings_parallel": 0}]
                text = self.render(rows)
                fuzz_lines = [line for line in text.splitlines() if "| fuzz (1 worker) |" in line]
                self.assertEqual([line.split(" | ")[4] for line in fuzz_lines], expected)

    def test_findings_stay_with_the_worker_phase_that_produced_them(self):
        text = self.render([
            {**row("parallel", 5, "no_result", "HANDOFF_TO_v1"), "worker_run_ids": ["run-v0-n2"]},
            {**row("parallel", 5, "no_result", "NO_NEW_PROGRESS"), "worker_run_ids": ["run-v1-n2"]},
            {**row("collect findings + purge", 1, "ok"), "findings_parallel": 1,
             "findings_by_run": {"run-v0-n2": 0, "run-v1-n2": 1}},
        ])
        parallel_lines = [line for line in text.splitlines() if "| parallel |" in line]
        self.assertIn("| no_result | HANDOFF_TO_v1", parallel_lines[0])
        self.assertIn("| useful | NO_NEW_PROGRESS; 1 finding(s)", parallel_lines[1])

    def test_late_collection_attaches_an_old_workers_finding_to_its_original_phase(self):
        text = self.render([
            {**row("fuzz (1 worker)", 10, "no_result", "NO_NEW_PROGRESS"),
             "started_at": 100, "worker_run_ids": ["run-v0"]},
            {**row("collect findings + purge", 1, "error", "FINDING_COLLECT_BUDGET_EXPIRED"),
             "started_at": 110, "findings_fuzz": 0, "findings_parallel": 0, "findings_by_run": {}},
            {**row("fuzz (1 worker)", 10, "no_result", "NO_NEW_PROGRESS"),
             "started_at": 200, "worker_run_ids": ["run-v0-resume-1"]},
            {**row("collect findings + purge", 1, "ok"), "started_at": 210,
             "findings_fuzz": 1, "findings_parallel": 0,
             "findings_by_run": {"run-v0": 1, "run-v0-resume-1": 0}},
        ])
        fuzz_lines = [line for line in text.splitlines() if "| fuzz (1 worker) |" in line]
        self.assertIn("| useful |", fuzz_lines[0])
        self.assertIn("| no_result |", fuzz_lines[1])
        self.assertEqual(text.count("1 finding(s) from base worker"), 1)


class CoordinatorTimelineTests(unittest.TestCase):
    def test_probe_that_times_out_is_recorded_as_no_result_with_its_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp))
            coordinator._record_event({"kind": "PARAMETER_PROBE", "status": "REJECTED", "reason": "window_elapsed",
                                       "parameter": "item_id", "timing": {"total": 30.0}}, checkpoint=False)
            [item] = read_rows(Path(tmp) / "timeline.jsonl")
            self.assertEqual((item["step"], item["result"], item["reason"], item["seconds"]),
                             ("probe item_id", "no_result", "window_elapsed", 30.0))

    def test_accepted_probe_is_useful(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp))
            coordinator._record_event({"kind": "PARAMETER_PROBE", "status": "ACCEPTED", "reason": "CORRELATED_ZEND_READ",
                                       "parameter": {"name": "mode"}, "timing": {"total": 4.0}}, checkpoint=False)
            [item] = read_rows(Path(tmp) / "timeline.jsonl")
            self.assertEqual((item["step"], item["result"]), ("probe mode", "useful"))

    def test_probe_start_event_is_not_a_finished_trial(self):
        # Only finished probes carry timing; a start event would double-count the same trial.
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp))
            coordinator._record_event({"kind": "PARAMETER_PROBE", "status": "PENDING",
                                       "reason": "ZEND_RUNTIME_CANDIDATE"}, checkpoint=False)
            self.assertFalse((Path(tmp) / "timeline.jsonl").exists())

    def test_fuzz_time_stops_where_parallel_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp), now=500.0)
            coordinator._fuzz_started_at = 100.0
            coordinator._active_version = "v0"
            coordinator.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_NEW_PROGRESS",
                                     versions=[{"version": "v0", "parallel": {
                                         "started_at": 300.0, "ended_at": 450.0, "end_reason": "PARALLEL_WINDOW_ENDED"}}])
            coordinator._timeline_fuzz_rows()
            fuzz, parallel = read_rows(Path(tmp) / "timeline.jsonl")
            self.assertEqual((fuzz["step"], fuzz["seconds"], fuzz["result"], fuzz["reason"]),
                             ("fuzz (1 worker)", 200.0, "no_result", "NO_NEW_PROGRESS"))
            self.assertEqual((parallel["step"], parallel["seconds"], parallel["result"], parallel["reason"]),
                             ("parallel", 150.0, "no_result", "PARALLEL_WINDOW_ENDED"))

    def test_fuzz_that_found_new_version_is_useful(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp), now=160.0)
            coordinator._fuzz_started_at = 100.0
            coordinator._timeline_worker_starts = [("v0", 100.0, "run-v0"), ("v1", 120.0, "run-v1")]
            coordinator.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_NEW_PROGRESS",
                                     versions=[{"version": "v0"}, {"version": "v1"}])
            coordinator._timeline_fuzz_rows()
            [fuzz] = read_rows(Path(tmp) / "timeline.jsonl")
            self.assertEqual((fuzz["result"], fuzz["seconds"]), ("useful", 60.0))

    def test_failed_child_replay_does_not_make_fuzz_useful(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = OnlineLinkedCoordinatorTests().make_coordinator(Path(tmp), [], replay_passes=False)
            self.assertEqual(coordinator.run(), 0)
            self.assertEqual(coordinator.state["versions"][1]["status"], "replay_failed")
            [fuzz] = [item for item in read_rows(coordinator.timeline_path) if item["step"] == "fuzz (1 worker)"]
            self.assertEqual(fuzz["result"], "no_result")

    def test_parallel_before_handoff_keeps_its_own_interval(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        with tempfile.TemporaryDirectory() as tmp:
            coordinator, _ = OnlineLinkedCoordinatorTests()._parallel_handoff_run(Path(tmp), [], max_versions=2)
            advance = coordinator.advance_online_version

            def delayed_advance(*args, **kwargs):
                if coordinator._parallel.active() and coordinator._active_version == "v0":
                    coordinator.clock.sleep(1)
                return advance(*args, **kwargs)

            coordinator.advance_online_version = delayed_advance
            self.assertEqual(coordinator.run(), 0)
            phases = [item for item in read_rows(coordinator.timeline_path)
                      if item["step"] in {"fuzz (1 worker)", "parallel"}]
            self.assertEqual([(item["step"], item["seconds"]) for item in phases],
                             [("fuzz (1 worker)", 2), ("parallel", 1), ("fuzz (1 worker)", 2), ("parallel", 5)])
            self.assertEqual(phases[1]["result"], "useful")
            self.assertEqual(phases[1]["worker_run_ids"], ["run-v0-n2", "run-v0-n3"])
            self.assertEqual(phases[2]["worker_run_ids"], ["run-v1"])

    def test_resume_does_not_emit_a_parallel_interval_from_the_previous_invocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp), now=500.0)
            old_parallel = {"started_at": 420, "ended_at": 450, "nodes": []}
            coordinator._fuzz_started_at = 400
            coordinator._active_version = "v0"
            coordinator._timeline_parallel_before = {id(old_parallel)}
            coordinator.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_NEW_PROGRESS",
                                     versions=[{"version": "v0", "parallel": old_parallel}])
            coordinator._timeline_fuzz_rows()
            self.assertEqual([(item["step"], item["seconds"]) for item in read_rows(coordinator.timeline_path)],
                             [("fuzz (1 worker)", 100)])

    def test_slow_handoff_does_not_assign_a_base_finding_to_two_phases(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        with tempfile.TemporaryDirectory() as tmp:
            coordinator, _ = OnlineLinkedCoordinatorTests()._parallel_handoff_run(Path(tmp), [], max_versions=2)
            start_worker = coordinator._start_worker

            def delayed_start(version, **kwargs):
                if version["version"] == "v1":
                    coordinator.clock.sleep(0.25)
                return start_worker(version, **kwargs)

            coordinator._start_worker = delayed_start
            self.assertEqual(coordinator.run(), 0)
            ids = [run_id for item in read_rows(coordinator.timeline_path)
                   if item["step"] == "fuzz (1 worker)" for run_id in item["worker_run_ids"]]
            self.assertEqual(ids, ["run-v0", "run-v1"])

    def test_worker_starting_at_a_phase_boundary_belongs_to_the_next_phase(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        with tempfile.TemporaryDirectory() as tmp:
            coordinator, _ = OnlineLinkedCoordinatorTests()._parallel_handoff_run(Path(tmp), [], max_versions=2)
            self.assertEqual(coordinator.run(), 0)
            self.assertEqual([item["worker_run_ids"] for item in read_rows(coordinator.timeline_path)
                              if item["step"] == "fuzz (1 worker)"], [["run-v0"], ["run-v1"]])

    def test_zero_length_single_phase_keeps_its_parallel_base_workers_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp), now=200)
            coordinator._fuzz_started_at = 100
            coordinator._active_version = "v0"
            coordinator._timeline_worker_starts = [("v0", 100, "run-v0")]
            coordinator.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_NEW_PROGRESS",
                                     versions=[{"version": "v0", "parallel": {
                                         "started_at": 100, "ended_at": 200,
                                         "nodes": [{"node_index": 1, "worker_run_id": "run-v0"}]}}])
            coordinator._timeline_fuzz_rows()
            first, _ = read_rows(coordinator.timeline_path)
            self.assertEqual((first["seconds"], first["worker_run_ids"]), (0, ["run-v0"]))

    def test_late_vulnerability_does_not_make_earlier_quiet_time_useful(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        from online_linked.coordination.parallel_runner import ParallelRunner
        from hook_energy.seed_generation.generated_config_runner import STOP_ON_VULN_EXIT_CODE
        with tempfile.TemporaryDirectory() as tmp:
            coordinator, _ = OnlineLinkedCoordinatorTests()._parallel_handoff_run(Path(tmp), [], max_versions=2)
            poll = ParallelRunner.poll_exits

            def finding(runner):
                if coordinator._active_version == "v1" and runner.active():
                    coordinator._handle_worker_exit(STOP_ON_VULN_EXIT_CODE)
                    return STOP_ON_VULN_EXIT_CODE
                return poll(runner)

            with patch.object(ParallelRunner, "poll_exits", finding):
                self.assertEqual(coordinator.run(), 0)
            phases = [item for item in read_rows(coordinator.timeline_path)
                      if item["step"] in {"fuzz (1 worker)", "parallel"}]
            self.assertEqual(coordinator.state["terminal_status"], "VULN_FOUND")
            self.assertEqual([item["result"] for item in phases], ["no_result", "useful", "useful", "useful"])

    def test_resume_keeps_findings_identity_for_every_parent_reactivation(self):
        from test_online_linked_coordinator import OnlineLinkedCoordinatorTests
        original = OnlineLinkedCoordinator._timeline_fuzz_rows
        observed = []

        def record(coordinator):
            original(coordinator)
            observed.extend(run_id for item in read_rows(coordinator.timeline_path)
                            if item["step"] == "fuzz (1 worker)" for run_id in item["worker_run_ids"])

        with patch.object(OnlineLinkedCoordinator, "_timeline_fuzz_rows", record):
            OnlineLinkedCoordinatorTests().test_resume_deferred_probe_from_ancestor_revalidates_saved_parent()
        self.assertEqual(observed, ["run-v1-resume-1", "run-v0-resume-1-activation-1", "run-v2",
                                    "run-v0-resume-1-activation-2", "run-v3"])


class TimelineNeverBreaksRunTests(unittest.TestCase):
    """Timeline rows are notes: a bug in them must not change a candidate's verdict or hide its error."""

    def run_with_broken_rows(self, run_candidate):
        with tempfile.TemporaryDirectory() as tmp:
            coordinator = bare_coordinator(Path(tmp))
            coordinator._run_candidate = run_candidate
            coordinator._mark_parallel_cleanup_pending = lambda: False

            def broken_rows():
                raise KeyError("worker_run_id")

            coordinator._timeline_fuzz_rows = broken_rows
            stderr = io.StringIO()
            with patch.object(OnlineLinkedCoordinator, "_parallel",
                              new=property(lambda self: SimpleNamespace(active=lambda: False))), \
                    redirect_stderr(stderr):
                try:
                    return coordinator.run(), None, stderr.getvalue()
                except Exception as exc:  # noqa: BLE001 - the test inspects what escaped
                    return None, exc, stderr.getvalue()

    def test_broken_timeline_rows_keep_the_candidate_result(self):
        # Before the guard, run() raised and the campaign recorded CANDIDATE_FAILED / NOT_VERIFIED.
        result, error, stderr = self.run_with_broken_rows(lambda: 0)
        self.assertEqual((result, error), (0, None))
        self.assertIn("TIMELINE_ROWS_FAILED", stderr)

    def test_broken_timeline_rows_do_not_hide_the_candidates_own_error(self):
        def failing_candidate():
            raise ValueError("candidate boom")

        _, error, _ = self.run_with_broken_rows(failing_candidate)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(str(error), "candidate boom")


class CampaignTimelineTests(unittest.TestCase):
    def test_timeline_render_failure_does_not_prevent_real_export(self):
        for error in (PermissionError("locked timeline"), ValueError("invalid timeline timestamp")):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                suggested, registry = root / "suggested.json", root / "registry.json"
                suggested.write_text(json.dumps({"suggested_seeds": [{
                    "hook_name": "wp_ajax_fixture", "callback_id": "cb", "seed": {"method": "POST"}}]}))
                registry.write_text("{}")

                class Candidate:
                    def __init__(self, **kwargs):
                        self.state_path = root / "state.json"
                        self.state = {"legacy_run_id": kwargs["legacy_run_id"], "plugin_slug": "fixture",
                                      "terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "NO_NEW_PROGRESS",
                                      "versions": [], "candidate_queue": []}

                    def run(self):
                        self.state_path.write_text(json.dumps(self.state))
                        return 0

                args = SimpleNamespace(suggested_seeds=str(suggested), bootstrap_config="",
                    config_root=str(root / "configs"), output_root=str(root / "output"), plugin_slug="fixture",
                    legacy_run_id="run", max_seconds=2, max_versions=2, callback_registry=str(registry), service="fixture")
                with patch("online_linked.coordination.campaign.OnlineLinkedCoordinator", Candidate), \
                        patch("online_linked.coordination.campaign.render_timeline_markdown", side_effect=error), \
                        redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(run_online_linked(args), 0)
                summary = json.loads((root / "output/online-linked/run/final-config-summary.json").read_text())
                self.assertTrue(summary)
                self.assertIn("TIMELINE_RENDER_FAILED", stderr.getvalue())

    def test_findings_from_extra_parallel_nodes_make_the_parallel_row_useful(self):
        # Real fixture run (2026-11-27): 3 of 5 findings came from -n3/-n8 nodes, yet the table
        # reported the 277s parallel phase as wasted because the verdict was not VULN_FOUND.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suggested = root / "suggested.json"
            suggested.write_text(json.dumps({"suggested_seeds": [{
                "hook_name": "wp_ajax_fixture", "callback_id": "cb", "seed": {"method": "POST"}}]}))
            registry = root / "registry.json"
            registry.write_text("{}")

            class Candidate:
                def __init__(self, **kwargs):
                    self.state_path = root / "candidate-state.json"
                    self.state = {"terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "NO_NEW_PROGRESS",
                                  "versions": [], "candidate_queue": []}
                    self.timeline = Path(kwargs["campaign_dir"]) / "timeline.jsonl"
                    self.run_id = kwargs["legacy_run_id"]

                def run(self):
                    append_timeline_row(self.timeline, {**row("fuzz (1 worker)", 60.0, "no_result", "NO_NEW_PROGRESS",
                                                              run_id=self.run_id), "started_at": 1_800_000_000.0})
                    append_timeline_row(self.timeline, {**row("parallel", 277.0, "no_result", "NO_NEW_PROGRESS",
                                                              run_id=self.run_id), "started_at": 1_800_000_060.0})
                    return 0

            def collect(*, run_prefix, run_token, **_):
                return {"unreadable": 0, "artifacts": [
                    {"schema_version": 1, "run_id": f"{run_prefix}-v1", "run_token": run_token,
                     "findings": [{"vuln_type": "XSS"}] * 2},
                    {"schema_version": 1, "run_id": f"{run_prefix}-v1-n3", "run_token": run_token,
                     "findings": [{"vuln_type": "XSS"}] * 3}]}

            args = SimpleNamespace(suggested_seeds=str(suggested), bootstrap_config="",
                config_root=str(root / "configs"), output_root=str(root / "output"), plugin_slug="fixture",
                legacy_run_id="run", max_seconds=2, max_versions=2, callback_registry=str(registry), service="fixture",
                collect_findings=True)
            with patch("online_linked.coordination.campaign.OnlineLinkedCoordinator", Candidate), \
                    patch("online_linked.coordination.campaign.collect_finding_artifacts", collect), \
                    patch("online_linked.coordination.campaign.export_online_linked_batch", return_value=0):
                run_online_linked(args)
            text = (root / "output/online-linked/run/timeline.md").read_text(encoding="utf-8")
            self.assertIn("3 finding(s) from extra nodes", text)
            self.assertIn("2 finding(s) from base worker", text)
            self.assertIn("no_result/error 0.0s", text)

    def test_campaign_renders_one_table_per_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suggested = root / "suggested.json"
            suggested.write_text(json.dumps({"suggested_seeds": [{
                "hook_name": "wp_ajax_fixture", "callback_id": "cb", "seed": {"method": "POST"}}]}))
            registry = root / "registry.json"
            registry.write_text("{}")

            class Candidate:
                def __init__(self, **kwargs):
                    self.state_path = root / "candidate-state.json"
                    self.state = {"terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "NO_NEW_PROGRESS",
                                  "versions": [], "candidate_queue": []}
                    self.timeline = Path(kwargs["campaign_dir"]) / "timeline.jsonl"
                    self.run_id = kwargs["legacy_run_id"]

                def run(self):
                    append_timeline_row(self.timeline, row("gate v0", 3.0, "useful", run_id=self.run_id))
                    return 0

            args = SimpleNamespace(suggested_seeds=str(suggested), bootstrap_config="",
                config_root=str(root / "configs"), output_root=str(root / "output"), plugin_slug="fixture",
                legacy_run_id="run", max_seconds=2, max_versions=2, callback_registry=str(registry), service="fixture")
            with patch("online_linked.coordination.campaign.OnlineLinkedCoordinator", Candidate), \
                    patch("online_linked.coordination.campaign.export_online_linked_batch", return_value=0):
                run_online_linked(args)
            text = (root / "output/online-linked/run/timeline.md").read_text(encoding="utf-8")
            self.assertIn("wp_ajax_fixture", text)
            self.assertIn("| gate v0 |", text)
            summary = (root / "output/online-linked/run/summary.md").read_text(encoding="utf-8")
            self.assertIn("| fixture | OK |", summary)


if __name__ == "__main__":
    unittest.main()
