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
    coordinator.state = {"events": [], "versions": [], "terminal_status": None, "terminal_reason": None}
    coordinator.events_path = root / "events.jsonl"
    coordinator.timeline_path = root / "timeline.jsonl"
    coordinator.legacy_run_id = "run-a"
    coordinator.clock = lambda: now
    coordinator._active_version = None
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
            coordinator.state.update(terminal_status="BOUNDED_ONLINE_COMPLETE", terminal_reason="NO_NEW_PROGRESS",
                                     versions=[{"version": "v0"}, {"version": "v1"}])
            coordinator._timeline_fuzz_rows()
            [fuzz] = read_rows(Path(tmp) / "timeline.jsonl")
            self.assertEqual((fuzz["result"], fuzz["seconds"]), ("useful", 60.0))


class CampaignTimelineTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
