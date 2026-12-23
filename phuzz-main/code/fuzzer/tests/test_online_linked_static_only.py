"""Static-only candidates (spec 2026-12-18 section 5).

A hook PHUZZ static found but DHRM has not seen registered still runs: its v0 is fuzzed on its own budget, and the
first request that registers the hook switches it to the normal flow. A hook that never registers ends
STATIC_HOOK_NOT_REGISTERED, which is not a skip.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from online_linked.coordination.static_only import find_registration, run_static_only_candidate
from online_linked.static_primary import StaticEndpoint, merge_sources


AJAX = "/wp-admin/admin-ajax.php"


def setUpModule():
    """Every campaign reloads the registry into the web container; no test may reach the real Docker."""
    sync = patch("online_linked.coordination.campaign._sync_callback_registry_to_web")
    sync.start()
    unittest.addModuleCleanup(sync.stop)


def static_item(hook="wp_ajax_x"):
    endpoint = StaticEndpoint(hook, AJAX, "POST", "inferred", (("body", "a", False),), ("F",))
    [item] = merge_sources([endpoint], [], {"registrations": []}, plugin_slug="p").items
    return item


def pair(request_id="r1", registered=None):
    return {"request": {"request_id": request_id, "hook_coverage": {"registered_callbacks": registered or {}}}}


class Recorder:
    def __init__(self):
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(list(command))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    @property
    def stopped(self):
        return any(command[:3] == ["docker", "rm", "-f"] for command in self.commands)

    @property
    def started(self):
        return next((command for command in self.commands if command[:4] == ["docker", "compose", "run", "-d"]), None)


class FakeClock:
    def __init__(self, step=1.0):
        self.now, self.step = 0.0, step

    def __call__(self):
        self.now += self.step
        return self.now


def fake_batches(batches):
    calls = []

    def read(*, run_id, plugin_slug, timeout, run_command):
        calls.append(run_id)
        return batches[min(len(calls), len(batches)) - 1]

    read.calls = calls
    return read


class FindRegistrationTests(unittest.TestCase):
    def test_matches_hook_name_only(self):
        request = pair(registered={"cb9": {"callback_id": "cb9", "hook_name": "wp_ajax_x"},
                                   "cb8": {"callback_id": "cb8", "hook_name": "wp_ajax_y"}})["request"]
        self.assertEqual(find_registration(request, "wp_ajax_x")["callback_id"], "cb9")
        self.assertIsNone(find_registration(request, "wp_ajax_z"))

    def test_fallback_id_is_the_key(self):
        request = pair(registered={"cb7": {"hook_name": "wp_ajax_x", "callback_repr": "F"}})["request"]
        self.assertEqual(find_registration(request, "wp_ajax_x")["callback_id"], "cb7")


class RunStaticOnlyCandidateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.registry = {"schema_version": 1, "callback_map": {}, "registrations": []}

    def tearDown(self):
        self._tmp.cleanup()

    def run_one(self, batches, *, max_seconds=10, clock=None, recorder=None):
        recorder = recorder or Recorder()
        read = fake_batches(batches)
        out = run_static_only_candidate(
            static_item(), run_id="run-candidate-003-wp_ajax_x", config_root=self.root / "configs",
            output_root=self.root / "output", plugin_slug="p", service="svc", max_seconds=max_seconds,
            registry=self.registry, run_command=recorder, clock=clock or FakeClock(), read_batch=read,
            poll_seconds=0, sleep=lambda _: None)
        return out, recorder, read

    def test_registration_seen_stops_worker_and_returns_callback(self):
        batches = [{"pairs": []},
                   {"pairs": [pair("r2", {"cb9": {"callback_id": "cb9", "hook_name": "wp_ajax_x",
                                                   "callback_repr": "Demo::x"}})]}]
        out, recorder, read = self.run_one(batches)
        self.assertEqual(out["registration"], "registered_during_run")
        self.assertEqual(out["callback"]["callback_id"], "cb9")
        self.assertEqual((out["version"], out["request_id"], out["phase"]), ("v0", "r2", "fuzz"))
        self.assertTrue(recorder.stopped)
        self.assertIn("cb9", self.registry["callback_map"])
        self.assertEqual(len(read.calls), 2)

    def test_worker_runs_the_static_v0_config_under_its_own_run_id(self):
        out, recorder, read = self.run_one([{"pairs": [pair("r1", {"cb9": {"hook_name": "wp_ajax_x"}})]}])
        command = recorder.started
        self.assertIsNotNone(command)
        env = dict(command[i + 1].split("=", 1) for i, part in enumerate(command) if part == "-e")
        # Requests sent before the registry sync must not count as reads of the normal v0 worker.
        self.assertEqual(env["HOOKPHUZZ_LEGACY_RUN_ID"], "run-candidate-003-wp_ajax_x-static-v0")
        self.assertEqual(read.calls[0], "run-candidate-003-wp_ajax_x-static-v0")
        config = json.loads((self.root / "configs" / (env["FUZZER_CONFIG"] + ".json")).read_text(encoding="utf-8"))
        names = {row["name"] for row in config["body_params"]["data"]}
        self.assertIn("a", names)

    def test_other_hook_registration_is_ignored(self):
        batches = [{"pairs": [pair("r1", {"cb8": {"callback_id": "cb8", "hook_name": "wp_ajax_y"}})]}]
        out, recorder, _ = self.run_one(batches, max_seconds=5)
        self.assertEqual(out["registration"], "never_registered")
        self.assertNotIn("cb8", self.registry["callback_map"])

    def test_budget_ends_with_static_hook_not_registered(self):
        clock = FakeClock(step=4.0)
        out, recorder, read = self.run_one([{"pairs": []}], max_seconds=10, clock=clock)
        self.assertEqual(out, {"registration": "never_registered", "terminal_status": "NOT_VERIFIED",
                               "terminal_reason": "STATIC_HOOK_NOT_REGISTERED"})
        self.assertTrue(recorder.stopped)
        self.assertLessEqual(len(read.calls), 3)

    def test_worker_start_failure_is_not_a_registration_verdict(self):
        class Failing(Recorder):
            def __call__(self, command, **kwargs):
                super().__call__(command, **kwargs)
                return SimpleNamespace(returncode=1, stdout="", stderr="boom")

        out, _, read = self.run_one([{"pairs": []}], recorder=Failing())
        self.assertEqual(out["registration"], "not_checked")
        self.assertEqual(out["terminal_reason"], "STATIC_WORKER_START_FAILED: boom")
        self.assertEqual(read.calls, [])


class StaticOnlyCampaignTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": []}), encoding="utf-8")
        (self.root / "registry.json").write_text(json.dumps(
            {"schema_version": 1, "callback_map": {}, "registrations": []}), encoding="utf-8")
        static_dir = self.root / "static"
        static_dir.mkdir()
        (static_dir / "fuzzer-config.x.json").write_text(json.dumps({
            "target": "http://web/wp-admin/admin-ajax.php", "methods": ["POST"],
            "body_params": {"weight": 1, "fixed": [], "fuzz": ["a"], "data": [{"name": "a", "value": "fuzz"}]},
            "query_params": {"weight": 1, "fixed": ["action"], "fuzz": [], "data": [{"name": "action", "value": "x"}]},
        }), encoding="utf-8")
        (self.root / "static.status.json").write_text(json.dumps({"status": "ok", "reason": ""}), encoding="utf-8")
        self.inputs = []

    def tearDown(self):
        self._tmp.cleanup()

    def run_campaign(self, static_result, child_queue=()):
        from online_linked.coordination import campaign

        inputs = self.inputs
        static_calls = []

        class FakeCoordinator:
            def __init__(self, **kwargs):
                payload = json.loads(Path(kwargs["suggested_seeds"]).read_text(encoding="utf-8"))
                inputs.append(payload["suggested_seeds"][0])
                self.state_path = Path(kwargs["output_root"]) / "online-linked" / kwargs["legacy_run_id"] / "state.json"
                self.state = {"terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "BUDGET_EXPIRED",
                              "versions": [], "candidate_queue": list(child_queue) if len(inputs) == 1 else []}

            def run(self):
                return 0

        def fake_static(item, **kwargs):
            static_calls.append(item)
            if static_result.get("registration") == "registered_during_run":
                from online_linked.coordination.runtime_discovery import merge_registry_callback
                merge_registry_callback(kwargs["registry"], static_result["callback"])
            return dict(static_result)

        args = SimpleNamespace(
            suggested_seeds=str(self.root / "seeds.json"), bootstrap_config="", config_root=str(self.root / "configs"),
            output_root=str(self.root / "output"), plugin_slug="p", legacy_run_id="run", max_seconds=1,
            max_versions=2, callback_registry=str(self.root / "registry.json"), service="svc",
            static_primary_configs=str(self.root / "static"))
        with patch.object(campaign, "OnlineLinkedCoordinator", FakeCoordinator), \
                patch.object(campaign, "run_static_only_candidate", fake_static), \
                patch.object(campaign, "export_online_linked_batch", return_value=0), \
                patch.object(campaign, "write_static_params_report", lambda *a, **k: None), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(campaign.run_online_linked(args), 0)
        state = json.loads((self.root / "output/online-linked/run/batch-state.json").read_text(encoding="utf-8"))
        return state, static_calls

    def test_campaign_requeues_registered_item_once_and_not_as_skip(self):
        registered = {"registration": "registered_during_run", "version": "v0", "request_id": "r2", "phase": "fuzz",
                      "callback": {"callback_id": "cb9", "hook_name": "wp_ajax_x", "callback_repr": "Demo::x"}}
        state, static_calls = self.run_campaign(registered)
        self.assertEqual(len(static_calls), 1)
        [item] = self.inputs
        self.assertEqual(item["callback_id"], "cb9")
        self.assertEqual(item["discovery_source"], "static")
        self.assertEqual(item["registration"], "registered_during_run")
        self.assertEqual(item["registration_detail"], {"version": "v0", "request_id": "r2", "phase": "fuzz"})
        [record] = state["candidates"]
        self.assertEqual(record["callback_id"], "cb9")
        self.assertEqual(record["registration"], "registered_during_run")
        registry = json.loads((self.root / "output/online-linked/run/callback-registry.json").read_text(encoding="utf-8"))
        self.assertIn("cb9", registry["callback_map"])
        self.assertEqual(state["campaign_status"], "complete")

    def test_never_registered_is_not_a_skip(self):
        state, _ = self.run_campaign({"registration": "never_registered", "terminal_status": "NOT_VERIFIED",
                                      "terminal_reason": "STATIC_HOOK_NOT_REGISTERED"})
        self.assertEqual(self.inputs, [])
        [record] = state["candidates"]
        self.assertEqual((record["terminal_status"], record["terminal_reason"], record["registration"]),
                         ("NOT_VERIFIED", "STATIC_HOOK_NOT_REGISTERED", "never_registered"))
        self.assertEqual(state["campaign_status"], "complete")

    def test_no_duplicate_candidate_when_hook_already_queued(self):
        # Review Focus 4: the static hook registers as cb9 while a runtime child with that same identity is
        # already queued (it runs first: static items sort last). No second candidate with that identity runs.
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": [{
            "hook_name": "rest_route:/a", "callback_id": "r1",
            "seed": {"method": "GET", "path": "/", "rest_route": "/a"}}]}), encoding="utf-8")
        child = static_item()
        child.update(callback_id="cb9", discovery_source=None, static_params=None)
        child = {key: value for key, value in child.items() if value is not None}
        registered = {"registration": "registered_during_run", "version": "v0", "request_id": "r2", "phase": "fuzz",
                      "callback": {"callback_id": "cb9", "hook_name": "wp_ajax_x", "callback_repr": "Demo::x"}}
        state, static_calls = self.run_campaign(registered, child_queue=[child])
        self.assertEqual(len(static_calls), 1)
        hooks = [(row["hook_name"], row["callback_id"]) for row in state["candidates"]]
        self.assertEqual(hooks.count(("wp_ajax_x", "cb9")), 1)
        self.assertEqual([item["callback_id"] for item in self.inputs], ["r1", "cb9"])
        [event] = [e for e in state["expansion_events"] if e["reason"] == "STATIC_HOOK_ALREADY_QUEUED"]
        self.assertEqual(event["callback_id"], "cb9")
        self.assertEqual(state["campaign_status"], "complete")

    def test_no_duplicate_when_the_queued_child_has_another_method(self):
        # The runtime child takes the method of the registering request (GET); PHUZZ inferred POST. An AJAX
        # runtime method is only a default, which matches any method (spec, "Hai endpoint trùng nhau").
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": [{
            "hook_name": "rest_route:/a", "callback_id": "r1",
            "seed": {"method": "GET", "path": "/", "rest_route": "/a"}}]}), encoding="utf-8")
        child = static_item()
        child.update(callback_id="cb9", discovery_source=None, static_params=None)
        child = {key: value for key, value in child.items() if value is not None}
        child["seed"] = {**child["seed"], "method": "GET", "resolved_method": "GET", "seed_variant_id": "get",
                         "candidate_methods": ["GET"]}
        registered = {"registration": "registered_during_run", "version": "v0", "request_id": "r2", "phase": "fuzz",
                      "callback": {"callback_id": "cb9", "hook_name": "wp_ajax_x", "callback_repr": "Demo::x"}}
        state, _ = self.run_campaign(registered, child_queue=[child])
        self.assertEqual([item["callback_id"] for item in self.inputs], ["r1", "cb9"])
        self.assertEqual([e["reason"] for e in state["expansion_events"]], ["STATIC_HOOK_ALREADY_QUEUED"])

    def test_other_handler_of_the_same_hook_still_runs(self):
        # A different callback of the same hook name is a different candidate, not a duplicate.
        child = static_item()
        child.update(callback_id="cb1", discovery_source=None, static_params=None)
        child = {key: value for key, value in child.items() if value is not None}
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": [{
            "hook_name": "rest_route:/a", "callback_id": "r1",
            "seed": {"method": "GET", "path": "/", "rest_route": "/a"}}]}), encoding="utf-8")
        registered = {"registration": "registered_during_run", "version": "v0", "request_id": "r2", "phase": "fuzz",
                      "callback": {"callback_id": "cb9", "hook_name": "wp_ajax_x", "callback_repr": "Demo::x"}}
        state, _ = self.run_campaign(registered, child_queue=[child])
        self.assertEqual([item["callback_id"] for item in self.inputs], ["r1", "cb1", "cb9"])
        self.assertEqual(self.inputs[-1]["discovery_source"], "static")

if __name__ == "__main__":
    unittest.main()
