"""PHUZZ static configs become the primary candidate source (spec 2026-12-18, sections 2 and 4).

A static endpoint read wrongly either loses a static param (the anti-goal "a static param disappears") or
splits one hook into two candidates; a run whose static step did not finish must never be read as "no hooks".
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from filesystem_paths import filesystem_path
from online_linked.coordination.candidate_identity import _batch_candidate_identity
from online_linked.coordination.replay_request import restore_request_values
from online_linked.static_primary import (
    StaticEndpoint, endpoint_key, export_static_fallback, in_static_scope, load_static_result, merge_sources,
    restore_static_params, static_param_keys,
)


def write(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_status(config_dir: Path, status: str, reason: str = "") -> None:
    write(config_dir.with_name(config_dir.name + ".status.json"), {"status": status, "reason": reason})


def section(names, fixed=()):
    names = list(names) + [name for name in fixed if name not in names]
    return {"weight": 1, "fixed": list(fixed), "fuzz": [n for n in names if n not in fixed],
            "data": [{"name": n, "value": "fuzz"} for n in names]}


def ajax_config(method, *, action="x", body=(), fixed=(), query=(), cookies=None, query_fixed=()):
    config = {"target": "http://web/wp-admin/admin-ajax.php", "methods": [method]}
    if body or fixed:
        config["body_params"] = section(body, fixed)
    query_section = section(["action", *query], ["action", *query_fixed])
    query_section["data"][0]["value"] = action
    config["query_params"] = query_section
    if cookies:
        config["cookies"] = section(cookies)
    return config


class LoadStaticResultTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name) / "configs"
        self.d.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_body_action_is_not_a_static_param(self):
        # A handler reading $_POST['action'] must not get a fixed body action=fuzz:
        # admin-ajax would then dispatch to no hook (spec: static params exclude action).
        write(self.d / "fuzzer-config.x.json", ajax_config("POST", body=["action", "a"], fixed=["action"]))
        write_status(self.d, "ok")
        [ep] = load_static_result(self.d).endpoints
        self.assertEqual([(location, name) for location, name, _ in ep.params], [("body", "a")])

    def test_suffix_file_merges_into_same_hook(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("POST", body=["a"], fixed=["nonce"]))
        write(self.d / "fuzzer-config.x.2.json", ajax_config("GET", query=["b"]))
        write(self.d / "handlers.json", {"fuzzer-config.x.json": "f1", "fuzzer-config.x.2.json": "f2"})
        write_status(self.d, "ok")
        result = load_static_result(self.d)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.reason, "")
        [ep] = result.endpoints
        self.assertIsInstance(ep, StaticEndpoint)
        self.assertEqual(ep.hook_name, "wp_ajax_x")
        self.assertEqual(ep.target_path, "/wp-admin/admin-ajax.php")
        self.assertEqual(ep.method, "POST")
        self.assertEqual(ep.method_origin, "inferred")
        self.assertEqual(set(ep.params), {("body", "a", False), ("body", "nonce", True), ("query", "b", False)})
        self.assertEqual(ep.handler_functions, ("f1", "f2"))

    def test_priv_and_nopriv_stay_apart(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("POST", body=["a"]))
        write(self.d / "fuzzer-config.nopriv_x.json", ajax_config("POST", body=["a"]))
        write_status(self.d, "ok")
        hooks = [ep.hook_name for ep in load_static_result(self.d).endpoints]
        self.assertEqual(sorted(hooks), ["wp_ajax_nopriv_x", "wp_ajax_x"])

    def test_hook_name_comes_from_action_not_the_sanitised_file_name(self):
        # vendor safe_filename turns ">" into "_" in the file name; the action keeps the real hook.
        write(self.d / "fuzzer-config.x_{$this-_slug}.json", ajax_config("POST", action="x_{$this->slug}", body=["a"]))
        write_status(self.d, "ok")
        [ep] = load_static_result(self.d).endpoints
        self.assertEqual(ep.hook_name, "wp_ajax_x_{$this->slug}")

    def test_cookie_params_kept(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("GET", cookies=["sid"]))
        write_status(self.d, "ok")
        [ep] = load_static_result(self.d).endpoints
        self.assertIn(("cookie", "sid", False), ep.params)

    def test_name_only_in_fuzz_list_is_a_param(self):
        config = ajax_config("POST", body=["a"])
        config["body_params"]["fuzz"].append("option_id")  # Cookie Notice: in fuzz, not in data
        write(self.d / "fuzzer-config.x.json", config)
        write_status(self.d, "ok")
        [ep] = load_static_result(self.d).endpoints
        self.assertIn(("body", "option_id", False), ep.params)

    def test_action_is_not_a_static_param(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("GET", query=["b"]))
        write_status(self.d, "ok")
        [ep] = load_static_result(self.d).endpoints
        self.assertNotIn("action", {name for _, name, _ in ep.params})

    def test_string_method_is_read(self):
        config = ajax_config("POST", body=["a"])
        config["methods"] = "POST"  # vendor generate_fuzzer_config writes a bare string
        write(self.d / "fuzzer-config.x.json", config)
        write_status(self.d, "ok")
        self.assertEqual(load_static_result(self.d).endpoints[0].method, "POST")

    def test_missing_handlers_json_gives_no_functions(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("POST", body=["a"]))
        write_status(self.d, "ok")
        self.assertEqual(load_static_result(self.d).endpoints[0].handler_functions, ())

    def test_ok_with_no_configs_is_empty_not_failed(self):
        write_status(self.d, "ok")
        result = load_static_result(self.d)
        self.assertEqual((result.status, result.reason, result.endpoints), ("empty", "", ()))

    def test_failed_status_file_keeps_reason(self):
        write_status(self.d, "failed", "no result after 300 seconds")
        result = load_static_result(self.d)
        self.assertEqual((result.status, result.reason), ("failed", "no result after 300 seconds"))

    def test_no_input_is_its_own_status(self):
        write_status(self.d, "no_input")
        self.assertEqual(load_static_result(self.d).status, "no_input")

    def test_missing_status_file_is_failed(self):
        write(self.d / "fuzzer-config.x.json", ajax_config("POST", body=["a"]))
        result = load_static_result(self.d)
        self.assertEqual((result.status, result.reason, result.endpoints), ("failed", "NO_STATUS_FILE", ()))

    def test_ok_without_output_dir_is_failed(self):
        missing = self.d.parent / "missing"
        write_status(missing, "ok")
        result = load_static_result(missing)
        self.assertEqual((result.status, result.reason), ("failed", "NO_OUTPUT_DIR"))

    def test_broken_config_is_failed(self):
        (self.d / "fuzzer-config.x.json").write_text("{", encoding="utf-8")
        write_status(self.d, "ok")
        result = load_static_result(self.d)
        self.assertEqual((result.status, result.reason, result.endpoints),
                         ("failed", "BROKEN_CONFIG:fuzzer-config.x.json", ()))


AJAX = "/wp-admin/admin-ajax.php"


def ep(hook, method="POST", *, body=(), query=(), cookies=(), fixed=(), functions=()):
    params = [("body", n, n in fixed) for n in body] + [("query", n, n in fixed) for n in query]
    params += [("cookie", n, False) for n in cookies]
    params += [("body", n, True) for n in fixed if n not in body and n not in query]
    return StaticEndpoint(hook, AJAX, method, "inferred", tuple(params), tuple(functions))


def rt(hook, method="GET", *, cb="cb1", body=None, query=None, declared=(), route=""):
    if hook.startswith("rest_route:"):
        seed = {"method": method, "path": "/", "rest_route": route or hook.split(":", 1)[1],
                "query_params": dict(query or {}), "body": dict(body or {}),
                "route_declared_methods": list(declared), "entrypoint_type": "rest_route"}
    else:
        action = hook.replace("wp_ajax_nopriv_", "").replace("wp_ajax_", "")
        seed = {"method": method, "resolved_method": method, "seed_variant_id": method.lower(), "path": AJAX,
                "body": dict(body or {}), "query_params": {"action": action, **(query or {})},
                "fixed_params": ["action"], "fuzzable_params": [], "cookies": {},
                "route_declared_methods": list(declared)}
    return {"hook_name": hook, "callback_id": cb, "seed": seed}


def reg(*pairs):
    return {"registrations": [{"hook_name": hook, "callback_id": cb} for hook, cb in pairs]}


REG = reg(("wp_ajax_x", "cb1"))


class MergeSourcesTests(unittest.TestCase):
    def test_inferred_post_and_default_get_become_one_candidate(self):
        r = merge_sources([ep("wp_ajax_x", "POST", body=["a"])], [rt("wp_ajax_x", "GET", cb="cb1")], REG, plugin_slug="p")
        [item] = r.items
        self.assertEqual(item["discovery_source"], "static+runtime")
        self.assertEqual(item["seed"]["method"], "POST")
        self.assertEqual(item["seed"]["resolved_method"], "POST")
        self.assertEqual(item["method_origin"], "inferred")
        self.assertEqual(item["callback_id"], "cb1")
        self.assertEqual(item["registration"], "registered_at_start")
        self.assertEqual(static_param_keys(item), [("body", "a")])
        self.assertEqual(item["seed"]["body"], {"a": "fuzz"})
        self.assertIn("a", item["seed"]["fuzzable_params"])

    def test_two_non_default_methods_are_two_endpoints(self):
        runtime = rt("wp_ajax_x", "POST", cb="cb1", declared=["POST"])
        r = merge_sources([ep("wp_ajax_x", "GET", query=["a"])], [runtime], REG, plugin_slug="p")
        self.assertEqual(sorted(i["discovery_source"] for i in r.items), ["runtime", "static"])
        static = r.items[-1]
        self.assertEqual((static["discovery_source"], static["seed"]["method"]), ("static", "GET"))

    def test_runtime_nonce_row_wins_same_location(self):
        runtime = rt("wp_ajax_x", body={"nonce": "abc"})
        runtime["seed"]["fixed_params"].append("nonce")
        r = merge_sources([ep("wp_ajax_x", fixed=["nonce"])], [runtime], REG, plugin_slug="p")
        [item] = r.items
        self.assertEqual(item["seed"]["body"]["nonce"], "abc")
        self.assertEqual(item["seed"]["fixed_params"].count("nonce"), 1)
        self.assertEqual(static_param_keys(item), [("body", "nonce")])  # still a static param

    def test_same_name_other_location_is_added(self):
        runtime = rt("wp_ajax_x", body={"nonce": "abc"})
        r = merge_sources([ep("wp_ajax_x", "POST", query=["nonce"], fixed=["nonce"])], [runtime], REG, plugin_slug="p")
        [item] = r.items
        self.assertEqual(item["seed"]["body"]["nonce"], "abc")
        self.assertEqual(item["seed"]["query_params"]["nonce"], "fuzz")
        self.assertIn("nonce", item["seed"]["fixed_params"])

    def test_cookie_param_goes_to_seed_cookies(self):
        r = merge_sources([ep("wp_ajax_x", cookies=["sid"])], [rt("wp_ajax_x")], REG, plugin_slug="p")
        self.assertEqual(r.items[0]["seed"]["cookies"], {"sid": "fuzz"})

    def test_registry_only_hook_is_static_plus_runtime(self):
        r = merge_sources([ep("wp_ajax_y", body=["a"])], [], reg(("wp_ajax_y", "cb7")), plugin_slug="p")
        [item] = r.items
        self.assertEqual((item["discovery_source"], item["callback_id"]), ("static+runtime", "cb7"))
        self.assertEqual(item["seed"]["query_params"]["action"], "y")
        self.assertEqual(item["seed"]["body"], {"a": "fuzz"})

    def test_static_only_has_empty_callback_and_goes_last(self):
        r = merge_sources([ep("wp_ajax_nopriv_s", body=["a"], functions=["F"]), ep("wp_ajax_x", body=["b"])],
                          [rt("wp_ajax_x"), rt("rest_route:/a", "GET", cb="r1")], REG, plugin_slug="p")
        self.assertEqual([i["discovery_source"] for i in r.items], ["static+runtime", "runtime", "static"])
        static = r.items[-1]
        self.assertEqual(static["callback_id"], "")
        self.assertEqual(static["seed"]["auth_mode"], "unauth-capable")
        self.assertEqual(static["seed"]["method_status"], "resolved")
        self.assertEqual(static["seed"]["query_params"], {"action": "s"})
        self.assertEqual(static["static_handler_functions"], ["F"])
        self.assertEqual(r.items[1]["method_origin"], "default")

    def test_authenticated_static_hook(self):
        r = merge_sources([ep("wp_ajax_s", body=["a"])], [], reg(), plugin_slug="p")
        self.assertEqual(r.items[0]["seed"]["auth_mode"], "authenticated")

    def test_rest_declared_method_origin(self):
        r = merge_sources([], [rt("rest_route:/a", "POST", cb="r1", declared=["POST"])], reg(), plugin_slug="p")
        self.assertEqual(r.items[0]["method_origin"], "declared")

    def test_each_runtime_handler_gets_static_params(self):
        r = merge_sources([ep("wp_ajax_x", body=["a"])], [rt("wp_ajax_x", cb="cb1"), rt("wp_ajax_x", cb="cb2")],
                          reg(("wp_ajax_x", "cb1"), ("wp_ajax_x", "cb2")), plugin_slug="p")
        self.assertEqual([i["callback_id"] for i in r.items], ["cb1", "cb2"])
        self.assertTrue(all(static_param_keys(i) == [("body", "a")] for i in r.items))

    def test_three_handlers_one_endpoint_key(self):
        runtime = [rt("wp_ajax_x", cb=f"cb{i}") for i in (1, 2, 3)]
        r = merge_sources([ep("wp_ajax_x", body=["a"])], runtime, REG, plugin_slug="p")
        self.assertEqual(len(r.items), 3)
        self.assertEqual(len({endpoint_key(i) for i in r.items}), 1)
        self.assertEqual(endpoint_key(r.items[0]), ("POST", AJAX + "?action=x", "wp_ajax_x"))

    def test_static_scope_is_wp_ajax_only(self):
        self.assertTrue(in_static_scope("wp_ajax_x"))
        self.assertTrue(in_static_scope("wp_ajax_nopriv_x"))
        self.assertFalse(in_static_scope("rest_route:/a"))
        self.assertFalse(in_static_scope("admin_post_x"))

    def test_duplicate_identity_is_kept_once(self):
        r = merge_sources([ep("wp_ajax_x", body=["a"])], [rt("wp_ajax_x", cb="cb1"), rt("wp_ajax_x", cb="cb1")],
                          REG, plugin_slug="p")
        self.assertEqual(len(r.items), 1)

    def test_every_runtime_item_is_kept(self):
        runtime = [rt(f"rest_route:/r{i}", cb=f"r{i}") for i in range(7)] + [rt("wp_ajax_x", cb="cb1")]
        static = [ep("wp_ajax_x", body=["a"])] + [ep(f"wp_ajax_s{i}", body=["a"]) for i in range(13)]
        r = merge_sources(static, runtime, REG, plugin_slug="p")
        kept = {i["runtime_identity"] for i in r.items if i.get("runtime_identity")}
        self.assertEqual(kept, {_batch_candidate_identity(i, "p") for i in runtime})
        self.assertEqual(r.unmatched_runtime, [])
        self.assertEqual(len(r.items), 8 + 13)

    def test_inputs_are_not_mutated(self):
        runtime = rt("wp_ajax_x")
        before = json.dumps(runtime, sort_keys=True)
        merge_sources([ep("wp_ajax_x", body=["a"])], [runtime], REG, plugin_slug="p")
        self.assertEqual(json.dumps(runtime, sort_keys=True), before)


def cfg(body=(), query=(), cookies=(), fixed=()):
    config = {"target": "http://web/wp-admin/admin-ajax.php", "methods": ["POST"]}
    for key, rows in (("body_params", body), ("query_params", query), ("cookies", cookies)):
        if rows:
            config[key] = {"data": [{"name": n, "value": v} for n, v in rows],
                           "fixed": [n for n, _ in rows if n in fixed],
                           "fuzz": [n for n, _ in rows if n not in fixed], "weight": 1}
    return config


class RestoreStaticParamsTests(unittest.TestCase):
    def test_restore_adds_missing_static_param_with_parent_value(self):
        child = cfg(body=[("seen", "1")])
        parent = cfg(body=[("seen", "1"), ("never_read", "fuzz")])
        self.assertEqual(restore_static_params(child, parent, [("body", "never_read")]), [("body", "never_read")])
        self.assertIn({"name": "never_read", "value": "fuzz"}, child["body_params"]["data"])
        self.assertIn("never_read", child["body_params"]["fuzz"])

    def test_fixed_stays_fixed_and_missing_section_is_created(self):
        child = cfg(body=[("seen", "1")])
        parent = cfg(body=[("seen", "1")], query=[("nonce", "abc")], cookies=[("sid", "fuzz")], fixed=["nonce"])
        added = restore_static_params(child, parent, [("query", "nonce"), ("cookie", "sid")])
        self.assertEqual(added, [("query", "nonce"), ("cookie", "sid")])
        self.assertEqual(child["query_params"]["data"], [{"name": "nonce", "value": "abc"}])
        self.assertEqual(child["query_params"]["fixed"], ["nonce"])
        self.assertEqual(child["cookies"]["fuzz"], ["sid"])

    def test_present_param_keeps_child_value(self):
        child = cfg(body=[("never_read", "real")])
        parent = cfg(body=[("never_read", "fuzz")])
        self.assertEqual(restore_static_params(child, parent, [("body", "never_read")]), [])
        self.assertEqual(child["body_params"]["data"], [{"name": "never_read", "value": "real"}])

    def test_param_absent_from_parent_is_not_invented(self):
        child = cfg(body=[("seen", "1")])
        self.assertEqual(restore_static_params(child, cfg(body=[("seen", "1")]), [("body", "gone")]), [])

    def test_static_param_sent_but_not_read_keeps_parent_fuzz_role(self):
        # Cookie Notice cn_api_request: v0 sends `plan` but a whitelist stops before reading it, so the
        # child rebuilt from Zend reads keeps the row as fixed. The static param must stay fuzzed.
        child = cfg(body=[("request", "fuzz"), ("plan", "fuzz")], fixed=["plan"])
        parent = cfg(body=[("request", "fuzz"), ("plan", "fuzz")])
        restore_static_params(child, parent, [("body", "plan")])
        self.assertIn("plan", child["body_params"]["fuzz"])
        self.assertNotIn("plan", child["body_params"]["fixed"])

    def test_static_param_fixed_in_parent_stays_fixed(self):
        # Static nonces stay fixed: the override passes any value, so fuzzing one only wastes energy.
        child = cfg(body=[("cn_nonce", "fuzz")], fixed=["cn_nonce"])
        parent = cfg(body=[("cn_nonce", "fuzz")], fixed=["cn_nonce"])
        restore_static_params(child, parent, [("body", "cn_nonce")])
        self.assertEqual(child["body_params"]["fixed"], ["cn_nonce"])
        self.assertEqual(child["body_params"]["fuzz"], [])

    def test_static_fuzz_role_survives_later_versions(self):
        # restore_request_values keeps every name its parent fixed: once a static param went fixed in v1,
        # v2..vN never fuzzed it again, even after Zend saw it read.
        with tempfile.TemporaryDirectory() as tmp:
            v0 = cfg(body=[("request", "fuzz"), ("plan", "fuzz")])
            v1 = cfg(body=[("request", "fuzz"), ("plan", "fuzz")], fixed=["plan"])
            restore_static_params(v1, v0, [("body", "plan")])
            v1_path = Path(tmp) / "v1.json"
            write(v1_path, v1)
            v2 = cfg(body=[("request", "fuzz"), ("plan", "fuzz")])
            restore_static_params(v2, v1, [("body", "plan")])
            evidence = {"request_id": "r", "request": {"request_params": {
                "body_params": {"request": "payment", "plan": "basic"}}}}
            restore_request_values(v2, evidence, {"config_path": str(v1_path), "worker_run_id": "run-v1"})
            self.assertIn("plan", v2["body_params"]["fuzz"])
            self.assertNotIn("plan", v2["body_params"]["fixed"])


class CampaignMergeTests(unittest.TestCase):
    """run_online_linked with a fake coordinator, like StaticParamsCampaignTests."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        seeds = [rt("rest_route:/a", "GET", cb="r1"), rt("wp_ajax_x", cb="cb1")]
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": seeds}), encoding="utf-8")
        (self.root / "registry.json").write_text(json.dumps(
            {"schema_version": 1, "callback_map": {}, **reg(("wp_ajax_x", "cb1"))}), encoding="utf-8")
        self.calls = []

    def tearDown(self):
        self._tmp.cleanup()

    def static_dir(self, name, status="ok", configs=None, reason=""):
        directory = self.root / name
        if configs is not None:
            directory.mkdir()
            for file_name, config in configs.items():
                write(directory / file_name, config)
        write_status(directory, status, reason)
        return directory

    def good_dir(self):
        return self.static_dir("good", configs={
            "fuzzer-config.x.json": ajax_config("POST", body=["a"]),
            "fuzzer-config.s.json": ajax_config("POST", action="s", body=["b"]),
        })

    def args(self, **extra):
        values = dict(
            suggested_seeds=str(self.root / "seeds.json"), bootstrap_config="", config_root=str(self.root / "configs"),
            output_root=str(self.root / "output"), plugin_slug="p", legacy_run_id="run", max_seconds=1,
            max_versions=2, callback_registry=str(self.root / "registry.json"), service="svc")
        values.update(extra)
        return SimpleNamespace(**values)

    def run_campaign(self, static_dir=None, **extra):
        from online_linked.coordination import campaign

        calls = self.calls

        class FakeCoordinator:
            def __init__(self, **kwargs):
                calls.append(kwargs)
                self.state_path = Path(kwargs["output_root"]) / "online-linked" / kwargs["legacy_run_id"] / "state.json"
                self.state = {"terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "BUDGET_EXPIRED",
                              "versions": [], "candidate_queue": []}

            def run(self):
                budget = calls[-1].get("contribution_budget")
                if budget is not None:
                    budget[0] += 3
                return 0

        if static_dir is not None:
            extra["static_primary_configs"] = str(static_dir)
        stderr = io.StringIO()
        self.fallback_calls = []
        with patch.object(campaign, "OnlineLinkedCoordinator", FakeCoordinator), \
                patch.object(campaign, "export_online_linked_batch", return_value=0), \
                patch.object(campaign, "export_static_fallback", lambda *a: self.fallback_calls.append(a) or []), \
                patch.object(campaign, "write_static_params_report", lambda *a, **k: None), \
                redirect_stderr(stderr):
            code = campaign.run_online_linked(self.args(**extra))
        self.assertEqual(code, 0)
        state = json.loads((self.root / "output/online-linked/run/batch-state.json").read_text(encoding="utf-8"))
        return state, stderr.getvalue()

    def test_static_primary_queues_merged_items_static_last(self):
        state, _ = self.run_campaign(self.good_dir())
        self.assertEqual([c["discovery_source"] for c in state["candidates"]], ["static+runtime", "runtime", "static"])
        self.assertEqual(state["static_primary"]["status"], "ok")
        self.assertEqual(state["static_primary"]["static_endpoints"], 2)
        self.assertEqual(state["static_primary"]["lost_runtime_candidates"], [])
        self.assertEqual(len(state["resume_context"]["static_primary_configs_hash"]), 64)

    def test_empty_static_result_is_ok_and_marks_runtime(self):
        state, stderr = self.run_campaign(self.static_dir("empty", configs={}))
        self.assertEqual(state["static_primary"]["status"], "empty")
        self.assertNotIn("STATIC_PRIMARY_UNAVAILABLE", stderr)
        self.assertEqual({c["discovery_source"] for c in state["candidates"]}, {"runtime"})

    def test_failed_static_runs_runtime_only_without_runtime_label(self):
        state, stderr = self.run_campaign(self.static_dir("failed", "failed", reason="no result after 300 seconds"))
        self.assertEqual(state["static_primary"]["status"], "failed")
        self.assertEqual(state["static_primary"]["reason"], "no result after 300 seconds")
        self.assertIn("STATIC_PRIMARY_UNAVAILABLE: failed: no result after 300 seconds", stderr)
        self.assertEqual(len(state["candidates"]), 2)
        self.assertTrue(all("discovery_source" not in c for c in state["candidates"]))

    def test_no_input_is_reported_apart_from_failed(self):
        state, stderr = self.run_campaign(self.static_dir("none", "no_input"))
        self.assertEqual(state["static_primary"]["status"], "no_input")
        self.assertIn("STATIC_PRIMARY_UNAVAILABLE: no_input", stderr)

    def test_over_cap_records_dropped_identities(self):
        from online_linked.coordination.candidate_identity import _batch_candidate_identity as identity
        with patch("online_linked.coordination.campaign.HARD_MAX_CANDIDATES", 2):
            state, _ = self.run_campaign(self.good_dir(), max_candidates=1)
        self.assertEqual(len(state["candidates"]), 2)
        self.assertEqual(state["candidate_cap"]["cap"], 2)
        self.assertEqual(state["candidate_cap"]["queued"], 2)
        static_item = state["candidate_cap"]["dropped"]
        self.assertEqual(len(static_item), 1)
        self.assertTrue(static_item[0].startswith("p||ajax_authenticated|wp_ajax_s|"))

    def test_reach_is_recorded_only_with_a_phase1_option(self):
        # Reach evidence belongs to the experiment; a plain run must not write it.
        self.run_campaign()
        self.assertTrue(all(call["record_reach"] is False and call["plugin_zip"] is None for call in self.calls))
        self.calls.clear()
        self.run_campaign(self.good_dir())
        self.assertTrue(self.calls and all(call["record_reach"] is True for call in self.calls))
        self.calls.clear()
        zip_path = self.root / "p.zip"
        zip_path.write_bytes(b"")
        self.run_campaign(experiment=True, plugin_zip=str(zip_path))
        self.assertTrue(self.calls and all(call["record_reach"] is True for call in self.calls))
        self.assertEqual({call["plugin_zip"] for call in self.calls}, {zip_path})

    def test_contribution_budget_is_shared_by_candidates_and_saved(self):
        # The limit of 20 checks is per run: every candidate must draw on one counter.
        state, _ = self.run_campaign(self.good_dir())
        budgets = [call["contribution_budget"] for call in self.calls]
        self.assertTrue(all(budget is budgets[0] for budget in budgets))
        self.assertEqual(state["contribution_checks_used"], 3 * len(self.calls))
        self.calls.clear()
        state, _ = self.run_campaign()
        self.assertTrue(all(call["contribution_budget"] is None for call in self.calls))
        self.assertNotIn("contribution_checks_used", state)

    def test_static_fallback_runs_after_export_only_with_static_primary(self):
        static = self.good_dir()
        self.run_campaign(static)
        self.assertEqual(self.fallback_calls,
                         [(self.root / "output/online-linked/run/batch-state.json", static)])
        self.run_campaign()
        self.assertEqual(self.fallback_calls, [])

    def test_option_off_queue_is_unchanged(self):
        state, _ = self.run_campaign()
        self.assertNotIn("static_primary", state)
        self.assertNotIn("candidate_cap", state)
        self.assertNotIn("static_primary_configs_hash", state["resume_context"])
        self.assertEqual([c["hook_name"] for c in state["candidates"]], ["wp_ajax_x", "rest_route:/a"])
        self.assertTrue(all("discovery_source" not in c for c in state["candidates"]))


class StaticFallbackTests(unittest.TestCase):
    """A static hook the run did not export keeps its PHUZZ old config: the result is never below PHUZZ old."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.static = root / "phuzz-old" / "run"
        self.batch = root / "online-linked" / "run"
        write(self.static / "fuzzer-config.a.json", ajax_config("POST", action="a", body=["p"]))
        write(self.static / "fuzzer-config.b.json", ajax_config("POST", action="b", body=["q"]))
        write(self.static / "fuzzer-config.b.2.json", ajax_config("GET", action="b", query=["r"]))
        write(self.static / "fuzzer-config.nopriv_c.json", ajax_config("POST", action="c", body=["s"]))
        write_status(self.static, "ok")

    def tearDown(self):
        # TemporaryDirectory cannot remove a tree past the Windows path limit by itself.
        for path in Path(self._tmp.name).glob("d" * 120):
            shutil.rmtree(filesystem_path(path))
        self._tmp.cleanup()

    def run_fallback(self, *, selected=("wp_ajax_a",), candidates=(), pending=()):
        summary = {"schema_version": 1, "candidates": [
            {"identity": f"id-{hook}", "hook_name": hook, "selected_version": "v1" if hook in selected else None,
             "exported_configs": []}
            for hook in dict.fromkeys([*selected, *(c["hook_name"] for c in candidates)])]}
        write(self.batch / "final-config-summary.json", summary)
        write(self.batch / "batch-state.json", {
            "plugin_slug": "demo", "candidates": list(candidates),
            "pending_candidates": [{"index": 9, "item": {"hook_name": hook}} for hook in pending]})
        rows = export_static_fallback(self.batch / "batch-state.json", self.static)
        written = json.loads((self.batch / "final-config-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(written["static_fallback"], rows)
        self.assertEqual(written["candidates"], summary["candidates"])
        return rows

    def test_unexported_static_hooks_get_their_phuzz_old_configs_byte_for_byte(self):
        rows = self.run_fallback(candidates=[
            {"hook_name": "wp_ajax_b", "terminal_status": "PARTIAL", "terminal_reason": "NO_NEW_PROGRESS"}])
        by_hook = {row["hook_name"]: row for row in rows}
        # wp_ajax_a has a final config of its own; b ran without one; nopriv c never ran.
        self.assertEqual(sorted(by_hook), ["wp_ajax_b", "wp_ajax_nopriv_c"])
        self.assertEqual(by_hook["wp_ajax_b"]["reason"], "NO_NEW_PROGRESS")
        self.assertEqual(by_hook["wp_ajax_nopriv_c"]["reason"], "NOT_RUN")
        names = sorted(Path(c["config_path"]).name for c in by_hook["wp_ajax_b"]["configs"])
        self.assertEqual(names, ["fuzzer-config.b.2.json", "fuzzer-config.b.json"])
        for row in rows:
            for config in row["configs"]:
                copied, source = Path(config["config_path"]), Path(config["source_config_path"])
                self.assertEqual(copied.parent, self.batch / "static-fallback-configs")
                self.assertEqual(copied.read_bytes(), source.read_bytes())
        # Never mixed with the configs the run proved.
        self.assertFalse((self.batch / "final-configs").exists())

    def test_candidate_still_queued_is_not_started(self):
        rows = self.run_fallback(pending=["wp_ajax_b"])
        self.assertEqual({row["hook_name"]: row["reason"] for row in rows}["wp_ajax_b"], "NOT_STARTED")

    def test_rerun_drops_a_fallback_the_run_now_exports(self):
        self.run_fallback()
        rows = self.run_fallback(selected=("wp_ajax_a", "wp_ajax_b", "wp_ajax_nopriv_c"))
        self.assertEqual(rows, [])
        self.assertEqual(list((self.batch / "static-fallback-configs").glob("*.json")), [])

    def test_run_folder_past_the_windows_path_limit_still_gets_its_fallback(self):
        # Batch export writes the summary with filesystem_path; the fallback must reach the same folder.
        root = Path(self._tmp.name)
        batch = root / ("d" * 120) / ("e" * 120)
        filesystem_path(batch).mkdir(parents=True)
        for name in ("batch-state.json", "final-config-summary.json"):
            filesystem_path(batch / name).write_text(json.dumps({"candidates": []}), encoding="utf-8")
        # Twice: a rerun also has to find and replace the files of the first one.
        for _ in range(2):
            rows = export_static_fallback(batch / "batch-state.json", self.static)
        written = json.loads(filesystem_path(batch / "final-config-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(written["static_fallback"], rows)
        # The summary keeps plain paths, without the Windows long-path prefix.
        paths = [config["config_path"] for row in rows for config in row["configs"]]
        self.assertEqual(len(paths), 4)
        for path in paths:
            self.assertEqual(Path(path).parent, batch / "static-fallback-configs")
            self.assertTrue(filesystem_path(path).is_file())

    def test_no_fallback_when_static_generation_did_not_succeed(self):
        write_status(self.static, "failed", "PHUZZ_ERROR")
        self.assertEqual(self.run_fallback(), [])


if __name__ == "__main__":
    unittest.main()
