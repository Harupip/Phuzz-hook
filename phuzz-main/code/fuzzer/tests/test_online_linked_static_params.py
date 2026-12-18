"""Static parameter hints: which inputs of a callback Zend never touched, and which allowlist value reaches them."""

import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from online_linked.static_params import (
    branch_values,
    classify_sites,
    load_callback_source,
    nearest_branch_values,
    static_read_sites,
    touched_inputs,
    write_static_params_report,
)

# Line numbers matter: the tests name them.
DEMO_PHP = """<?php
class Demo {
    public function run() {
        $mode = sanitize_key( $_POST['mode'] );
        if ( ! in_array( $mode, [ 'alpha', 'beta', 'plan' ], true ) )
            log_it( $_POST['early'] );
        if ( $mode === 'alpha' ) {
            $terms = $_POST['terms'];
        } elseif ( $mode === 'beta' ) {
            if ( isset( $_POST['plan'], $_GET['page'] ) )
                save( $_POST['opt']['id'], $_REQUEST['any'] );
        }
        check( $_POST['demo_nonce'], $_POST['action'] );
        if ( $mode === 'alpha' ) again( $_POST['plan'] );
    }
}
class Other {
    public function run() { echo $_POST['foreign']; }
}
"""
META = {"callback_source_file": "/var/www/html/wp-content/plugins/demo/inc/demo.php", "callback_start_line": 3}
ALLOWED = ["alpha", "beta", "plan"]


def write_demo_zip(folder: Path, php: str = DEMO_PHP) -> Path:
    path = folder / "demo.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo/inc/demo.php", php)
        archive.writestr("demo/demo.php", "<?php\n")
    return path


def event(source, path, callback="Demo->run", operation="read", attributed=True):
    return {"source": source, "path": path, "operation": operation,
            "callback_context": {"attributed": attributed, "root_callback": callback, "depth": 0}}


def write_trace(root: Path, name: str, events: list) -> None:
    folder = root / "versions" / "v1" / "replay" / "zend"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps({"events": events}), encoding="utf-8")


def write_config(path: Path, body: list, query: list = ()) -> Path:
    path.write_text(json.dumps({
        "body_params": {"data": [{"name": name, "value": "fuzz"} for name in body], "fuzz": [".*"], "fixed": []},
        "query_params": {"data": [{"name": name, "value": "fuzz"} for name in query], "fuzz": [".*"], "fixed": []},
    }), encoding="utf-8")
    return path


class StaticParamsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.zip = write_demo_zip(self.root)
        self.source = load_callback_source(self.zip, "demo", META)

    def tearDown(self):
        self._tmp.cleanup()

    def test_reads_only_the_registered_callback_body(self):
        # Two functions named run: reading the wrong body is what PHUZZ old did with WPForms process().
        sites = [(s["name"], s["source"], s["line"]) for s in static_read_sites(self.source)]
        self.assertEqual(sites, [
            ("mode", "POST", 4), ("early", "POST", 6), ("terms", "POST", 8), ("plan", "POST", 10),
            ("page", "GET", 10), ("opt", "POST", 11), ("any", "REQUEST", 11), ("plan", "POST", 14)])

    def test_branch_value_is_the_nearest_allowlist_literal_above_the_read(self):
        for lines, expected in (([8], ["alpha"]), ([11], ["beta"]), ([4], []),
                                # read in two branches; $_POST['plan'] is not the branch 'plan'
                                ([10, 14], ["beta", "alpha"]),
                                # the nearest line is the allowlist itself
                                ([6], [])):
            with self.subTest(lines=lines):
                self.assertEqual(branch_values(self.source, lines, ALLOWED), expected)

    def test_nearest_line_wins_across_allowlists(self):
        # cn_api_request: pass is read under case 'register', yet the plan allowlist ('compliance_yearly_20')
        # sits higher up in the payment branch. Walking each list on its own reached that far line and
        # proposed plan=... for pass; the first line with any allowlist value decides which branch it is.
        php = """<?php
function cb() {
    $mode = $_POST['mode'];
    if ( ! in_array( $mode, [ 'alpha', 'beta' ], true ) ) return;
    if ( $mode === 'alpha' ) {
        $plan = $_POST['plan'];
        if ( $plan === 'gold' ) {
            pay( $_POST['card'] );
        }
    } elseif ( $mode === 'beta' ) {
        save( $_POST['pass'] );
    }
}
"""
        source = load_callback_source(write_demo_zip(self.root, php), "demo", {**META, "callback_start_line": 2})
        allowlists = {"mode": ["alpha", "beta"], "plan": ["gold", "silver"]}
        self.assertEqual(nearest_branch_values(source, [8], allowlists), [("plan", "gold")])
        self.assertEqual(nearest_branch_values(source, [11], allowlists), [("mode", "beta")])
        self.assertEqual(nearest_branch_values(source, [6], allowlists), [("mode", "alpha")])

    def test_three_states_ignore_other_callbacks_events(self):
        # Only this callback's own attributed events show that its code reached a read.
        write_trace(self.root, "a.json", [
            event("POST", ["terms"], operation="isset"),
            event("GET", ["any"]),
            event("POST", ["opt"], callback="Other->run"),
            event("POST", ["plan"], attributed=False),
        ])
        touched = touched_inputs(self.root, "Demo::run")
        states = classify_sites(static_read_sites(self.source), write_config(self.root / "c.json", ["mode"]), touched)
        self.assertEqual(touched, {("POST", "terms"), ("GET", "any")})
        self.assertEqual([r["name"] for r in states["confirmed"]], ["mode"])
        self.assertEqual([r["name"] for r in states["touched"]], ["terms", "any"])  # $_REQUEST matches GET
        self.assertEqual([r["name"] for r in states["untouched"]], ["early", "plan", "page", "opt"])
        self.assertEqual(next(r for r in states["untouched"] if r["name"] == "plan")["lines"], [10, 14])

    def test_nested_static_name_matches_by_root(self):
        # $_POST['opt']['id'] is the field opt: a trace or config naming opt[id] means it is not untouched.
        sites = static_read_sites(self.source)
        write_trace(self.root, "a.json", [event("POST", ["opt", "id"])])
        states = classify_sites(sites, write_config(self.root / "c.json", ["mode"]), touched_inputs(self.root, "Demo::run"))
        self.assertIn("opt", [r["name"] for r in states["touched"]])
        states = classify_sites(sites, write_config(self.root / "d.json", ["mode", "opt[id]"]), set())
        self.assertIn("opt", [r["name"] for r in states["confirmed"]])
        self.assertNotIn("opt", [r["name"] for r in states["untouched"]])

    def test_missing_source_is_none_not_an_error(self):
        # A callback of core, a theme or another plugin has no file in this ZIP: no hint, no crash.
        for meta in ({}, {**META, "callback_start_line": None}, {**META, "callback_start_line": 999},
                     {**META, "callback_source_file": "/var/www/html/wp-includes/ajax.php"},
                     {**META, "callback_source_file": "/var/www/html/wp-content/plugins/other/inc/demo.php"}):
            with self.subTest(meta=meta):
                self.assertIsNone(load_callback_source(self.zip, "demo", meta))


def guard_event(field="mode", allowed=("alpha", "beta", "plan"), link="value_match", callback="Demo::run"):
    # Real Zend shape: comparison events name their callback on the event; callback_context has no root_callback.
    return {"opcode": "FUNCTION_GUARD", "function": "in_array", "source": "POST", "path": [field],
            "link": link, "callback": callback, "allowed_values": list(allowed),
            "callback_context": {"attributed": True, "current_function": callback, "depth": 0}}


class StaticParamsReportTests(unittest.TestCase):
    """static-params.json tells the user which static reads Zend never reached, and why."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.zip = write_demo_zip(self.root)
        self.batch = self.root / "batch"
        self.run = self.batch / "candidate"
        self.run.mkdir(parents=True)

    def tearDown(self):
        self._tmp.cleanup()

    def write_batch(self, *, selected="v2", meta=META, hook="wp_ajax_demo"):
        versions = []
        for name, body in (("v1", ["mode"]), ("v2", ["mode"])):
            config = self.run / f"{name}.json"
            config.write_text(json.dumps({
                "metadata": {**meta, "callback_repr": "Demo::run"},
                "body_params": {"data": [{"name": n, "value": "fuzz"} for n in body], "fuzz": [".*"], "fixed": []},
            }), encoding="utf-8")
            versions.append({"version": name, "config_path": str(config), "evidence_origin": "v0_gate"})
        state = self.run / "state.json"
        state.write_text(json.dumps({"versions": versions, "terminal_reason": "BUDGET_EXPIRED", "probe_attempts": [
            {"status": "failed", "reason": "STATIC_BRANCH_NO_NEW_PARAMETER",
             "candidate": {"name": "mode", "source": "POST", "probe_value": "beta", "static_branch": True}},
            # a function-guard probe of the same value is not a static-branch try
            {"status": "accepted", "candidate": {"name": "mode", "source": "POST", "probe_value": "alpha"}},
        ]}), encoding="utf-8")
        folder = self.run / "versions" / "v2" / "replay" / "zend"
        folder.mkdir(parents=True)
        (folder / "r.json").write_text(json.dumps({
            "events": [event("POST", ["terms"], operation="isset")],
            "comparison_events": [guard_event(),
                                  # neither an ambiguous guess nor another callback's list gives values
                                  {**guard_event(allowed=("zeta",), link="value_match_ambiguous"),
                                   "path": None, "candidate_paths": [["mode"]]},
                                  guard_event(allowed=("omega",), callback="Other::run")],
        }), encoding="utf-8")
        batch_state = self.batch / "batch-state.json"
        batch_state.write_text(json.dumps({"plugin_slug": "demo", "candidates": []}), encoding="utf-8")
        (self.batch / "final-config-summary.json").write_text(json.dumps({"candidates": [
            {"hook_name": hook, "selected_version": selected, "latest_version": "v2", "state_path": str(state),
             "terminal_reason": "BUDGET_EXPIRED"},
            {"hook_name": "init", "selected_version": "v1", "state_path": str(state)},  # not AJAX: no row
        ]}), encoding="utf-8")
        return batch_state

    def report(self, batch_state):
        path = write_static_params_report(batch_state, self.zip)
        self.assertEqual(path, self.batch / "static-params.json")
        return json.loads(path.read_text(encoding="utf-8"))

    def test_report_lists_states_and_branch_values_with_probe_status(self):
        report = self.report(self.write_batch())
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(len(report["callbacks"]), 1)
        row = report["callbacks"][0]
        self.assertEqual((row["hook_name"], row["callback"], row["file"], row["selected_version"]),
                         ("wp_ajax_demo", "Demo::run", "inc/demo.php", "v2"))
        self.assertEqual((row["terminal_reason"], row["evidence_origin"]), ("BUDGET_EXPIRED", "v0_gate"))
        self.assertEqual([p["name"] for p in row["confirmed"]], ["mode"])
        self.assertEqual([p["name"] for p in row["touched"]], ["terms"])
        plan = next(p for p in row["untouched"] if p["name"] == "plan")
        self.assertEqual(plan["lines"], [10, 14])
        self.assertEqual(plan["values"], [
            {"field": "mode", "value": "beta", "status": "rejected", "reason": "STATIC_BRANCH_NO_NEW_PARAMETER"},
            {"field": "mode", "value": "alpha", "status": "not_sent", "reason": ""}])
        early = next(p for p in row["untouched"] if p["name"] == "early")
        self.assertEqual((early["values"], early["reason"]), ([], "NO_ALLOWLIST_VALUE"))

    def test_unselected_candidate_still_reports_its_reads(self):
        # Nothing was published, so nothing is confirmed; the latest version still locates the callback.
        row = self.report(self.write_batch(selected=None))["callbacks"][0]
        self.assertIsNone(row["selected_version"])
        self.assertEqual(row["confirmed"], [])
        self.assertIn("mode", [p["name"] for p in row["untouched"]])

    def test_callback_outside_the_zip_is_source_not_found(self):
        meta = {**META, "callback_source_file": "/var/www/html/wp-content/plugins/other/x.php"}
        row = self.report(self.write_batch(meta=meta))["callbacks"][0]
        self.assertEqual(row["reason"], "SOURCE_NOT_FOUND")
        self.assertEqual((row["confirmed"], row["touched"], row["untouched"]), ([], [], []))


AJAX = "/wp-admin/admin-ajax.php"


def ajax_item(hook, callback_id="", callback_repr="", *, source=None, registration=None, static_params=(),
              method="POST", route=""):
    item = {"hook_name": hook, "callback_id": callback_id, "callback_repr": callback_repr,
            "seed": {"path": "/wp-json/" if route else AJAX, "method": method, "resolved_method": method,
                     "query_params": {}}}
    if route:
        item["route"] = route
    if source:
        item["discovery_source"] = source
        item["method_origin"] = "inferred" if source != "runtime" else "default"
    if registration:
        item["registration"] = registration
    if static_params:
        item["static_params"] = [list(row) for row in static_params]
    return item


def reached(phase, *, timestamp="2026-12-18 10:00:00", check=None):
    entry = {"phase": phase, "version": "v1", "request_id": f"{phase}-1", "trace_file": f"evidence/{phase}-1.json",
             "line": 4, "timestamp": timestamp}
    if check is not None:
        entry["contribution_check"] = check
    return entry


class StaticParamsSchema2Tests(unittest.TestCase):
    """Schema 2 measures what the static params became; it must not mix them with other kinds of param."""

    CHECK = {"result": "contribution_evidence", "changed_params": ["page"]}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.zip = write_demo_zip(self.root)
        self.batch = self.root / "batch"
        self.batch.mkdir()
        self.candidates, self.summaries = [], []

    def tearDown(self):
        self._tmp.cleanup()

    def config(self, path: Path, body=(), query=(), cookies=()) -> Path:
        path.write_text(json.dumps({
            "metadata": {**META, "callback_repr": "Demo::run"},
            "body_params": {"data": [{"name": n, "value": "v"} for n in body], "fuzz": [], "fixed": []},
            "query_params": {"data": [{"name": n, "value": "v"} for n in query], "fuzz": [], "fixed": []},
            "cookies": {"data": [{"name": n, "value": "v"} for n in cookies], "fuzz": [], "fixed": []},
        }), encoding="utf-8")
        return path

    def add(self, item, *, reach=None, versions=None, final=None):
        index = len(self.candidates)
        identity = f"id-{index}"
        record = {"index": index, "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                  "identity": identity, "run_id": f"run-{index}", "item": item}
        for key in ("discovery_source", "registration"):
            if key in item:
                record[key] = item[key]
        if versions is not None:
            run = self.batch / f"c{index}"
            run.mkdir()
            state = {"versions": versions, "terminal_reason": "BUDGET_EXPIRED", "probe_attempts": []}
            if reach is not None:
                state["reach"] = {"executed": True, "params": reach}
            (run / "state.json").write_text(json.dumps(state), encoding="utf-8")
            record["state_path"] = str(run / "state.json")
            summary = {"identity": identity, "hook_name": item["hook_name"], "selected_version": None,
                       "latest_version": versions[-1]["version"]}
            if final is not None:
                summary.update(selected_version=final[0], config_path=str(final[1]))
            self.summaries.append(summary)
        self.candidates.append(record)

    def demo(self):
        """static+runtime Demo::run: static mode/plan (body) and page (query); v1 adds Zend's terms and a ghost."""
        run = self.batch / "cfg"
        run.mkdir()
        v0 = self.config(run / "v0.json", body=["action", "mode", "plan", "demo_nonce"], query=["page"])
        v1 = self.config(run / "v1.json", body=["action", "mode", "plan", "demo_nonce", "terms", "ghost"],
                         query=["page"])
        versions = [{"version": "v0", "config_path": str(v0), "known_parameters": []},
                    {"version": "v1", "config_path": str(v1), "known_parameters": [
                        {"name": "terms", "path": ["terms"], "source": "POST", "location": "form"},
                        {"name": "demo_nonce", "path": ["demo_nonce"], "source": "POST", "location": "form"}]}]
        item = ajax_item("wp_ajax_demo", "cb-demo", "Demo::run", source="static+runtime",
                         registration="registered_at_start",
                         static_params=[("body", "mode"), ("body", "plan"), ("query", "page")])
        reach = {"POST:mode": reached("fuzz", timestamp="2026-12-18 10:00:09"),
                 "REQUEST:mode": reached("replay", timestamp="2026-12-18 10:00:01"),
                 "GET:page": reached("fuzz", check=self.CHECK),
                 "POST:terms": reached("probe"), "POST:early": reached("fuzz")}
        self.add(item, reach=reach, versions=versions, final=("v1", v1))
        trace = Path(self.candidates[-1]["state_path"]).parent / "versions" / "v1" / "replay" / "zend"
        trace.mkdir(parents=True)
        (trace / "r.json").write_text(json.dumps({"events": [], "comparison_events": [guard_event()]}),
                                      encoding="utf-8")

    def report(self, *, status="ok"):
        batch_state = self.batch / "batch-state.json"
        batch_state.write_text(json.dumps({"plugin_slug": "demo", "candidates": self.candidates,
                                           "static_primary": {"status": status, "reason": ""}}), encoding="utf-8")
        (self.batch / "final-config-summary.json").write_text(json.dumps({"candidates": self.summaries}),
                                                              encoding="utf-8")
        path = write_static_params_report(batch_state, self.zip, schema=2)
        return json.loads(path.read_text(encoding="utf-8"))

    def row(self, report, hook):
        return next(row for row in report["candidates"] if row["hook_name"] == hook)

    def test_schema2_only_for_static_sources(self):
        self.demo()
        self.add(ajax_item("wp_ajax_ghost", source="static", registration="never_registered",
                           static_params=[("body", "g")]))
        self.add(ajax_item("wp_ajax_b", "cb-b", "B::run", source="runtime"))
        report = self.report()
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["static_primary"], {"status": "ok", "reason": ""})
        self.assertEqual([row["hook_name"] for row in report["candidates"]], ["wp_ajax_demo", "wp_ajax_ghost"])
        demo = self.row(report, "wp_ajax_demo")
        self.assertEqual((demo["discovery_source"], demo["registration"], demo["handler"]),
                         ("static+runtime", "registered_at_start", "Demo::run"))

    def test_static_params_are_the_denominator(self):
        self.demo()
        demo = self.row(self.report(), "wp_ajax_demo")
        self.assertEqual([(p["location"], p["name"]) for p in demo["static_params"]],
                         [("body", "mode"), ("body", "plan"), ("query", "page")])
        regex_names = {site["name"] for state in ("confirmed", "touched", "untouched")
                       for site in demo["regex_reads"][state]}
        self.assertIn("early", regex_names)
        self.assertNotIn("early", [p["name"] for p in demo["static_params"]])
        early = next(site for state in ("confirmed", "touched", "untouched")
                     for site in demo["regex_reads"][state] if site["name"] == "early")
        self.assertEqual(early["reach"], "reached")

    def test_not_observed_when_no_read(self):
        self.demo()
        params = {p["name"]: p for p in self.row(self.report(), "wp_ajax_demo")["static_params"]}
        self.assertEqual(params["plan"]["reach"], "not_observed")
        self.assertIsNone(params["plan"]["first_reached"])
        self.assertIsNone(params["plan"]["contribution_check"])
        self.assertTrue(params["plan"]["in_final_config"])
        # The earliest of POST:mode and REQUEST:mode is the replay read.
        self.assertEqual((params["mode"]["reach"], params["mode"]["first_reached"]["phase"]), ("reached", "replay"))
        self.assertEqual(params["page"]["contribution_check"], self.CHECK)
        self.assertNotIn("contribution_check", params["page"]["first_reached"])

    def test_never_registered_static_hook(self):
        self.add(ajax_item("wp_ajax_ghost", source="static", registration="never_registered",
                           static_params=[("body", "g")]))
        row = self.row(self.report(), "wp_ajax_ghost")
        self.assertEqual(row["registration"], "never_registered")
        self.assertEqual(row["static_params"], [{"location": "body", "name": "g", "reach": "not_observed",
                                                 "first_reached": None, "contribution_check": None,
                                                 "in_final_config": False}])
        self.assertEqual(row["other_params"], [])
        self.assertIsNone(row["regex_reads"])

    def test_registered_during_run_keeps_its_detail(self):
        item = ajax_item("wp_ajax_late", "cb-late", "Late::run", source="static",
                         registration="registered_during_run", static_params=[("body", "g")])
        item["registration_detail"] = {"version": "v0", "request_id": "r9", "phase": "fuzz"}
        self.add(item)
        row = self.row(self.report(), "wp_ajax_late")
        self.assertEqual(row["registration_detail"], {"version": "v0", "request_id": "r9", "phase": "fuzz"})

    def test_runtime_endpoints_list_the_difference(self):
        self.demo()
        self.add(ajax_item("wp_ajax_b", "cb-b", "B::run", source="runtime"))
        report = self.report()
        self.assertEqual(report["runtime_endpoints"], [{
            "endpoint_key": ["POST", AJAX, "wp_ajax_b"], "hook_name": "wp_ajax_b", "target": AJAX,
            "method": "POST", "method_origin": "default", "scope": "not_in_static_output", "handlers": ["B::run"]}])
        self.assertNotIn("wp_ajax_b", [row["hook_name"] for row in report["candidates"]])

    def test_runtime_endpoints_null_when_static_failed(self):
        self.add(ajax_item("wp_ajax_b", "cb-b", "B::run"))
        report = self.report(status="failed")
        self.assertIsNone(report["runtime_endpoints"])
        self.assertEqual(report["runtime_endpoints_note"], "static analysis did not complete; difference unknown")
        self.assertIsNone(report["summary"]["added_by_runtime"])

    def test_runtime_endpoints_count_endpoints_not_candidates(self):
        for handler in ("H1", "H2", "H3"):
            self.add(ajax_item("wp_ajax_e1", f"cb-{handler}", handler, source="runtime"))
        self.add(ajax_item("wp_ajax_e2", "cb-H4", "H4", source="runtime"))
        report = self.report()
        self.assertEqual(len(report["runtime_endpoints"]), 2)
        self.assertEqual(report["runtime_endpoints"][0]["handlers"], ["H1", "H2", "H3"])
        self.assertEqual(report["summary"]["added_by_runtime"], {"endpoints": 2, "candidates": 4})
        self.assertEqual(report["summary"]["by_discovery_source"]["runtime"], {"endpoints": 2, "candidates": 4})

    def test_rest_is_beyond_scope_ajax_is_not_in_static_output(self):
        self.add(ajax_item("rest_route:/a", "cb-a", "A::get", source="runtime", method="GET", route="/a"))
        self.add(ajax_item("wp_ajax_b", "cb-b", "B::run", source="runtime"))
        summary = self.report()["summary"]
        self.assertEqual(summary["not_in_static_output"], {"endpoints": 1, "candidates": 1})
        self.assertEqual(summary["beyond_static_scope"], {"endpoints": 1, "candidates": 1})
        self.assertEqual(summary["added_by_runtime"], {"endpoints": 2, "candidates": 2})

    def test_not_in_static_output_carries_detection_note(self):
        self.add(ajax_item("wp_ajax_b", "cb-b", "B::run", source="runtime"))
        report = self.report()
        self.assertEqual(report["not_in_static_output_note"],
                         "absent from PHUZZ static config output; hook detection not checked")
        self.assertNotIn("miss", json.dumps(report).lower())

    def test_unselected_version_does_not_change_reported_origin(self):
        self.demo()
        path = Path(self.candidates[0]["state_path"])
        state = json.loads(path.read_text(encoding="utf-8"))
        state["versions"].append({"version": "v2", "known_parameters": [{"name": "ghost", "source": "POST"}]})
        path.write_text(json.dumps(state), encoding="utf-8")
        row = self.row(self.report(), "wp_ajax_demo")
        self.assertEqual({p["name"]: p["param_origin"] for p in row["other_params"]}["ghost"], "unattributed")

    def test_param_origin(self):
        self.demo()
        report = self.report()
        self.assertEqual(report["summary"]["param_count_key"], ["candidate", "location", "name"])
        others = {p["name"]: p for p in self.row(report, "wp_ajax_demo")["other_params"]}
        # action routes the request: it is not a param (spec, "Param tĩnh").
        self.assertEqual(set(others), {"demo_nonce", "terms", "ghost"})
        self.assertEqual(others["terms"]["param_origin"], "zend_discovered")
        # A minted nonce already in v0 is the seed's, even when a child's known_parameters list it again.
        self.assertEqual(others["demo_nonce"]["param_origin"], "seed")
        self.assertEqual(others["ghost"]["param_origin"], "unattributed")
        self.assertEqual(report["summary"]["param_origin"],
                         {"unit": "params", "zend_discovered": 1, "seed": 1, "unattributed": 1})

    def test_runtime_is_not_not_observed(self):
        self.demo()
        report = self.report()
        demo = self.row(report, "wp_ajax_demo")
        self.assertTrue(all("reach" not in p for p in demo["other_params"]))
        self.assertTrue(all("discovery_source" not in p for p in demo["static_params"]))
        self.assertEqual(report["summary"]["static_params"], {"unit": "params", "reached": 2, "not_observed": 1})

    def test_summary_counts_registration_by_endpoint_and_candidate(self):
        self.demo()
        self.add(ajax_item("wp_ajax_ghost", source="static", registration="never_registered",
                           static_params=[("body", "g")]))
        summary = self.report()["summary"]
        self.assertEqual(summary["by_registration"], {"registered_at_start": {"endpoints": 1, "candidates": 1},
                                                      "never_registered": {"endpoints": 1, "candidates": 1}})
        self.assertEqual(summary["by_discovery_source"]["static"], {"endpoints": 1, "candidates": 1})

    def test_branch_values_are_redacted_unless_plugin_literals(self):
        self.demo()

        def values(report):
            demo = self.row(report, "wp_ajax_demo")
            return [value["value"] for state in ("touched", "untouched") for site in demo["regex_reads"][state]
                    for value in site.get("values") or []]

        kept = values(self.report())
        self.assertTrue(kept)
        self.assertTrue(set(kept) <= set(ALLOWED))
        # A value the plugin source does not hold is never written as is.
        with patch("online_linked.static_params.plugin_literals", return_value=frozenset()):
            self.assertEqual(set(values(self.report())), {"<redacted>"})


class StaticParamsCampaignTests(unittest.TestCase):
    """The option is opt-in: off keeps old runs and checkpoints exactly as they were."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.zip = write_demo_zip(self.root)
        (self.root / "seeds.json").write_text(json.dumps({"suggested_seeds": [{
            "hook_name": "wp_ajax_demo", "callback_id": "cb", "callback_repr": "Demo::run",
            "seed": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "body": {"action": "demo"}}}]}),
            encoding="utf-8")
        (self.root / "registry.json").write_text(json.dumps({"schema_version": 1, "callback_map": {}}), encoding="utf-8")
        self.calls = []

    def tearDown(self):
        self._tmp.cleanup()

    def args(self, **extra):
        return SimpleNamespace(
            suggested_seeds=str(self.root / "seeds.json"), bootstrap_config="", config_root=str(self.root / "configs"),
            output_root=str(self.root / "output"), plugin_slug="demo", legacy_run_id="run", max_seconds=1,
            max_versions=2, callback_registry=str(self.root / "registry.json"), service="svc", **extra)

    def run_campaign(self, args, report=None):
        from online_linked.coordination import campaign

        calls = self.calls

        class FakeCoordinator:
            def __init__(self, **kwargs):
                calls.append(kwargs)
                self.state_path = Path(kwargs["output_root"]) / "online-linked" / kwargs["legacy_run_id"] / "state.json"
                self.state = {"terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": "BUDGET_EXPIRED",
                              "versions": [], "candidate_queue": []}

            def run(self):
                return 0

        stderr = io.StringIO()
        with patch.object(campaign, "OnlineLinkedCoordinator", FakeCoordinator), \
                patch.object(campaign, "export_online_linked_batch", return_value=0), \
                patch.object(campaign, "write_static_params_report", report or (lambda *a: None)) as written, \
                redirect_stderr(stderr):
            code = campaign.run_online_linked(args)
        return code, written, stderr.getvalue()

    def batch_state(self):
        return json.loads((self.root / "output/online-linked/run/batch-state.json").read_text(encoding="utf-8"))

    def test_off_keeps_context_and_writes_no_report(self):
        reports = []
        code, _, _ = self.run_campaign(self.args(), report=lambda *a: reports.append(a))
        self.assertEqual(code, 0)
        self.assertNotIn("static_params_zip_hash", self.batch_state()["resume_context"])
        self.assertIsNone(self.calls[0]["static_params_zip"])
        self.assertEqual(reports, [])

    def test_on_passes_the_zip_and_writes_the_report(self):
        reports = []
        code, _, _ = self.run_campaign(self.args(static_params_zip=str(self.zip)), report=lambda *a: reports.append(a))
        self.assertEqual(code, 0)
        self.assertEqual(len(self.batch_state()["resume_context"]["static_params_zip_hash"]), 64)
        self.assertEqual(Path(self.calls[0]["static_params_zip"]), self.zip)
        self.assertEqual([Path(a[1]) for a in reports], [self.zip])

    def test_static_primary_asks_for_schema_2(self):
        reports = []
        configs = self.root / "phuzz-old"
        configs.mkdir()
        (self.root / "phuzz-old.status.json").write_text(json.dumps({"status": "ok", "reason": ""}), encoding="utf-8")
        code, _, _ = self.run_campaign(
            self.args(static_params_zip=str(self.zip), static_primary_configs=str(configs)),
            report=lambda *a, **k: reports.append(k))
        self.assertEqual(code, 0)
        self.assertEqual(reports, [{"schema": 2}])

    def test_resume_refuses_turning_the_option_on_or_changing_the_zip(self):
        self.run_campaign(self.args())
        self.assertEqual(self.run_campaign(self.args(resume=True))[0], 0)  # off checkpoint, off resume
        with self.assertRaisesRegex(ValueError, "context or budgets changed"):
            self.run_campaign(self.args(resume=True, static_params_zip=str(self.zip)))
        self._tmp.cleanup()
        self.setUp()
        self.run_campaign(self.args(static_params_zip=str(self.zip)))
        write_demo_zip(self.root, DEMO_PHP + "\n// changed\n")
        with self.assertRaisesRegex(ValueError, "context or budgets changed"):
            self.run_campaign(self.args(resume=True, static_params_zip=str(self.zip)))

    def test_missing_zip_fails_before_the_batch_exists(self):
        missing = self.root / "nope.zip"
        with self.assertRaisesRegex(ValueError, "nope.zip"):
            self.run_campaign(self.args(static_params_zip=str(missing)))
        self.assertFalse((self.root / "output/online-linked/run").exists())

    def test_report_failure_is_printed_and_does_not_change_the_result(self):
        def broken(*_):
            raise FileNotFoundError("zip removed")

        code, _, stderr = self.run_campaign(self.args(static_params_zip=str(self.zip)), report=broken)
        self.assertEqual(code, 0)
        self.assertIn("STATIC_PARAMS_REPORT_FAILED", stderr)

    def test_parser_option_defaults_off(self):
        from online_linked.coordination.campaign import build_argument_parser

        required = ["--suggested-seeds", "s", "--config-root", "c", "--output-root", "o",
                    "--plugin-slug", "p", "--legacy-run-id", "r", "--callback-registry", "g"]
        self.assertEqual(build_argument_parser().parse_args(required).static_params_zip, "")
        self.assertEqual(build_argument_parser().parse_args(required + ["--static-params-zip", "x.zip"]).static_params_zip,
                         "x.zip")


if __name__ == "__main__":
    unittest.main()
