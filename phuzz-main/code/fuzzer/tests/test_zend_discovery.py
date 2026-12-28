from __future__ import annotations

import hashlib
import json
import copy
import shutil
import subprocess
import sys
import tempfile
import zipfile
import unittest
import zipfile
from pathlib import Path


FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from zend_discovery.engine import (
    BLOCKED_NEEDS_RECIPE,
    BLOCKED_UNSAFE_AUTO_PROBE,
    build_catalog,
    canonical_identity,
    canonical_identity_id,
    candidate_from_seed_item,
    correlate_pass1_artifact,
    enrich_current_run,
    normalize_runtime_evidence,
    prepare_callback_registry,
    read_plugin_metadata,
    rest_runtime_block_reason,
    run_enrichment,
    runtime_parameter_is_accepted,
    select_auto_probes,
)
from seed_generation.convergence.convergence import (
    advance_convergence_state,
    canonical_runtime_parameter_identity,
    materialize_convergence_seeds,
)
from hook_energy.seed_generation.zend_runtime.bridge_cli import (
    build_enrichment_inputs,
    combine_final_seed_reports,
    converge_iteration,
    list_convergence_targets,
    main,
    _materialize_ajax_runtime_probes,
    _rest_get_param_probe_names,
    _runtime_candidate_diagnostics,
)
from seed_generation.pipeline.pipeline import _rest_parameter_policy
from seed_generation.source_assisted.source_materializer import materialize_plugin_source
from seed_generation.parameters.parameter_seeds import build_parameter_seed
from seed_generation.config.config_exporter import export_seed_configs
from instrumentation.zend.rest.runtime import canonical_rest_parameter_name
from seed_generation.source_assisted.input_extractor import InputSignatureExtractor


class StaticExtractor:
    def __init__(self, input_params: list[dict]) -> None:
        self.input_params = input_params

    def extract(self, callback: dict) -> dict:
        return {"input_params": self.input_params}


class ZendDiscoveryTests(unittest.TestCase):
    def test_ajax_get_query_parameters_survive_replay(self) -> None:
        raw = self.raw_seed_item()
        raw["seed"].update({
            "method": "GET", "resolved_method": "GET", "method_source": "bootstrap_probe",
            "body": {}, "query_params": {"action": "demo_fetch_items", "post_id": "1", "blog_id": "1"},
            "fixed_params": ["action"], "fuzzable_params": [], "input_params": [],
        })
        request = self.pass1_artifact_for_raw(raw)
        request["request_params"] = {"query_params": raw["seed"]["query_params"]}
        zend = self.zend_artifact_for_raw(raw)
        zend["request_method"] = "GET"
        zend["callback_summaries"][0]["unique_parameters"] = [
            {"source": "GET", "path": [name], "helper_depth": 0, "observed_count": 1, "access_forms": ["read"]}
            for name in ("post_id", "blog_id")
        ]
        with tempfile.TemporaryDirectory() as tmp:
            request_dir, zend_dir = Path(tmp) / "request", Path(tmp) / "zend"
            request_dir.mkdir()
            zend_dir.mkdir()
            name = request["request_id"] + ".json"
            (request_dir / name).write_text(json.dumps(request), encoding="utf-8")
            (zend_dir / name).write_text(json.dumps(zend), encoding="utf-8")
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": raw["hook_name"], "callback_id": raw["callback_id"], "seed_variant_id": "",
                "resolved_method": "GET", "callback_reached": True, "matched_artifact": name,
            }]}
            result = converge_iteration(
                raw_report={"suggested_seeds": [raw]}, pass_run_summary=summary,
                pass_artifacts_dir=request_dir, zend_events_dir=zend_dir,
                registry={"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}},
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
            )
            self.assertEqual({row["name"] for row in result["new_parameters"]}, {"post_id", "blog_id"})
            final = materialize_convergence_seeds(
                {"suggested_seeds": [raw]}, plugin_slug="demo-plugin",
                candidate_key=result["candidate_key"], known_parameters=result["known_parameters"],
            )
            self.assertEqual(final["suggested_seeds"][0]["seed"]["method"], "GET")

    def test_ajax_get_bootstrap_post_probe_requires_fresh_method_evidence(self) -> None:
        raw = self.raw_seed_item()
        raw["seed"].update({
            "method": "GET", "resolved_method": "GET", "method_source": "bootstrap_probe",
            "method_confidence": "bootstrap_probe", "body": {},
            "query_params": {"action": "demo_fetch_items"}, "fixed_params": ["action"],
        })
        original = copy.deepcopy(raw)
        pending = {"name": "term", "source": "POST", "location": "form", "request_method": "GET"}
        merged, probes = _materialize_ajax_runtime_probes({"suggested_seeds": [raw]}, [pending])
        post = merged["suggested_seeds"][0]
        self.assertEqual(raw, original)
        self.assertEqual(post["seed"]["method"], "POST")
        self.assertEqual(post["seed"]["query_params"], {"action": "demo_fetch_items"})
        # The GET -> POST transition carries the fixed selector so $_POST is never empty.
        self.assertEqual(post["seed"]["body"], {"action": "demo_fetch_items", "term": "probe"})
        self.assertEqual(post["seed"]["method_source"], "bootstrap_probe")
        self.assertEqual(probes[0]["probe_method"], "POST")
        get_candidate = candidate_from_seed_item(raw, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
        post_candidate = candidate_from_seed_item(post, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
        self.assertNotEqual(canonical_identity_id(get_candidate), canonical_identity_id(post_candidate))
        old_request = self.pass1_artifact_for_raw(raw)
        post_candidate["pass1_request_id"] = old_request["request_id"]
        self.assertIsNone(correlate_pass1_artifact(
            post_candidate, old_request, legacy_run_id="legacy-1",
            pass1_request_id=old_request["request_id"], plugin_slug="demo-plugin",
        ))
        proven = {
            "name": "term", "path": ["term"], "source": "POST", "location": "form",
            "evidence_kind": "zend_runtime", "helper_depth": 0, "observed_count": 1,
            "fuzzable": True, "canonical_callback": "Demo::fetch", "request_method": "POST",
            "run_id": "post-run", "request_id": "post-request",
        }
        with self.assertRaisesRegex(ValueError, "runtime_parameter_method_mismatch"):
            materialize_convergence_seeds(
                {"suggested_seeds": [raw]}, plugin_slug="demo-plugin",
                candidate_key=canonical_identity_id(get_candidate), known_parameters=[proven],
            )
        final = materialize_convergence_seeds(
            merged, plugin_slug="demo-plugin", candidate_key=canonical_identity_id(post_candidate),
            known_parameters=[proven],
        )["suggested_seeds"][0]["seed"]
        self.assertEqual(final["method_evidence"]["request_id"], "post-request")
        self.assertEqual(final["method_evidence"]["run_id"], "post-run")
        self.assertEqual(final["method_source"], "runtime_observed")

    def test_ajax_get_to_post_transition_carries_fixed_action_in_body(self) -> None:
        # A callback guarded by empty($_POST) dies before reading any field, so a
        # GET -> POST discovery probe must not send an empty form body. WordPress
        # routes on $_REQUEST['action']; repeating the same selector keeps routing.
        method_probe = {"name": "", "source": "POST", "location": "form",
                        "method_probe": True, "request_method": "GET"}
        named_probe = {"name": "term", "source": "POST", "location": "form", "request_method": "GET"}
        for case, pending, body, fixed, method, expected in (
            ("method probe", method_probe, {}, ["action"], "GET", {"action": "demo_fetch_items"}),
            ("named probe", named_probe, {}, ["action"], "GET", {"action": "demo_fetch_items", "term": "probe"}),
            ("no overwrite", method_probe, {"action": "other"}, ["action"], "GET", {"action": "other"}),
            ("selector not fixed", method_probe, {}, [], "GET", {}),
            ("seed already POST", method_probe, {}, ["action"], "POST", {}),
        ):
            with self.subTest(case=case):
                raw = self.raw_seed_item()
                raw["seed"].update({
                    "method": method, "resolved_method": method, "method_source": "bootstrap_probe",
                    "method_confidence": "bootstrap_probe", "body": dict(body),
                    "query_params": {"action": "demo_fetch_items"}, "fixed_params": list(fixed),
                })
                original = copy.deepcopy(raw)
                merged, _ = _materialize_ajax_runtime_probes({"suggested_seeds": [raw]}, [pending])
                post = merged["suggested_seeds"][0]
                self.assertEqual(raw, original)
                self.assertEqual(post["seed"]["method"], "POST")
                self.assertEqual(post["seed"]["query_params"], {"action": "demo_fetch_items"})
                self.assertEqual(post["seed"]["body"], expected)
                self.assertNotIn("action", post["probe_request"]["parameters"])
                self.assertEqual(post["seed"]["fuzzable_params"], [])

    def test_ajax_proven_get_method_is_not_switched_by_post_parameter_source(self) -> None:
        raw = self.raw_seed_item()
        raw["seed"].update({"method": "GET", "resolved_method": "GET", "method_source": "runtime_observed"})
        merged, probes = _materialize_ajax_runtime_probes(
            {"suggested_seeds": [raw]}, [{"name": "body_key", "source": "POST", "location": "form"}],
        )
        self.assertEqual(probes, [])
        self.assertEqual(merged["suggested_seeds"], [])

    def test_ajax_runtime_get_that_failed_its_guard_still_gets_a_post_method_probe(self) -> None:
        # SiteOrigin manage: the child's GET ran the callback (runtime_observed) but died 400 at
        # empty($_POST['widget']). A 4xx GET proves nothing, and only a POST can carry the field.
        raw = self.raw_seed_item()
        raw["seed"].update({
            "method": "GET", "resolved_method": "GET", "method_source": "runtime_observed",
            "body": {}, "query_params": {"action": "demo_fetch_items", "_wpnonce": "FUZZ"},
            "fixed_params": ["action"],
        })
        method_probe = {"name": "", "source": "POST", "location": "form", "method_probe": True}
        merged, probes = _materialize_ajax_runtime_probes(
            {"suggested_seeds": [raw]}, [method_probe], method_unverified=True,
        )
        self.assertEqual([probe.get("method_probe") for probe in probes], [True])
        post = merged["suggested_seeds"][0]["seed"]
        self.assertEqual(post["method"], "POST")
        self.assertEqual(post["method_transition"], {"from": "GET", "to": "POST"})
        self.assertEqual(post["query_params"]["_wpnonce"], "FUZZ")
        self.assertEqual(post["body"], {"action": "demo_fetch_items"})

    def test_ajax_empty_get_bootstrap_has_one_post_method_probe(self) -> None:
        raw = self.raw_seed_item()
        raw["seed"].update({
            "method": "GET", "resolved_method": "GET", "method_source": "bootstrap_probe",
            "method_confidence": "bootstrap_probe", "body": {},
            "query_params": {"action": "demo_fetch_items"}, "fixed_params": ["action"],
        })
        registry = {"schema_version": 1, "callback_map": {raw["callback_id"]: "Demo::fetch"}}
        with tempfile.TemporaryDirectory() as tmp:
            request_dir, zend_dir = Path(tmp) / "request", Path(tmp) / "zend"
            request_dir.mkdir()
            zend_dir.mkdir()
            def replay(item, method, parameters, events=None):
                request = self.pass1_artifact_for_raw(item)
                request["http_method"] = method
                request["request_params"] = {
                    "query_params": item["seed"]["query_params"], "body_params": item["seed"]["body"],
                }
                zend = self.zend_artifact_for_raw(item)
                zend["request_method"] = method
                zend["callback_summaries"][0]["unique_parameters"] = parameters
                if events is not None:
                    zend["events"] = events
                name = f"{request['request_id']}.json"
                (request_dir / name).write_text(json.dumps(request), encoding="utf-8")
                (zend_dir / name).write_text(json.dumps(zend), encoding="utf-8")
                return converge_iteration(
                    raw_report={"suggested_seeds": [item]},
                    pass_run_summary={"runs": [{
                        "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                        "seed_variant_id": item["seed"].get("seed_variant_id", ""),
                        "callback_reached": True, "matched_artifact": name,
                    }]}, pass_artifacts_dir=request_dir, zend_events_dir=zend_dir,
                    registry=registry, plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                    known_state={"known_parameters": []},
                )
            first = replay(raw, "GET", [])
            self.assertEqual(first["status"], "CONTINUE")
            self.assertEqual(len(first["pending_probes"]), 1)
            self.assertTrue(first["pending_probes"][0]["method_probe"])
            post = first["merged_suggested_seeds"]["suggested_seeds"][0]
            self.assertEqual(post["seed"]["method"], "POST")
            # empty($_POST) guards die before any field read, so the transition
            # carries the fixed selector; the probe still runs only once.
            self.assertEqual(post["seed"]["body"], {"action": "demo_fetch_items"})
            self.assertEqual(post["seed"]["method_transition"], {"from": "GET", "to": "POST"})
            second = replay(post, "POST", [])
            self.assertEqual(second["pending_probes"], [])
            # Once $_POST is non-empty the callback reads its real fields; those are
            # admitted while the body selector stays fixed, never a fuzz parameter.
            subaction = {"source": "POST", "path": ["subaction"], "helper_depth": 0,
                         "observed_count": 1, "access_forms": ["empty"]}
            events = [{"source": "POST", "path": ["subaction"], "operation": "empty",
                       "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0}}]
            admitted = replay(post, "POST", [subaction], events)
            admitted_names = (
                [row["name"] for row in admitted["pending_probes"]]
                + [row["name"] for row in admitted["observed_parameters"]]
            )
            self.assertIn("subaction", admitted_names)
            self.assertNotIn("action", [row["name"] for row in admitted["observed_parameters"]])
            self.assertTrue(admitted["merged_suggested_seeds"]["suggested_seeds"])
            for next_item in admitted["merged_suggested_seeds"]["suggested_seeds"]:
                self.assertEqual(next_item["seed"]["body"].get("action"), "demo_fetch_items")
                self.assertNotIn("action", next_item["seed"].get("fuzzable_params", []))
            # A fixed route selector can still guard access to the next POST input.
            for source, callback, attributed, needs_action in (
                ("POST", "Demo::fetch", True, True),
                ("GET", "Demo::fetch", True, False),
                ("POST", "Other::fetch", True, False),
                ("POST", "Demo::fetch", False, False),
            ):
                with self.subTest(source=source, callback=callback, attributed=attributed):
                    guard = {"source": source, "path": ["action"], "helper_depth": 0,
                             "observed_count": 1, "access_forms": ["isset"]}
                    events = [{"source": source, "path": ["action"], "operation": "isset",
                               "callback_context": {"attributed": attributed, "root_callback": callback, "depth": 0}}]
                    result = replay(raw, "GET", [guard], events)
                    action_probe = result["merged_suggested_seeds"]["suggested_seeds"][0]
                    # Every row here is a GET -> POST transition, which now always
                    # carries the fixed selector, with or without a POST action read.
                    self.assertEqual(action_probe["seed"]["method_transition"], {"from": "GET", "to": "POST"})
                    self.assertEqual(action_probe["seed"]["body"], {"action": "demo_fetch_items"})
                    self.assertEqual(raw["seed"]["body"], {})
                    if needs_action:
                        next_guard = {"source": "POST", "path": ["cn_param"], "helper_depth": 0,
                                      "observed_count": 1, "access_forms": ["isset"]}
                        result = replay(action_probe, "POST", [guard, next_guard])
                        # The POST trace itself proves the absent guard; no per-field probe.
                        self.assertEqual(result["pending_probes"], [])
                        self.assertEqual([row["name"] for row in result["new_parameters"]], ["cn_param"])
                        self.assertNotIn("action", [row["name"] for row in result["observed_parameters"]])
            known = copy.deepcopy(raw)
            known["seed"]["method_source"] = "runtime_observed"
            self.assertEqual(replay(known, "GET", [])["pending_probes"], [])

    def _batch_trace(self, *, request_method: str = "POST", zend_updates: dict | None = None) -> tuple[dict, dict, dict]:
        raw = self.raw_seed_item()
        raw["seed"].update({
            "method": request_method, "resolved_method": request_method,
            "body": {"cn_network": "1"} if request_method == "POST" else {},
            "query_params": {"action": "demo_fetch_items"},
            "fixed_params": ["action"],
        })
        request = self.pass1_artifact_for_raw(raw)
        request["request_params"] = {
            "query_params": raw["seed"]["query_params"], "body_params": raw["seed"]["body"],
        }
        rows = [
            ("POST", "nonce", 0, "read", "Demo::fetch", True),
            ("POST", "notice_action", 0, "empty", "Demo::fetch", True),
            ("POST", "cn_network", 0, "isset", "Demo::fetch", True),
            ("POST", "cn_network", 0, "read", "Demo::fetch", True),
            ("GET", "cn_network", 0, "isset", "Demo::fetch", True),
            ("POST", "save_cookie_notice_options", 3, "isset", "Demo::fetch", True),
            ("POST", "reset_cookie_notice_options", 3, "isset", "Demo::fetch", True),
            ("POST", "other_callback_field", 0, "isset", "Other::callback", True),
            ("POST", "unattributed_field", 2, "isset", "Demo::fetch", False),
        ]
        zend = self.zend_artifact_for_raw(raw)
        zend["request_method"] = request_method
        zend["callback_summaries"][0]["unique_parameters"] = [
            {"source": source, "path": [name], "helper_depth": depth, "observed_count": 1, "access_forms": [operation]}
            for source, name, depth, operation, _callback, _attributed in rows
        ]
        zend["events"] = [
            {"source": source, "path": [name], "operation": operation,
             "callback_context": {"attributed": attributed, "root_callback": callback, "depth": depth}}
            for source, name, depth, operation, callback, attributed in rows
        ]
        zend.update(zend_updates or {})
        return raw, request, zend

    def _override_nonce_trace(self, status: int, nonce_file: str) -> tuple[dict, dict, dict]:
        # Cookie Notice cn_api_request: the 99-wordpress.php override of check_ajax_referer reads
        # `nonce`, `_ajax_nonce` and `_wpnonce` (isset, helper depth 2); none was sent.
        raw, request, zend = self._batch_trace()
        request["response"] = {"status_code": status}
        for name in ("nonce", "_ajax_nonce", "_wpnonce"):
            zend["callback_summaries"][0]["unique_parameters"].append(
                {"source": "REQUEST", "path": [name], "helper_depth": 2, "observed_count": 1, "access_forms": ["isset"]})
            zend["events"].append({
                "source": "REQUEST", "path": [name], "operation": "isset", "file": nonce_file, "line": 20,
                "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 2}})
        return raw, request, zend

    @staticmethod
    def _names(result: dict) -> set[str]:
        rows = result["new_parameters"] + result["pending_probes"]
        return {str(row.get("name") or row.get("parameter", {}).get("name")) for row in rows}

    def test_override_ajax_nonce_and_wpnonce_reads_are_dropped_on_2xx(self) -> None:
        # The override passes every nonce, so these two fields only cost a probe, a handoff and two
        # fixed config rows. `nonce` is out of scope of this change and stays.
        raw, request, zend = self._override_nonce_trace(200, "/var/www/fuzzer/overrides.d/99-wordpress.php")
        for unsent in (False, True):
            names = self._names(self._converge_trace(raw, request, zend, probe_unsent_guards=unsent))
            self.assertNotIn("_ajax_nonce", names)
            self.assertNotIn("_wpnonce", names)
            self.assertIn("nonce", names)

    def test_override_nonce_reads_stay_on_redirect(self) -> None:
        # A 3xx handler needs the field sent: the redirect gate matches the override's nonce_field read.
        raw, request, zend = self._override_nonce_trace(302, "/var/www/fuzzer/overrides.d/99-wordpress.php")
        names = self._names(self._converge_trace(raw, request, zend))
        self.assertTrue({"_ajax_nonce", "_wpnonce"} <= names)

    def test_plugin_read_of_wpnonce_stays_on_2xx(self) -> None:
        raw, request, zend = self._override_nonce_trace(200, "/var/www/html/wp-content/plugins/demo/demo.php")
        names = self._names(self._converge_trace(raw, request, zend))
        self.assertTrue({"_ajax_nonce", "_wpnonce"} <= names)

    def test_admin_post_nonce_known_from_a_redirect_is_not_missing_on_2xx(self) -> None:
        # Outside AJAX a known field the trace lacks means another branch (REPLAY_FAILED). The handler read
        # the nonce both times, so the 2xx reply must not look like a different branch.
        known: list = []
        for status in (302, 200):
            raw, request, zend = self._override_nonce_trace(status, "/var/www/fuzzer/overrides.d/99-wordpress.php")
            raw["hook_name"] = "admin_post_demo"
            for item in (raw, raw["seed"]):
                item.pop("entrypoint_type", None)
            request.pop("canonical_identity_id", None)
            sent = {row["path"][0]: "1" for row in zend["callback_summaries"][0]["unique_parameters"]}
            request["request_params"]["body_params"] = sent
            result = self._converge_trace(raw, request, zend, known=known)
            known = result["known_parameters"]
            self.assertIn("_wpnonce", {row["name"] for row in known})
        self.assertEqual(result["missing_parameters"], [])
        self.assertNotEqual(result["status"], "REPLAY_FAILED")

    def _coalesce_trace(self, *files: str, sent: bool = False) -> tuple[dict, dict, dict]:
        # $_POST['plan'] ?? '' inside the callback: Zend reports null_coalesce, never read.
        raw, request, zend = self._batch_trace()
        if sent:
            request["request_params"]["body_params"] = {**request["request_params"]["body_params"], "plan": "fuzz"}
        zend["callback_summaries"][0]["unique_parameters"].append(
            {"source": "POST", "path": ["plan"], "helper_depth": 0, "observed_count": 1,
             "access_forms": ["null_coalesce"]})
        zend["events"] += [
            {"source": "POST", "path": ["plan"], "operation": "null_coalesce", "file": file, "line": 7,
             "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0}} for file in files]
        return raw, request, zend

    def test_null_coalesce_read_is_a_parameter(self) -> None:
        # LearnPress reads 55 fields only this way: without it Zend saw them and no config ever sent them.
        plugin = "/var/www/html/wp-content/plugins/demo/demo.php"
        for sent in (False, True):
            with self.subTest(sent=sent):
                result = self._converge_trace(*self._coalesce_trace(plugin, sent=sent))
                [row] = [row for row in result["new_parameters"] if row["name"] == "plan"]
                self.assertTrue(row["fuzzable"])
                self.assertEqual(row["access_forms"], ["null_coalesce"])
                self.assertNotIn("unsupported_access_operation", result["runtime_candidate_reasons"])

    def test_unsent_null_coalesce_is_probed_like_isset(self) -> None:
        # Like isset(), ?? on an absent key proves the access but not what a value would open.
        plugin = "/var/www/html/wp-content/plugins/demo/demo.php"
        for sent, expected in ((False, {"plan"}), (True, set())):
            with self.subTest(sent=sent):
                result = self._converge_trace(*self._coalesce_trace(plugin, sent=sent), probe_unsent_guards=True)
                probed = {row["name"] for row in result["observed_parameters"]
                          if row.get("candidate_reason") == "unsent_guard"}
                self.assertEqual(probed & {"plan"}, expected)

    def test_null_coalesce_in_the_harness_is_not_a_parameter(self) -> None:
        # Cookie Law Info 2026-12-09: a stale mark made uopz_hook_wp.php's own $info['line'] ?? 0 look like $_GET['line'].
        harness = "/var/www/fuzzer/hook_coverage/uopz_hook_wp.php"
        plugin = "/var/www/html/wp-content/plugins/demo/demo.php"
        for files, expected in (((harness,), False), ((harness, plugin), True)):
            with self.subTest(files=files):
                result = self._converge_trace(*self._coalesce_trace(*files))
                self.assertEqual("plan" in {row["name"] for row in result["observed_parameters"]}, expected)

    def _converge_trace(self, raw: dict, request: dict, zend: dict, known: list | None = None,
                        **options) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            request_dir, zend_dir = Path(tmp) / "request", Path(tmp) / "zend"
            request_dir.mkdir()
            zend_dir.mkdir()
            name = f"{request['request_id']}.json"
            (request_dir / name).write_text(json.dumps(request), encoding="utf-8")
            (zend_dir / name).write_text(json.dumps(zend), encoding="utf-8")
            return converge_iteration(
                raw_report={"suggested_seeds": [raw]},
                pass_run_summary={"runs": [{
                    "hook_name": raw["hook_name"], "callback_id": raw["callback_id"],
                    "seed_variant_id": raw["seed"].get("seed_variant_id", ""),
                    "callback_reached": True, "matched_artifact": name,
                }]}, pass_artifacts_dir=request_dir, zend_events_dir=zend_dir,
                registry={"schema_version": 1, "callback_map": {raw["callback_id"]: "Demo::fetch"}},
                plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                known_state={"known_parameters": known or []}, **options,
            )

    def test_ajax_trace_adds_every_attributed_read_isset_and_empty_in_one_convergence(self) -> None:
        # One trace is one update: guards on absent keys are fuzz targets too,
        # so a callback with N inputs must not need N probes and N versions.
        raw, request, zend = self._batch_trace()
        result = self._converge_trace(raw, request, zend)

        expected = {
            ("POST", "nonce"), ("POST", "notice_action"), ("POST", "cn_network"), ("GET", "cn_network"),
            ("POST", "save_cookie_notice_options"), ("POST", "reset_cookie_notice_options"),
        }
        self.assertEqual({(row["source"], row["name"]) for row in result["new_parameters"]}, expected)
        self.assertEqual({(row["source"], row["name"]) for row in result["known_parameters"]}, expected)
        self.assertTrue(all(row["fuzzable"] for row in result["new_parameters"]))
        self.assertEqual(result["pending_probes"], [])
        self.assertEqual(result["status"], "CONTINUE")
        self.assertEqual(len(result["merged_suggested_seeds"]["suggested_seeds"]), 1)

        final = materialize_convergence_seeds(
            {"suggested_seeds": [raw]}, plugin_slug="demo-plugin",
            candidate_key=result["candidate_key"], known_parameters=result["known_parameters"],
        )["suggested_seeds"]
        self.assertEqual(len(final), 1)
        seed = final[0]["seed"]
        self.assertEqual(seed["query_params"], {"action": "demo_fetch_items", "cn_network": "FUZZ"})
        self.assertIn("action", seed["fixed_params"])
        self.assertEqual(
            {name for name, value in seed["body"].items() if value == "FUZZ"},
            {"nonce", "notice_action", "cn_network", "save_cookie_notice_options", "reset_cookie_notice_options"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            summary = export_seed_configs(
                {"suggested_seeds": final}, output_config_dir=Path(tmp) / "configs",
                summary_path=Path(tmp) / "summary.json",
            )
            config = json.loads(Path(summary["generated"][0]["config_path"]).read_text(encoding="utf-8"))
        self.assertIn("nonce", config["body_params"]["fixed"])
        self.assertIn("action", config["query_params"]["fixed"])
        self.assertEqual(config["query_params"]["fuzz"], ["cn_network"])
        self.assertEqual(set(config["body_params"]["fuzz"]), {
            "notice_action", "cn_network", "save_cookie_notice_options", "reset_cookie_notice_options",
        })

    def test_ajax_absent_key_guard_still_requires_exact_correlation(self) -> None:
        # Accepting absent keys widens what counts as input, so every provenance
        # check must still reject evidence from another request, run or method.
        for label, raw_update, zend_update in (
            ("request_id", {}, {"request_id": "other-request"}),
            ("run_id", {}, {"run_id": "other-run"}),
            ("method", {}, {"request_method": "GET"}),
            ("plugin", {"target_plugin": "other-plugin"}, {}),
        ):
            with self.subTest(label=label):
                raw, request, zend = self._batch_trace(zend_updates=zend_update)
                request.update(raw_update)
                candidate = candidate_from_seed_item(raw, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
                registry = {"schema_version": 1, "callback_map": {raw["callback_id"]: "Demo::fetch"}}
                self.assertEqual(normalize_runtime_evidence(candidate, request, zend, registry), [])

    def test_ajax_json_request_never_admits_absent_post_field(self) -> None:
        # PHP leaves $_POST empty for a JSON body, so a config built from this
        # trace would send the field where isset($_POST[...]) can never see it.
        raw, request, zend = self._batch_trace()
        request.pop("content_type")
        request["request_params"]["headers"] = {"Content-Type": "application/json"}
        request["request_params"]["body_params"] = {}

        result = self._converge_trace(raw, request, zend)

        self.assertEqual({(row["source"], row["name"]) for row in result["new_parameters"]}, {("GET", "cn_network")})
        rejected = {row["name"]: row for row in result["observed_parameters"] if row["source"] == "POST"}
        self.assertTrue(rejected)
        self.assertTrue(all(row["fuzzable"] is False for row in rejected.values()))
        self.assertEqual({row["candidate_reason"] for row in rejected.values()}, {"form_transport_required"})
        self.assertEqual(result["pending_probes"], [])

    def test_ajax_get_trace_with_post_guards_needs_one_method_probe_not_one_per_field(self) -> None:
        raw, request, zend = self._batch_trace(request_method="GET")
        raw["seed"].update({"method_source": "bootstrap_probe", "method_confidence": "bootstrap_probe"})
        request = self.pass1_artifact_for_raw(raw)
        request["request_params"] = {"query_params": raw["seed"]["query_params"], "body_params": {}}

        result = self._converge_trace(raw, request, zend)

        self.assertEqual({(row["source"], row["name"]) for row in result["new_parameters"]}, {("GET", "cn_network")})
        self.assertEqual(len(result["pending_probes"]), 1)
        self.assertTrue(result["pending_probes"][0]["method_probe"])
        self.assertEqual(result["pending_probes"][0]["probe_method"], "POST")
        post = result["merged_suggested_seeds"]["suggested_seeds"]
        self.assertEqual(len(post), 1)
        self.assertEqual(post[0]["seed"]["method"], "POST")
        self.assertEqual(post[0]["seed"]["method_transition"], {"from": "GET", "to": "POST"})

    def test_ajax_trace_touching_subset_keeps_accumulated_parameters(self) -> None:
        raw, request, zend = self._batch_trace()
        first = self._converge_trace(raw, request, zend)
        zend["callback_summaries"][0]["unique_parameters"] = [
            row for row in zend["callback_summaries"][0]["unique_parameters"] if row["path"] == ["notice_action"]
        ] + [{"source": "POST", "path": ["param"], "helper_depth": 0, "observed_count": 1, "access_forms": ["read"]}]
        zend["events"].append({"source": "POST", "path": ["param"], "operation": "read",
                               "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0}})

        second = self._converge_trace(raw, request, zend, first["known_parameters"])

        self.assertEqual([row["name"] for row in second["new_parameters"]], ["param"])
        self.assertEqual(
            {(row["source"], row["name"]) for row in second["known_parameters"]},
            {(row["source"], row["name"]) for row in first["known_parameters"]} | {("POST", "param")},
        )
        self.assertEqual(second["status"], "CONTINUE")
        self.assertEqual(second["missing_parameters"], [])
        self.assertIn("save_cookie_notice_options", {row["name"] for row in second["unobserved_known_parameters"]})
        repeat = self._converge_trace(raw, request, zend, second["known_parameters"])
        self.assertEqual(repeat["new_parameters"], [])
        self.assertEqual(repeat["status"], "CONVERGED")

    def test_fresh_docker_fixture_records_direct_nested_and_local_reads(self) -> None:
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("Docker is not available")
        image_name = "hookphuzz-zend"
        image = subprocess.run(
            [docker, "image", "inspect", image_name, "--format", "{{.Id}}"],
            capture_output=True, text=True, timeout=30,
        )
        if image.returncode != 0:
            self.skipTest(f"{image_name} image is not built")

        fixture = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-direct-argument-fixture.php"
        registry = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-direct-argument-registry.json"
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            volume_result = subprocess.run(
                [docker, "volume", "create", "hookphuzz-direct-argument-test"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(volume_result.returncode, 0, volume_result.stderr)
            volume = volume_result.stdout.strip()
            command = [
                docker, "run", "--rm", "--entrypoint", "php",
                "-e", "HTTP_X_FUZZER_COVID=direct-argument-run",
                "-e", "HTTP_X_HOOKPHUZZ_RUN_ID=direct-argument-run",
                "-e", "REQUEST_METHOD=POST",
                "-e", "REQUEST_URI=/direct-argument",
                "-e", "TARGET_APP_PATH=/tmp",
                "-e", "FUZZER_HOOK_OUTPUT_DIR=/shared/hook-coverage",
                "-v", f"{fixture.as_posix()}:/tmp/hookphuzz-direct-argument-fixture.php:ro",
                "-v", f"{registry.as_posix()}:/tmp/hookphuzz-direct-argument-registry.json:ro",
                "-v", f"{volume}:/shared",
                image_name,
                "-d", "auto_prepend_file=/var/www/fuzzer/hook_coverage/uopz_hook_wp.php",
                "-d", "hookphuzz_opcode.target_callbacks_file=/tmp/hookphuzz-direct-argument-registry.json",
                "/tmp/hookphuzz-direct-argument-fixture.php",
            ]
            try:
                run = subprocess.run(command, capture_output=True, text=True, timeout=120)
                self.assertEqual(run.returncode, 0, run.stderr)
                artifact_result = subprocess.run(
                    [docker, "run", "--rm", "--entrypoint", "cat", "-v", f"{volume}:/shared",
                     image_name, "/shared/opcode-events/direct-argument-run.json"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(artifact_result.returncode, 0, artifact_result.stderr)
                artifact = json.loads(artifact_result.stdout)
            finally:
                subprocess.run([docker, "volume", "rm", volume], capture_output=True, text=True, timeout=30)

        summary = next(
            row for row in artifact.get("callback_summaries", [])
            if row.get("callback") == "hookphuzz_direct_argument_fixture"
        )
        parameters = {
            (row.get("source"), tuple(row.get("path", [])), tuple(row.get("access_forms", [])))
            for row in summary.get("unique_parameters", [])
        }
        self.assertTrue(any(source == "POST" and path == ("direct",) and "read" in forms for source, path, forms in parameters))
        self.assertTrue(any(source == "POST" and path == ("data",) and "read" in forms for source, path, forms in parameters))
        self.assertTrue(any(source == "POST" and path == ("helper",) and "read" in forms for source, path, forms in parameters))
        self.assertTrue(any(source == "POST" and path == ("nested", "leaf") and "read" in forms for source, path, forms in parameters))
        self.assertTrue(any(source == "POST" and path == ("local",) and "read" in forms for source, path, forms in parameters))
        self.assertTrue(any(path == ("guard",) and "isset" in forms for _, path, forms in parameters))
        self.assertTrue(any(path == ("empty_guard",) and "empty" in forms for _, path, forms in parameters))
        events = artifact.get("events", [])
        self.assertTrue(any(
            row.get("source") == "POST" and row.get("path") == ["data"]
            and row.get("operation") == "read"
            and row.get("callback_context", {}).get("depth") == 0
            for row in events
        ))
        self.assertTrue(any(
            row.get("source") == "POST" and row.get("path") == ["helper"]
            and row.get("operation") == "read"
            and row.get("callback_context", {}).get("depth") == 1
            and row.get("callback_context", {}).get("current_function") == "hookphuzz_direct_argument_helper"
            for row in events
        ))

    def test_canonical_rest_parameter_name_uses_bracket_notation_for_bucket_paths(self) -> None:
        cases = [
            ("GET", ["GET", "search"], "search", "search"),
            ("GET", ["GET", "filters", "name"], "filters", "filters[name]"),
            ("JSON", ["JSON", "user", "profile", "name"], "user", "user[profile][name]"),
            ("URL", ["URL", "id"], "id", "id"),
        ]
        for bucket, path, parameter, expected in cases:
            with self.subTest(bucket=bucket, path=path):
                self.assertEqual(canonical_rest_parameter_name(bucket, path, parameter), expected)

    def test_normalize_runtime_evidence_maps_direct_get_and_post_independently_of_request_method(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate)
        registry = {
            "schema_version": 1,
            "callback_map": {"ajax-public": "Demo::fetch"},
            "registrations": [{"callback": "Demo::fetch", "canonical_callback": "Demo::fetch", "callback_type": "object_method"}],
        }
        zend = {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [
                    {"source": "GET", "path": ["x"], "helper_depth": 0, "observed_count": 1},
                    {"source": "POST", "path": ["y"], "helper_depth": 0, "observed_count": 2},
                    {"source": "REQUEST", "path": ["ignored"], "helper_depth": 0, "observed_count": 1},
                    {"source": "GET", "path": ["nested", "leaf"], "helper_depth": 0, "observed_count": 1},
                    {"source": "POST", "path": ["helper"], "helper_depth": 1, "observed_count": 1},
                ],
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            evidence,
            [
                {
                    "name": "nested[leaf]", "path": ["nested[leaf]"], "source": "GET", "location": "query",
                    "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
                    "fuzzable": True, "run_id": "legacy-1", "request_id": "pass1-1",
                    "plugin_slug": "demo-plugin", "callback_id": "ajax-public",
                    "canonical_callback": "Demo::fetch", "request_method": "POST",
                },
                {
                    "name": "x", "path": ["x"], "source": "GET", "location": "query",
                    "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
                    "fuzzable": True, "run_id": "legacy-1", "request_id": "pass1-1",
                    "plugin_slug": "demo-plugin", "callback_id": "ajax-public",
                    "canonical_callback": "Demo::fetch", "request_method": "POST",
                },
                {
                    "name": "y", "path": ["y"], "source": "POST", "location": "form",
                    "helper_depth": 0, "observed_count": 2, "evidence_kind": "zend_runtime",
                    "fuzzable": True, "run_id": "legacy-1", "request_id": "pass1-1",
                    "plugin_slug": "demo-plugin", "callback_id": "ajax-public",
                    "canonical_callback": "Demo::fetch", "request_method": "POST",
                },
            ],
        )
        for row in evidence:
            self.assertEqual(row["run_id"], "legacy-1")
            self.assertEqual(row["request_id"], "pass1-1")
            self.assertEqual(row["plugin_slug"], "demo-plugin")
            self.assertEqual(row["callback_id"], "ajax-public")
            self.assertEqual(row["canonical_callback"], "Demo::fetch")
            self.assertEqual(row["request_method"], "POST")

    def test_helper_isset_on_absent_ajax_key_is_fuzzable(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {},
                "body_params": {"action": "demo_fetch_items"},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            },
        )
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "POST", "path": ["filter_tag"],
                    "access_forms": ["isset"], "helper_depth": 5, "observed_count": 1,
                }],
            }],
            "events": [{
                "source": "POST", "path": ["filter_tag"], "operation": "isset",
                "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 5,
                },
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["name"], "filter_tag")
        self.assertEqual(evidence[0]["helper_depth"], 5)
        self.assertTrue(evidence[0]["fuzzable"])
        self.assertNotIn("candidate_status", evidence[0])
        self.assertEqual(evidence[0]["access_forms"], ["isset"])

    def test_isset_with_correlated_request_key_is_admitted_for_fuzzing(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {},
                "body_params": {"action": "demo_fetch_items", "filter_tag": "probe"},
            },
        )
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "POST", "path": ["filter_tag"],
                    "access_forms": ["isset"], "helper_depth": 5, "observed_count": 1,
                }],
            }],
            "events": [{
                "source": "POST", "path": ["filter_tag"], "operation": "isset",
                "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 5,
                },
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertTrue(evidence[0]["fuzzable"])
        self.assertNotIn("candidate_status", evidence[0])

    def test_empty_on_absent_ajax_key_is_fuzzable(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {},
                "body_params": {"action": "demo_fetch_items"},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            },
        )
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "POST", "path": ["user"],
                    "access_forms": ["empty"], "helper_depth": 0, "observed_count": 1,
                }],
            }],
            "events": [{
                "source": "POST", "path": ["user"], "operation": "empty",
                "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 0,
                },
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["name"], "user")
        self.assertTrue(evidence[0]["fuzzable"])
        self.assertNotIn("candidate_status", evidence[0])
        self.assertEqual(evidence[0]["access_forms"], ["empty"])

    def nested_guard_zend(self, parameters: list[dict]) -> dict:
        return {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{"callback": "Demo::fetch", "unique_parameters": [
                {"source": "POST", "path": row["path"], "access_forms": [row["operation"]],
                 "helper_depth": 0, "observed_count": 1}
                for row in parameters
            ]}],
            "events": [
                {"source": "POST", "path": row["path"], "operation": row["operation"],
                 "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0}}
                for row in parameters
            ],
        }

    def test_nested_ajax_guard_becomes_bracket_parameter_php_rebuilds(self) -> None:
        # WPForms `wpforms_submit` guards on empty($_POST['wpforms']['id']). The probe can
        # only reach it by sending the form key `wpforms[id]`, which PHP rebuilds into the
        # nested array; the parent's container read (silent_read) is not an input by itself.
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate, request_params={
            "query_params": {},
            "body_params": {"action": "demo_fetch_items"},
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        })
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = self.nested_guard_zend([
            {"path": ["wpforms"], "operation": "silent_read"},
            {"path": ["wpforms", "id"], "operation": "empty"},
            {"path": ["items", 0], "operation": "isset"},
        ])

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            [(row["name"], row["path"], row["location"], row["fuzzable"], row.get("access_forms")) for row in evidence],
            [
                ("items[0]", ["items[0]"], "form", True, ["isset"]),
                ("wpforms[id]", ["wpforms[id]"], "form", True, ["empty"]),
            ],
        )

    def test_nested_path_that_cannot_be_sent_as_one_form_key_is_rejected(self) -> None:
        # A segment with brackets would make PHP rebuild a different path; ``0`` as the
        # top-level key and empty segments have no faithful form encoding either.
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate, request_params={
            "query_params": {},
            "body_params": {"action": "demo_fetch_items"},
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        })
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        for path in (["a", "b]"], ["a[", "b"], ["a", ""], [0, "b"], ["a", True], ["a", None]):
            with self.subTest(path=path):
                zend = self.nested_guard_zend([{"path": path, "operation": "isset"}])
                self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

    def test_normalized_nested_row_is_accepted_again_by_probe_admission(self) -> None:
        # Probe admission re-checks the normalized row (path ["wpforms[id]"]) against the same
        # trace, whose events still carry ["wpforms", "id"]. Run 2026-12-07 rejected the WPForms
        # POST probe with PROBE_PROVENANCE_INCOMPLETE because this re-check refused the row.
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate, request_params={
            "query_params": {},
            "body_params": {"action": "demo_fetch_items"},
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        })
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        for operation in ("isset", "read"):
            with self.subTest(operation=operation):
                zend = self.nested_guard_zend([{"path": ["wpforms", "id"], "operation": operation}])
                [row] = normalize_runtime_evidence(candidate, uopz, zend, registry)
                forms = row.get("access_forms")
                self.assertTrue(runtime_parameter_is_accepted(
                    row, uopz, zend, canonical_callback="Demo::fetch", request_method="POST",
                    operations=set(forms) if forms else None, accept_absent_key=True,
                ))

    def test_runtime_candidate_diagnostics_accepts_empty_as_supported_guard(self) -> None:
        count, reasons = _runtime_candidate_diagnostics(
            {
                "callback_summaries": [{
                    "callback": "Demo::fetch",
                    "unique_parameters": [{
                        "source": "POST", "path": ["user"],
                        "access_forms": ["empty"], "observed_count": 1,
                    }],
                }],
            },
            "Demo::fetch",
            fixed_parameters={},
        )

        self.assertEqual(count, 1)
        self.assertEqual(reasons, {})

    def test_helper_read_with_key_in_exact_request_bucket_is_accepted(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {},
                "body_params": {"action": "demo_fetch_items", "filter_tag": "probe"},
            },
        )
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "POST", "path": ["filter_tag"],
                    "access_forms": ["read"], "helper_depth": 5, "observed_count": 1,
                }],
            }],
            "events": [{
                "source": "POST", "path": ["filter_tag"], "operation": "read",
                "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 5,
                },
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertTrue(evidence[0]["fuzzable"])
        self.assertEqual(evidence[0]["helper_depth"], 5)

    def test_helper_candidate_requires_attributed_raw_event_and_exact_correlation(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate, request_params={"body_params": {"action": "demo_fetch_items"}})
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "POST", "path": ["filter_tag"],
                    "access_forms": ["isset"], "helper_depth": 5, "observed_count": 1,
                }],
            }],
            "events": [{
                "source": "POST", "path": ["filter_tag"], "operation": "isset",
                "callback_context": {
                    "attributed": False, "root_callback": "Other::callback", "depth": 5,
                },
            }],
        }

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])
        mismatched = dict(uopz)
        mismatched["legacy_run_id"] = "other-run"
        self.assertEqual(normalize_runtime_evidence(candidate, mismatched, zend, registry), [])

    def test_helper_candidate_with_same_name_in_get_and_post_keeps_two_locations(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(candidate, request_params={
            "body_params": {"action": "demo_fetch_items"}, "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        })
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        params = [
            {"source": "GET", "path": ["filter_tag"], "access_forms": ["isset"], "helper_depth": 5, "observed_count": 1},
            {"source": "POST", "path": ["filter_tag"], "access_forms": ["isset"], "helper_depth": 5, "observed_count": 1},
        ]
        events = [
            {"source": source, "path": ["filter_tag"], "operation": "isset",
             "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 5}}
            for source in ("GET", "POST")
        ]
        zend = {
            "run_id": "legacy-1", "request_id": "pass1-1", "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{"callback": "Demo::fetch", "unique_parameters": params}],
            "events": events,
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual({(row["source"], row["name"]) for row in evidence}, {("GET", "filter_tag"), ("POST", "filter_tag")})
        self.assertTrue(all(row["fuzzable"] for row in evidence))
        self.assertEqual({row["location"] for row in evidence}, {"query", "form"})

    def test_convergence_admits_helper_guard_without_per_field_ajax_probe(self) -> None:
        raw = {
            "plugin_slug": "demo-plugin",
            "hook_name": "wp_ajax_nopriv_demo_fetch_items",
            "callback_id": "ajax-public",
            "callback_repr": "Demo::fetch",
            "entrypoint_type": "ajax",
            "seed": {
                "method": "POST", "resolved_method": "POST", "path": "/wp-admin/admin-ajax.php",
                "body": {"action": "demo_fetch_items"}, "query_params": {}, "headers": {},
                "fixed_params": ["action"], "fuzzable_params": [], "auth_mode": "nopriv",
            },
        }
        candidate = candidate_from_seed_item(raw, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
        request = {
            "legacy_run_id": "legacy-1", "request_id": "request-1", "target_plugin": "demo-plugin",
            "canonical_identity_id": canonical_identity_id(candidate), "callback_id": "ajax-public",
            "http_method": "POST", "auth_variant": "unauthenticated",
            "hook_coverage": {"executed_callbacks": {"ajax-public": {"callback_id": "ajax-public"}}},
            "request_params": {"query_params": {}, "body_params": {"action": "demo_fetch_items"}, "headers": {"Content-Type": "application/x-www-form-urlencoded"}},
        }
        zend = {
            "run_id": "legacy-1", "request_id": "request-1", "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{"callback": "Demo::fetch", "unique_parameters": [{
                "source": "POST", "path": ["filter_tag"], "access_forms": ["isset"],
                "helper_depth": 5, "observed_count": 1,
            }]}],
            "events": [{
                "source": "POST", "path": ["filter_tag"], "operation": "isset",
                "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 5},
            }],
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            request_dir, zend_dir = root / "request", root / "zend"
            request_dir.mkdir()
            zend_dir.mkdir()
            (request_dir / "request-1.json").write_text(json.dumps(request), encoding="utf-8")
            (zend_dir / "request-1.json").write_text(json.dumps(zend), encoding="utf-8")
            result = converge_iteration(
                raw_report={"suggested_seeds": [raw]},
                pass_run_summary={"runs": [{
                    "hook_name": raw["hook_name"], "callback_id": "ajax-public", "seed_variant_id": "",
                    "callback_reached": True, "matched_artifact": "request-1.json",
                }]},
                pass_artifacts_dir=request_dir, zend_events_dir=zend_dir,
                registry={"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}},
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
            )
            request["request_params"]["body_params"]["filter_tag"] = "probe"
            zend["callback_summaries"][0]["unique_parameters"][0]["access_forms"] = ["read"]
            zend["events"][0]["operation"] = "read"
            (request_dir / "request-1.json").write_text(json.dumps(request), encoding="utf-8")
            (zend_dir / "request-1.json").write_text(json.dumps(zend), encoding="utf-8")
            accepted_result = converge_iteration(
                raw_report={"suggested_seeds": [raw]},
                pass_run_summary={"runs": [{
                    "hook_name": raw["hook_name"], "callback_id": "ajax-public", "seed_variant_id": "",
                    "callback_reached": True, "matched_artifact": "request-1.json",
                }]},
                pass_artifacts_dir=request_dir, zend_events_dir=zend_dir,
                registry={"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}},
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
            )

        self.assertEqual(result["status"], "CONTINUE")
        self.assertEqual(result["pending_probes"], [])
        self.assertEqual(result["new_parameters"][0]["name"], "filter_tag")
        self.assertEqual(result["new_parameters"][0]["helper_depth"], 5)
        self.assertTrue(result["new_parameters"][0]["fuzzable"])
        replay_seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
        self.assertNotIn("probe_variant", replay_seed)
        self.assertIn("action", replay_seed["fixed_params"])
        self.assertEqual(accepted_result["status"], "CONTINUE")
        self.assertEqual(accepted_result["new_parameters"][0]["helper_depth"], 5)
        self.assertTrue(accepted_result["new_parameters"][0]["fuzzable"])

    def test_convergence_admits_isset_candidate_when_request_key_is_present(self) -> None:
        item = self.raw_seed_item()
        item["seed"]["body"]["action"] = "demo_fetch_items"
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        uopz = self.pass1_artifact_for_raw(item)
        uopz["request_params"] = {"body_params": {"action": "demo_fetch_items", "filter_tag": "probe"}}
        zend = self.zend_artifact_for_raw(item, name="filter_tag")
        zend["callback_summaries"][0]["unique_parameters"][0]["access_forms"] = ["isset"]
        zend["callback_summaries"][0]["unique_parameters"][0]["helper_depth"] = 5
        zend["events"] = [{
            "source": "POST", "path": ["filter_tag"], "operation": "isset",
            "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 5},
        }]
        summary = {"runs": [{
            "hook_name": item["hook_name"], "callback_id": item["callback_id"],
            "seed_variant_id": "", "callback_reached": True, "matched_artifact": f"{item['pass1_request_id']}.json",
        }]}
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            request_dir, zend_dir = root / "request", root / "zend"
            request_dir.mkdir()
            zend_dir.mkdir()
            (request_dir / f"{item['pass1_request_id']}.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / f"{item['pass1_request_id']}.json").write_text(json.dumps(zend), encoding="utf-8")
            result = converge_iteration(
                raw_report={"suggested_seeds": [item]}, pass_run_summary=summary,
                pass_artifacts_dir=request_dir, zend_events_dir=zend_dir, registry=registry,
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
            )

        self.assertEqual(result["status"], "CONTINUE", result)
        self.assertEqual(result["new_parameters"][0]["name"], "filter_tag")
        self.assertTrue(result["new_parameters"][0]["fuzzable"])
        self.assertEqual(result.get("pending_probes", []), [])

    def test_convergence_identity_accepts_helper_depth_without_accepting_pending_candidate(self) -> None:
        accepted = {
            "name": "filter_tag", "path": ["filter_tag"], "source": "POST", "location": "form",
            "helper_depth": 5, "observed_count": 1, "evidence_kind": "zend_runtime", "fuzzable": True,
        }
        pending = {**accepted, "fuzzable": False, "candidate_status": "pending_probe"}

        self.assertEqual(canonical_runtime_parameter_identity(accepted), ("POST", ("filter_tag",)))
        self.assertIsNone(canonical_runtime_parameter_identity(pending))

    def test_ajax_probe_keeps_same_name_get_and_post_as_separate_requests(self) -> None:
        report = {"suggested_seeds": [{
            "hook_name": "wp_ajax_nopriv_demo_fetch_items",
            "callback_id": "ajax-public",
            "seed": {
                "method": "POST", "resolved_method": "POST",
                "path": "/wp-admin/admin-ajax.php", "body": {"action": "demo_fetch_items"},
                "query_params": {}, "fixed_params": ["action"], "fuzzable_params": [],
            },
        }]}
        candidates = [
            {"name": "filter_tag", "source": "GET", "location": "query", "helper_depth": 5},
            {"name": "filter_tag", "source": "POST", "location": "form", "helper_depth": 5},
        ]

        merged, probes = _materialize_ajax_runtime_probes(report, candidates)

        self.assertEqual({(probe["source"], probe["name"]) for probe in probes}, {
            ("GET", "filter_tag"), ("POST", "filter_tag"),
        })
        self.assertEqual(len(merged["suggested_seeds"]), 2)
        for item in merged["suggested_seeds"]:
            seed = item["seed"]
            self.assertEqual(seed["body"].get("action"), "demo_fetch_items")
            self.assertIn("action", seed["fixed_params"])
            self.assertEqual(item["probe_request"]["value_origin"], "generated_probe")
        self.assertEqual(
            [item["seed"]["query_params"].get("filter_tag") for item in merged["suggested_seeds"]],
            ["probe", None],
        )
        self.assertEqual(
            [item["seed"]["body"].get("filter_tag") for item in merged["suggested_seeds"]],
            [None, "probe"],
        )

    def test_runtime_cookie_evidence_uses_names_only_membership(self) -> None:
        candidate = self.pass1_candidate()
        request = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {},
                "body_params": {"action": "demo_fetch_items"},
                "cookies": ["fixture_cookie"],
            },
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"ajax-public": "Demo::fetch"},
        }
        zend = {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "COOKIE", "path": ["fixture_cookie"],
                    "helper_depth": 0, "observed_count": 1,
                    "access_forms": ["read"],
                }],
            }],
            "events": [{
                "source": "COOKIE", "path": ["fixture_cookie"], "operation": "read",
                "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 0,
                },
            }],
        }

        evidence = normalize_runtime_evidence(
            candidate, request, zend, registry,
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["source"], "COOKIE")
        self.assertEqual(evidence[0]["location"], "cookie")
        self.assertTrue(evidence[0]["fuzzable"])

        request["request_params"]["cookies"] = []
        pending = normalize_runtime_evidence(
            candidate, request, zend, registry,
        )
        self.assertEqual(pending[0]["candidate_status"], "pending_probe")
        self.assertFalse(pending[0]["fuzzable"])

        guard = json.loads(json.dumps(zend))
        guard["callback_summaries"][0]["unique_parameters"][0]["access_forms"] = ["isset"]
        guard["events"][0]["operation"] = "isset"
        request["request_params"]["cookies"] = ["fixture_cookie"]
        guard_only = normalize_runtime_evidence(
            candidate, request, guard, registry,
        )
        self.assertTrue(guard_only[0]["fuzzable"])
        self.assertNotIn("candidate_reason", guard_only[0])

    def test_wordpress_login_cookies_are_never_runtime_params(self) -> None:
        # WordPress core reads them inside plugin callbacks (seen in ad-inserter's ai_ajax_backend). Probing or
        # fuzzing one replaces the login value, so every later request would run logged out.
        candidate = self.pass1_candidate()
        registry = {"schema_version": 1, "callback_map": {"ajax-public": "Demo::fetch"}}
        names = ["wordpress_logged_in_0a1b", "wordpress_sec_0a1b", "wordpress_test_cookie", "plugin_choice"]
        zend = {
            "schema_version": 3, "run_id": "legacy-1", "request_id": "pass1-1", "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{"callback": "Demo::fetch", "unique_parameters": [
                {"source": "COOKIE", "path": [name], "helper_depth": 0, "observed_count": 1, "access_forms": ["empty"]}
                for name in names]}],
            "events": [
                {"source": "COOKIE", "path": [name], "operation": "empty", "callback_context": {
                    "attributed": True, "root_callback": "Demo::fetch", "depth": 0}} for name in names],
        }
        for sent in (names, []):  # logged in, and a guest whose login cookie would become a probe
            with self.subTest(sent=sent):
                request = self.pass1_artifact(candidate, request_params={
                    "query_params": {}, "body_params": {"action": "demo_fetch_items"}, "cookies": sent})
                rows = normalize_runtime_evidence(candidate, request, zend, registry)
                self.assertEqual([row["name"] for row in rows], ["plugin_choice", "wordpress_test_cookie"])

    def test_ajax_cookie_probe_is_materialized(self) -> None:
        report = {"suggested_seeds": [{
            "hook_name": "wp_ajax_nopriv_demo_fetch_items",
            "callback_id": "ajax-public",
            "seed": {
                "method": "POST", "resolved_method": "POST",
                "path": "/wp-admin/admin-ajax.php",
                "body": {"action": "demo_fetch_items"}, "query_params": {},
                "headers": {}, "cookies": {}, "fixed_params": ["action"],
                "fuzzable_params": [],
            },
        }]}
        candidate = {
            "name": "fixture_cookie", "source": "COOKIE", "location": "cookie",
            "helper_depth": 0, "run_id": "legacy-1", "request_id": "request-1",
        }

        merged, probes = _materialize_ajax_runtime_probes(report, [candidate])
        self.assertEqual(len(probes), 1)
        seed = merged["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["cookies"], {"fixture_cookie": "HOOKPHUZZ_COOKIE_PROBE"})
        self.assertEqual(seed["fixed_params"], ["action", "fixture_cookie"])
        self.assertEqual(merged["suggested_seeds"][0]["probe_request"]["location"], "cookie")

    def test_cookie_runtime_convergence_exports_cookie_fuzz_and_preserves_post_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = self.raw_seed_item()
            item["seed"]["cookies"] = {}
            item["seed"]["body"]["fixture_cookie"] = "body"
            item["pass1_request_id"] = "cookie-request"
            request = self.pass1_artifact_for_raw(item)
            request["request_params"] = {
                "body_params": {"term": "preserve"},
                "cookies": ["fixture_cookie"],
            }
            zend = self.zend_artifact_for_raw(item, source="COOKIE", name="fixture_cookie")
            # The fixture artifact intentionally omits cookie values; membership is name-only.
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "cookie-request.json").write_text(json.dumps(request), encoding="utf-8")
            (zend_dir / "cookie-request.json").write_text(json.dumps(zend), encoding="utf-8")
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                "seed_variant_id": "", "callback_reached": True,
                "matched_artifact": "cookie-request.json",
            }]}
            registry = prepare_callback_registry(self.registry(), "demo-plugin")

            first = converge_iteration(
                raw_report={"suggested_seeds": [item]}, pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=registry, plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
            )
            self.assertEqual(first["new_parameters"][0]["source"], "COOKIE")
            self.assertEqual(first["new_parameters"][0]["location"], "cookie")

            second = converge_iteration(
                raw_report={"suggested_seeds": [item]}, pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=registry, plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                known_state={"known_parameters": first["new_parameters"]},
            )
            seed = second["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertEqual(seed["cookies"], {"fixture_cookie": "FUZZ"})
            self.assertEqual(seed["body"]["fixture_cookie"], "body")
            self.assertEqual(seed["fuzzable_params"], ["fixture_cookie"])
            self.assertEqual(seed["input_params"][0]["source"], "COOKIE")
            self.assertEqual(seed["input_params"][0]["location"], "cookie")

            export_dir = root / "configs"
            export_seed_configs(
                second["merged_suggested_seeds"], output_config_dir=export_dir,
            )
            configs = list(export_dir.glob("*.json"))
            self.assertEqual(len(configs), 1)
            config = json.loads(configs[0].read_text(encoding="utf-8"))
            self.assertIn("fixture_cookie", config["cookies"]["fuzz"])
            self.assertNotIn("fixture_cookie", config.get("body_params", {}).get("fuzz", []))

    def test_admin_post_probe_is_retained_as_correlated_post_runtime_evidence(self) -> None:
        candidate = {
            **self.pass1_candidate(),
            "entrypoint_type": "admin-post",
            "action": "hookphuzz_admin_post_test",
            "callback_id": "admin-post-fixture",
            "auth_mode": "authenticated",
        }
        uopz = self.pass1_artifact(candidate, auth_variant="authenticated")
        uopz["hook_coverage"] = {
            "executed_callbacks": {"admin-post-fixture": {"callback_id": "admin-post-fixture"}}
        }
        registry = {
            "schema_version": 1,
            "callback_map": {"admin-post-fixture": "hookphuzz_admin_post_test"},
        }
        zend = {
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "hookphuzz_admin_post_test",
                "unique_parameters": [
                    {"source": "POST", "path": ["probe"], "helper_depth": 0, "observed_count": 1},
                ],
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["name"], "probe")
        self.assertEqual(evidence[0]["path"], ["probe"])
        self.assertEqual(evidence[0]["source"], "POST")
        self.assertEqual(evidence[0]["location"], "form")
        self.assertTrue(evidence[0]["fuzzable"])

    def test_normalize_runtime_evidence_maps_request_to_post_form(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            request_params={
                "body_params": {},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            },
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"ajax-public": "Demo::fetch"},
        }
        zend = {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "REQUEST", "path": ["post_type"],
                    "helper_depth": 0, "observed_count": 1,
                }],
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            [(row["name"], row["source"], row["location"], row["fuzzable"]) for row in evidence],
            [("post_type", "POST", "form", True)],
        )

    def test_normalize_runtime_evidence_maps_request_to_get_query(self) -> None:
        candidate = self.pass1_candidate()
        candidate["method"] = "GET"
        uopz = self.pass1_artifact(
            candidate,
            request_params={"query_params": {"post_type": "redacted"}},
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"ajax-public": "Demo::fetch"},
        }
        zend = {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "GET",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "REQUEST", "path": ["post_type"],
                    "helper_depth": 0, "observed_count": 1,
                }],
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            [(row["name"], row["source"], row["location"], row["fuzzable"]) for row in evidence],
            [("post_type", "GET", "query", True)],
        )

    def test_normalize_runtime_evidence_rejects_ambiguous_request_transport(self) -> None:
        candidate = self.pass1_candidate()
        uopz = self.pass1_artifact(
            candidate,
            content_type="application/x-www-form-urlencoded",
            request_params={
                "query_params": {"post_type": "redacted"},
                "body_params": {"post_type": "redacted"},
            },
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"ajax-public": "Demo::fetch"},
        }
        zend = {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": "pass1-1",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [{
                "callback": "Demo::fetch",
                "unique_parameters": [{
                    "source": "REQUEST", "path": ["post_type"],
                    "helper_depth": 0, "observed_count": 1,
                }],
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(evidence, [])

    def test_normalize_runtime_evidence_exports_rest_parameter_only_with_exact_runtime_transport_proof(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "GET",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-1",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"rest-items": "Demo::list_items"},
            "registrations": [{"callback": "Demo::list_items", "canonical_callback": "Demo::list_items", "callback_type": "static_method"}],
        }
        zend = {
            "schema_version": 4,
            "run_id": "legacy-1",
            "request_id": "rest-request-1",
            "request_method": "GET",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [{
                "callback": "Demo::list_items",
                "namespace": "demo/v1",
                "route_pattern": "/items",
                "endpoint_definition_index": 0,
                "materialized_route": "/wp-json/demo/v1/items",
                "method": "GET",
                "name": "search",
                "location": "query",
                "observed_count": 1,
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["name"], "search")
        self.assertEqual(evidence[0]["location"], "query")
        self.assertEqual(evidence[0]["source"], "REST_QUERY")
        self.assertEqual(evidence[0]["canonical_callback"], "Demo::list_items")

    def test_normalize_runtime_evidence_accepts_zend_rest_params_fetch_event(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "GET",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-zend-fetch",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = {
            "schema_version": 4,
            "run_id": "legacy-1",
            "request_id": "rest-request-zend-fetch",
            "request_method": "GET",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [{
                "source": "REST",
                "bucket": "GET",
                "parameter": "search",
                "path": ["GET", "search"],
                "callback": "Demo::list_items",
                "observed_count": 1,
            }],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual([(row["name"], row["source"], row["location"]) for row in evidence], [("search", "REST_QUERY", "query")])

    def test_normalize_runtime_evidence_rejects_rest_event_for_unloaded_canonical_callback(self) -> None:
        candidate = self.rest_candidate(method="POST", request_id="learnpress-rest-id-missing")
        candidate.update(
            {
                "namespace": "learnpress/v1",
                "route_pattern": "/courses/(?P<course_id>[\\d]+)/lessons/finish",
                "materialized_route": "/wp-json/learnpress/v1/courses/1/lessons/finish",
            }
        )
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"rest-items": "LP_Jwt_Lessons_V1_Controller::finish_lesson"},
        }
        zend = self.rest_zend_artifact(
            candidate,
            {
                "source": "REST",
                "bucket": "POST",
                "parameter": "id",
                "path": ["POST", "id"],
                "callback": "LP_Jwt_Lessons_V1_Controller::finish_lesson",
                "namespace": "learnpress/v1",
                "route_pattern": "/courses/(?P<course_id>[\\d]+)/lessons/finish",
                "endpoint_definition_index": 0,
                "materialized_route": "/wp-json/learnpress/v1/courses/1/lessons/finish",
                "method": "POST",
                "observed_count": 1,
            },
        )
        zend["target_loading"]["loaded_callbacks"] = []

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

    def test_normalize_runtime_evidence_exports_loaded_learnpress_rest_id_as_one_form_parameter(self) -> None:
        candidate = self.rest_candidate(method="POST", request_id="learnpress-rest-id-loaded")
        candidate.update(
            {
                "namespace": "learnpress/v1",
                "route_pattern": "/courses/(?P<course_id>[\\d]+)/lessons/finish",
                "materialized_route": "/wp-json/learnpress/v1/courses/1/lessons/finish",
            }
        )
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {
            "schema_version": 1,
            "callback_map": {"rest-items": "LP_Jwt_Lessons_V1_Controller::finish_lesson"},
        }
        zend = self.rest_zend_artifact(
            candidate,
            {
                "source": "REST",
                "bucket": "POST",
                "parameter": "id",
                "path": ["POST", "id"],
                "callback": "LP_Jwt_Lessons_V1_Controller::finish_lesson",
                "namespace": "learnpress/v1",
                "route_pattern": "/courses/(?P<course_id>[\\d]+)/lessons/finish",
                "endpoint_definition_index": 0,
                "materialized_route": "/wp-json/learnpress/v1/courses/1/lessons/finish",
                "method": "POST",
                "observed_count": 1,
            },
        )
        zend["target_loading"]["loaded_callbacks"] = ["LP_Jwt_Lessons_V1_Controller::finish_lesson"]

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual([(row["name"], row["location"], row["fuzzable"]) for row in evidence], [("id", "form", True)])

    def test_target_loading_distinguishes_duplicate_complete_and_rejected_or_overflow_targets(self) -> None:
        candidate = self.rest_candidate(method="POST", request_id="rest-id-target-loading")
        canonical_callback = "Demo::list_items"
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": canonical_callback}}
        event = {
            "source": "REST",
            "bucket": "POST",
            "parameter": "id",
            "path": ["POST", "id"],
            "callback": canonical_callback,
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "method": "POST",
            "observed_count": 1,
        }
        cases = [
            (
                "duplicates_are_complete",
                {"load_status": "loaded", "loaded_callbacks": [canonical_callback], "duplicate_count": 1,
                 "rejected_count": 0, "capacity_exhausted_count": 0},
                True,
            ),
            (
                "rejected_is_partial",
                {"load_status": "partially_loaded", "loaded_callbacks": [canonical_callback], "duplicate_count": 0,
                 "rejected_count": 1, "capacity_exhausted_count": 0},
                False,
            ),
            (
                "overflow_is_partial",
                {"load_status": "partially_loaded", "loaded_callbacks": [canonical_callback], "duplicate_count": 0,
                 "rejected_count": 0, "capacity_exhausted_count": 1},
                False,
            ),
        ]

        for name, target_loading, should_accept in cases:
            with self.subTest(name=name):
                zend = self.rest_zend_artifact(candidate, event)
                zend["target_loading"].update(target_loading)
                evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)
                if should_accept:
                    self.assertEqual([(row["name"], row["location"], row["fuzzable"]) for row in evidence], [("id", "form", True)])
                else:
                    self.assertEqual(evidence, [])

    def test_rest_runtime_block_reason_is_deterministic_for_loading_and_event_loss(self) -> None:
        incomplete = {
            "target_loading": {
                "load_status": "loaded",
                "file_target_count": 1,
                "loaded_callbacks": [],
            }
        }
        self.assertEqual(
            rest_runtime_block_reason(incomplete, "Demo::list_items"),
            "zend_target_callback_not_loaded",
        )

        lossy = {
            "target_loading": {
                "load_status": "loaded",
                "file_target_count": 1,
                "loaded_callbacks": ["Demo::list_items"],
            },
            "dropped_event_count": 1,
        }
        self.assertEqual(
            rest_runtime_block_reason(lossy, "Demo::list_items"),
            "zend_event_buffer_overflow",
        )

    def test_json_rest_artifact_contract_accepts_complete_and_rejects_lossy_evidence(self) -> None:
        candidate = self.rest_candidate(method="POST", request_id="rest-id-json-contract")
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        artifact_json = """{
          "schema_version": 4,
          "run_id": "legacy-1",
          "request_id": "rest-id-json-contract",
          "request_method": "POST",
          "target_loading": {
            "load_status": "loaded",
            "file_target_count": 1,
            "loaded_callbacks": ["Demo::list_items"],
            "target_capacity": 512,
            "requested_target_count": 1,
            "duplicate_count": 1,
            "rejected_count": 0,
            "capacity_exhausted_count": 0
          },
          "event_capacity": 65536,
          "event_count": 1,
          "dropped_event_count": 0,
          "rest_parameter_events": [{
            "source": "REST",
            "bucket": "POST",
            "parameter": "id",
            "path": ["POST", "id"],
            "callback": "Demo::list_items",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "method": "POST",
            "observed_count": 1
          }]
        }"""
        complete_artifact = json.loads(artifact_json)

        complete_evidence = normalize_runtime_evidence(candidate, uopz, complete_artifact, registry)

        self.assertEqual(
            [(row["name"], row["location"], row["fuzzable"]) for row in complete_evidence],
            [("id", "form", True)],
        )

        lossy_artifact = json.loads(json.dumps({**complete_artifact, "dropped_event_count": 1}))

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, lossy_artifact, registry), [])

    def test_nonzero_opcode_event_loss_blocks_final_rest_evidence(self) -> None:
        candidate = self.rest_candidate(method="POST", request_id="rest-id-event-loss")
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = self.rest_zend_artifact(
            candidate,
            {
                "source": "REST",
                "bucket": "POST",
                "parameter": "id",
                "path": ["POST", "id"],
                "callback": "Demo::list_items",
                "namespace": "demo/v1",
                "route_pattern": "/items",
                "endpoint_definition_index": 0,
                "materialized_route": "/wp-json/demo/v1/items",
                "method": "POST",
                "observed_count": 1,
            },
        )
        zend["dropped_event_count"] = 1

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

    def test_normalize_runtime_evidence_canonicalizes_rest_bucket_paths(self) -> None:
        cases = [
            ("GET", "GET", ["GET", "search"], "search", "REST_QUERY", "query"),
            ("GET", "GET", ["GET", "filters", "name"], "filters[name]", "REST_QUERY", "query"),
            ("POST", "JSON", ["JSON", "user", "profile", "name"], "user[profile][name]", "REST_JSON", "json"),
            ("POST", "POST", ["POST", "settings", "email"], "settings[email]", "REST_FORM", "form"),
            ("GET", "URL", ["URL", "id"], "id", "REST_URL", "path"),
        ]

        for method, bucket, path, name, source, location in cases:
            with self.subTest(bucket=bucket, path=path):
                candidate = self.rest_candidate(method=method, request_id=f"rest-{bucket.lower()}-{name}")
                uopz = self.pass1_artifact(
                    candidate,
                    hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
                )
                registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
                zend = self.rest_zend_artifact(candidate, {
                    "source": "REST",
                    "bucket": bucket,
                    "parameter": path[1],
                    "path": path,
                    "callback": "Demo::list_items",
                    "observed_count": 1,
                })

                evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

                self.assertEqual(
                    [(row["name"], row["path"], row["source"], row["location"], row["fuzzable"]) for row in evidence],
                    [(name, [name], source, location, True)],
                )

    def test_normalize_runtime_evidence_keeps_defaults_observable_but_not_fuzzable(self) -> None:
        candidate = self.rest_candidate(method="GET", request_id="rest-defaults-only")
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = self.rest_zend_artifact(candidate, {
            "source": "REST",
            "bucket": "defaults",
            "parameter": "mode",
            "path": ["defaults", "mode"],
            "callback": "Demo::list_items",
            "observed_count": 1,
        })

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            [(row["name"], row["source"], row["location"], row["observable"], row["fuzzable"]) for row in evidence],
            [("mode", "REST_DEFAULT", "defaults", True, False)],
        )

    def test_normalize_runtime_evidence_fuzzes_http_parameter_also_seen_in_defaults(self) -> None:
        candidate = self.rest_candidate(method="GET", request_id="rest-defaults-plus-get")
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = self.rest_zend_artifact(candidate, [
            {
                "source": "REST",
                "bucket": "defaults",
                "parameter": "mode",
                "path": ["defaults", "mode"],
                "callback": "Demo::list_items",
                "observed_count": 1,
            },
            {
                "source": "REST",
                "bucket": "GET",
                "parameter": "mode",
                "path": ["GET", "mode"],
                "callback": "Demo::list_items",
                "observed_count": 1,
            },
        ])

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        by_location = {row["location"]: row for row in evidence}
        self.assertFalse(by_location["defaults"]["fuzzable"])
        self.assertTrue(by_location["query"]["fuzzable"])
        self.assertEqual(by_location["query"]["name"], "mode")

    def test_normalize_runtime_evidence_rejects_non_rest_fetch_event_shape(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "GET",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-zend-control",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        base_zend = {
            "schema_version": 4,
            "run_id": "legacy-1",
            "request_id": "rest-request-zend-control",
            "request_method": "GET",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
        }
        controls = [
            {"source": "GET", "bucket": "GET", "parameter": "search", "callback": "Demo::list_items", "observed_count": 1},
            {"source": "REST", "bucket": "GET", "parameter": "search", "observed_count": 1},
            {"source": "REST", "bucket": "POST", "parameter": "search", "callback": "Demo::list_items", "observed_count": 1},
        ]

        for event in controls:
            with self.subTest(event=event):
                self.assertEqual(
                    normalize_runtime_evidence(candidate, uopz, {**base_zend, "rest_parameter_events": [event]}, registry),
                    [],
                )

    def test_normalize_runtime_evidence_exports_only_uopz_observed_rest_query_parameter(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "GET",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-uopz-1",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
            request_params={"query_params": {"search": "hello", "page": "1", "debug": "0"}},
            rest_parameter_events=[{"accessor": "WP_REST_Request::get_param", "name": "search"}],
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = {
            "schema_version": 4,
            "run_id": "legacy-1",
            "request_id": "rest-request-uopz-1",
            "request_method": "GET",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [],
        }

        evidence = normalize_runtime_evidence(candidate, uopz, zend, registry)

        self.assertEqual(
            evidence,
            [{
                "name": "search", "path": ["search"], "source": "REST_QUERY", "location": "query",
                "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
                "fuzzable": True, "run_id": "legacy-1", "request_id": "rest-request-uopz-1",
                "plugin_slug": "demo-plugin", "callback_id": "rest-items",
                "canonical_callback": "Demo::list_items", "namespace": "demo/v1",
                "route_pattern": "/items", "materialized_route": "/wp-json/demo/v1/items",
                "endpoint_definition_index": 0, "request_method": "GET",
            }],
        )

    def test_normalize_runtime_evidence_rejects_unproven_uopz_rest_query_events(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "GET",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-uopz-reject",
        }
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = {
            "schema_version": 4, "run_id": "legacy-1", "request_id": "rest-request-uopz-reject",
            "request_method": "GET", "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [],
        }
        cases = [
            ([], {"search": "hello"}),
            ([{"accessor": "WP_REST_Request::get_param", "name": "missing"}], {"search": "hello"}),
            ([
                {"accessor": "WP_REST_Request::get_param", "name": "search"},
                {"accessor": "WP_REST_Request::get_param", "name": "search"},
            ], {"search": "hello"}),
            ([{"accessor": "WP_REST_Request::get_param", "name": "access_token"}], {"access_token": "secret"}),
            ([{"accessor": "WP_REST_Request::get_param", "name": "filters[name]"}], {"filters[name]": "value"}),
            ([{"accessor": "WP_REST_Request::get_param", "name": "search"}], {}),
            ([{"accessor": "other", "name": "search"}], {"search": "hello"}),
        ]

        for events, query_params in cases:
            with self.subTest(events=events, query_params=query_params):
                uopz = self.pass1_artifact(
                    candidate,
                    hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
                    request_params={"query_params": query_params},
                    rest_parameter_events=events,
                )
                self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

        unsupported_candidate = {**candidate, "method": "POST"}
        unsupported_zend = {**zend, "request_method": "POST"}
        uopz = self.pass1_artifact(
            unsupported_candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
            request_params={"body_params": {"search": "hello"}, "json_params": {"search": "hello"}},
            rest_parameter_events=[{"accessor": "WP_REST_Request::get_param", "name": "search"}],
        )
        self.assertEqual(normalize_runtime_evidence(unsupported_candidate, uopz, unsupported_zend, registry), [])

    def test_normalize_runtime_evidence_rejects_ambiguous_or_mismatched_rest_event(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "POST",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-2",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        zend = {
            "run_id": "legacy-1", "request_id": "rest-request-2", "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [
                {"callback": "Demo::list_items", "namespace": "demo/v1", "route_pattern": "/items", "endpoint_definition_index": 0, "materialized_route": "/wp-json/demo/v1/items", "method": "POST", "name": "both", "location": "ambiguous", "observed_count": 1},
                {"callback": "Demo::list_items", "namespace": "demo/v1", "route_pattern": "/other", "endpoint_definition_index": 0, "materialized_route": "/wp-json/demo/v1/other", "method": "POST", "name": "wrong", "location": "form", "observed_count": 1},
            ],
        }

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

    def test_normalize_runtime_evidence_rejects_rest_key_seen_in_multiple_locations(self) -> None:
        candidate = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": "POST",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "rest-request-3",
        }
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
        )
        registry = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}
        base = {
            "callback": "Demo::list_items",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "method": "POST",
            "name": "term",
            "observed_count": 1,
        }
        zend = {
            "run_id": "legacy-1",
            "request_id": "rest-request-3",
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": [
                {**base, "location": "query"},
                {**base, "location": "form"},
            ],
        }

        self.assertEqual(normalize_runtime_evidence(candidate, uopz, zend, registry), [])

    REST_REGISTRY = {"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}}

    def rest_guard(self, path: list, *, operation: str = "null_coalesce", callback: str = "Demo::list_items",
                   attributed: bool = True, file: str = "/var/www/html/wp-content/plugins/demo-plugin/demo.php") -> dict:
        return {
            "source": "REST", "path": path, "operation": operation, "file": file, "line": 7,
            "callback_context": {"attributed": attributed, "root_callback": callback, "depth": 0},
        }

    def rest_read(self, bucket: str, name: str) -> dict:
        return {
            "source": "REST", "bucket": bucket, "parameter": name, "path": [bucket, name],
            "callback": "Demo::list_items", "observed_count": 1,
        }

    def rest_rows(self, method: str, *, reads: list = (), guards: list = (), **uopz_updates) -> list[tuple[str, str]]:
        candidate = self.rest_candidate(method=method)
        uopz = self.pass1_artifact(
            candidate,
            hook_coverage={"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
            **uopz_updates,
        )
        zend = {**self.rest_zend_artifact(candidate, list(reads)), "events": list(guards)}
        evidence = normalize_runtime_evidence(candidate, uopz, zend, self.REST_REGISTRY)
        self.assertTrue(all(row["fuzzable"] for row in evidence))
        return [(row["name"], row["source"]) for row in evidence]

    def test_rest_null_coalesce_on_a_request_array_is_a_parameter_of_that_array(self) -> None:
        self.assertEqual(self.rest_rows("POST", guards=[
            self.rest_guard(["JSON", "title"]), self.rest_guard(["JSON", "title"]),
            self.rest_guard(["JSON", "meta", "color"]),
        ]), [("meta[color]", "REST_JSON"), ("title", "REST_JSON")])
        self.assertEqual(self.rest_rows("GET", guards=[self.rest_guard(["GET", "page"])]), [("page", "REST_QUERY")])

    def test_rest_form_guard_is_kept_when_the_body_was_empty(self) -> None:
        # With nothing sent, get_body_params() returns the empty $_POST itself and Zend names it POST.
        unsent = {**self.rest_guard(["title"]), "source": "POST"}
        self.assertEqual(self.rest_rows("POST", guards=[unsent]), [("title", "REST_FORM")])
        self.assertEqual(self.rest_rows("GET", guards=[unsent]), [])
        self.assertEqual(self.rest_rows("POST", guards=[{**unsent, "path": ["access_token"]}]), [])

    def test_rest_guard_made_inside_wp_rest_request_does_not_prove_a_form_field(self) -> None:
        # isset($request['id']) makes WordPress check $_POST itself; the plugin never said "form".
        inside_wordpress = {
            **self.rest_guard(["id"]), "source": "POST", "operation": "isset",
            "file": "/var/www/html/wp-includes/rest-api/class-wp-rest-request.php",
        }
        self.assertEqual(self.rest_rows("POST", guards=[inside_wordpress]), [])

    def test_rest_guard_is_ignored_unless_the_plugin_callback_made_it_on_request_input(self) -> None:
        for guard in (
            self.rest_guard(["JSON", "title"], attributed=False),
            self.rest_guard(["JSON", "title"], callback="Other::callback"),
            self.rest_guard(["JSON", "title"], file="/var/www/fuzzer/instrumentation/hook_coverage/uopz_hook_wp.php"),
            self.rest_guard(["JSON", "title"], operation="silent_read"),
            self.rest_guard(["defaults", "title"]),
            self.rest_guard(["JSON", "access_token"]),
            self.rest_guard(["JSON"]),
        ):
            with self.subTest(guard=guard):
                self.assertEqual(self.rest_rows("POST", guards=[guard]), [])

    def test_rest_guard_never_costs_a_parameter_that_was_read(self) -> None:
        # `$body['term'] . ( $query['term'] ?? '' )`: two locations for reads would drop every parameter.
        self.assertEqual(self.rest_rows(
            "POST", reads=[self.rest_read("POST", "term")], guards=[self.rest_guard(["GET", "term"])],
        ), [("term", "REST_FORM")])
        # One JSON parameter switches the whole request to JSON, so get_body_params() would turn empty.
        self.assertEqual(self.rest_rows(
            "POST", reads=[self.rest_read("POST", "term")], guards=[self.rest_guard(["JSON", "title"])],
        ), [("term", "REST_FORM")])

    def test_rest_guards_that_disagree_on_where_the_value_goes_are_dropped(self) -> None:
        self.assertEqual(self.rest_rows("POST", guards=[
            self.rest_guard(["GET", "page"]), self.rest_guard(["JSON", "page"]), self.rest_guard(["GET", "sort"]),
        ]), [("sort", "REST_QUERY")])
        self.assertEqual(self.rest_rows("POST", guards=[
            self.rest_guard(["POST", "a"]), self.rest_guard(["JSON", "b"]), self.rest_guard(["GET", "sort"]),
        ]), [("sort", "REST_QUERY")])

    def test_rest_isset_on_the_request_proves_only_a_sent_query_key(self) -> None:
        isset = {"accessor": "WP_REST_Request::offsetExists", "name": "title"}
        read = {"accessor": "WP_REST_Request::get_param", "name": "title"}
        for method, params, expected in (
            ("GET", {"query_params": {"title": "x"}}, [("title", "REST_QUERY")]),
            # uopz sees a name, not the bucket: for a body it is only a reason to probe.
            ("POST", {"query_params": {}, "body_params": {"title": "x"}}, []),
            ("POST", {"query_params": [], "body_params": [], "json_params": {"title": "x"}}, []),
            ("POST", {"query_params": {"title": "x"}}, []),
            ("GET", {"query_params": {"other": "x"}}, []),
        ):
            with self.subTest(method=method, params=params):
                self.assertEqual(self.rest_rows(
                    method, request_params=params, rest_parameter_events=[isset, isset],
                ), expected)
        # isset( $request['title'] ) followed by $request['title'] is still one parameter.
        self.assertEqual(self.rest_rows(
            "GET", request_params={"query_params": {"title": "x"}}, rest_parameter_events=[isset, read],
        ), [("title", "REST_QUERY")])

    def test_rest_key_checked_with_isset_but_not_sent_is_probed(self) -> None:
        events = [
            {"accessor": "WP_REST_Request::offsetExists", "name": "title"},
            {"accessor": "WP_REST_Request::get_param", "name": "page"},
            {"accessor": "WP_REST_Request::offsetExists", "name": "page"},
            {"accessor": "WP_REST_Request::offsetExists", "name": "sent"},
            {"accessor": "WP_REST_Request::offsetExists", "name": "access_token"},
        ]
        for method, bucket in (("GET", "query_params"), ("POST", "body_params")):
            with self.subTest(method=method):
                self.assertEqual(_rest_get_param_probe_names(
                    self.rest_candidate(method=method),
                    {"request_params": {bucket: {"sent": "1"}}, "rest_parameter_events": events},
                    {}, "Demo::list_items",
                ), ["title", "page"])

    def test_rest_guard_on_a_key_the_plugin_overwrote_proves_nothing(self) -> None:
        # LearnPress sets $params['return_type'] = 'json' itself. A sent key names its place, so ANY means that the
        # value checked here is not the one that was sent.
        guards = [self.rest_guard(["ANY", "return_type"]), self.rest_guard(["GET", "page"])]
        self.assertEqual(self.rest_rows("GET", guards=guards, request_params={
            "query_params": {"return_type": "x", "page": "1"},
        }), [("page", "REST_QUERY")])

    def test_rest_key_read_twice_with_get_param_does_not_cost_the_other_parameters(self) -> None:
        # LearnPress: the permission check and WordPress both read "context" before the callback runs.
        read = {"accessor": "WP_REST_Request::get_param", "name": "context"}
        self.assertEqual(self.rest_rows(
            "GET", guards=[self.rest_guard(["GET", "c_search"])],
            request_params={"query_params": {"context": "view", "c_search": "x"}},
            rest_parameter_events=[read, read],
        ), [("c_search", "REST_QUERY")])

    def test_rest_key_of_get_params_that_was_not_sent_is_probed(self) -> None:
        candidate = self.rest_candidate(method="GET")
        zend = {**self.rest_zend_artifact(candidate, []), "events": [
            self.rest_guard(["ANY", "title"], operation="isset"),
            self.rest_guard(["ANY", "page"]),
            self.rest_guard(["ANY", "sent"]),
            self.rest_guard(["ANY", "access_token"]),
            self.rest_guard(["ANY", "meta", "color"]),
            self.rest_guard(["ANY", "other"], callback="Other::callback"),
            # A guard that names its place is a parameter already; it needs no probe.
            self.rest_guard(["JSON", "known"]),
        ]}
        uopz = {"request_params": {"query_params": {"sent": "1"}},
                "rest_parameter_events": [{"accessor": "WP_REST_Request::get_param", "name": "page"}]}
        self.assertEqual(_rest_get_param_probe_names(candidate, uopz, zend, "Demo::list_items"), ["page", "title"])
        # Without uopz events the names still come from Zend.
        self.assertEqual(_rest_get_param_probe_names(
            candidate, {"request_params": {}}, zend, "Demo::list_items"), ["title", "page", "sent"])

    def test_rest_key_that_only_has_its_route_default_is_probed(self) -> None:
        # LearnPress: "page" has a default, so get_params() holds it although the request did not send it.
        candidate = self.rest_candidate(method="GET")
        guards = [self.rest_guard(["defaults", "page"]), self.rest_guard(["defaults", "sent"])]
        zend = {**self.rest_zend_artifact(candidate, []), "events": guards}
        uopz = {"request_params": {"query_params": {"sent": "1"}}}
        self.assertEqual(_rest_get_param_probe_names(candidate, uopz, zend, "Demo::list_items"), ["page"])
        # The default itself is no input, also when the same name is sent.
        self.assertEqual(self.rest_rows("GET", guards=guards, **uopz), [])

    def test_callback_registry_uses_php_callable_type_for_zend_extension(self) -> None:
        registry = {
            "data": {
                "registered_callbacks": {
                    "cb": {
                        "callback_id": "cb",
                        "hook_name": "wp_ajax_demo",
                        "callback_repr": "demo_ajax",
                        "type": "action",
                        "target_plugin": "demo-plugin",
                        "source_file": "/var/www/html/wp-content/plugins/demo-plugin/demo.php",
                    }
                }
            }
        }

        prepared = prepare_callback_registry(registry, "demo-plugin")

        self.assertEqual(prepared["registrations"][0]["callback_type"], "function")
        self.assertEqual(prepared["registrations"][0]["wordpress_callback_type"], "action")

    def test_callback_registry_canonicalizes_object_method_for_zend_extension(self) -> None:
        registry = {
            "data": {
                "registered_callbacks": {
                    "cb-crm": {
                        "callback_id": "cb-crm",
                        "hook_name": "wp_ajax_vx_form_save_api_settings",
                        "callback_repr": "cfx_form_admin_pages->save_api_settings",
                        "class_name": "cfx_form_admin_pages",
                        "method_name": "save_api_settings",
                        "type": "action",
                        "target_plugin": "crm-perks-forms",
                        "source_file": "/var/www/html/wp-content/plugins/crm-perks-forms/includes/admin-pages.php",
                    }
                }
            }
        }

        prepared = prepare_callback_registry(registry, "crm-perks-forms")

        self.assertEqual(prepared["callback_map"]["cb-crm"], "cfx_form_admin_pages::save_api_settings")
        self.assertEqual(prepared["registrations"][0]["callback"], "cfx_form_admin_pages->save_api_settings")
        self.assertEqual(prepared["registrations"][0]["callback_type"], "object_method")
        self.assertNotIn("->", prepared["registrations"][0]["canonical_callback"])

    def test_callback_registry_omits_names_the_zend_extension_would_reject(self) -> None:
        registry = {
            "data": {
                "registered_callbacks": {
                    "closure": {
                        "callback_id": "closure",
                        "hook_name": "rest_api_init",
                        "callback_repr": "Closure@rest-api.php:5",
                        "target_plugin": "demo-plugin",
                        "source_file": "/plugins/demo-plugin/rest-api.php",
                    },
                    "valid": {
                        "callback_id": "valid",
                        "hook_name": "rest_route:demo/v1/items",
                        "callback_repr": "Demo_REST::get_items",
                        "target_plugin": "demo-plugin",
                        "source_file": "/plugins/demo-plugin/rest-api.php",
                    },
                }
            }
        }

        prepared = prepare_callback_registry(registry, "demo-plugin")

        self.assertEqual(prepared["callback_map"], {"valid": "Demo_REST::get_items"})
        self.assertEqual([row["callback_id"] for row in prepared["registrations"]], ["valid"])

    def test_pass1_correlation_accepts_raw_uopz_artifact_without_optional_identity_fields(self) -> None:
        candidate = self.pass1_candidate()
        artifact = self.pass1_artifact(candidate)
        artifact.pop("canonical_identity_id", None)
        artifact.pop("callback_id", None)
        artifact.pop("auth_variant", None)

        proof = correlate_pass1_artifact(
            candidate,
            artifact,
            legacy_run_id="legacy-1",
            pass1_request_id="pass1-1",
            plugin_slug="demo-plugin",
        )

        self.assertIsNotNone(proof)

    def pass1_candidate(self) -> dict:
        return {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "ajax",
            "action": "demo_fetch_items",
            "callback_id": "ajax-public",
            "method": "post",
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": "pass1-1",
        }

    def pass1_artifact(self, candidate: dict, **updates: object) -> dict:
        artifact = {
            "legacy_run_id": candidate["legacy_run_id"],
            "request_id": candidate["pass1_request_id"],
            "target_plugin": candidate["plugin_slug"],
            "canonical_identity_id": canonical_identity_id(candidate),
            "callback_id": candidate["callback_id"],
            "http_method": candidate["method"].upper(),
            "auth_variant": "unauthenticated",
            "hook_coverage": {"executed_callbacks": {"ajax-public": {"callback_id": "ajax-public"}}},
        }
        artifact.update(updates)
        return artifact

    def rest_candidate(self, *, method: str = "GET", request_id: str = "rest-request") -> dict:
        return {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "method": method,
            "auth_mode": "nopriv",
            "legacy_run_id": "legacy-1",
            "pass1_request_id": request_id,
        }

    def rest_zend_artifact(self, candidate: dict, events: dict | list[dict]) -> dict:
        return {
            "schema_version": 4,
            "run_id": candidate["legacy_run_id"],
            "request_id": candidate["pass1_request_id"],
            "request_method": candidate["method"].upper(),
            "target_loading": {"load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"]},
            "rest_parameter_events": events if isinstance(events, list) else [events],
        }

    def test_canonical_identity_is_deterministic_and_excludes_callback_display(self) -> None:
        candidate = self.pass1_candidate()
        candidate["callback_repr"] = "Demo::fetch"

        self.assertEqual(
            canonical_identity(candidate),
            {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "ajax",
                "dispatch_identity": {"dispatcher": "ajax", "action": "demo_fetch_items"},
                "callback_identity": "ajax-public",
                "resolved_method": "POST",
                "auth_variant": "unauthenticated",
            },
        )
        candidate["callback_repr"] = "Renamed::display_only"
        self.assertEqual(canonical_identity_id(candidate), canonical_identity_id(self.pass1_candidate()))
        self.assertEqual(
            canonical_identity(
                {
                    "plugin_slug": "demo-plugin",
                    "entrypoint_type": "rest",
                    "namespace": "demo/v1",
                    "route_pattern": "/items/(?P<id>\\d+)",
                    "endpoint_definition_index": 2,
                    "materialized_route": "/wp-json/demo/v1/items/7",
                    "callback_id": "rest-items",
                    "resolved_method": "get",
                    "auth_variant": "authenticated",
                }
            )["dispatch_identity"],
            {
                "namespace": "demo/v1",
                "route_pattern": "/items/(?P<id>\\d+)",
                "endpoint_definition_index": 2,
                "materialized_route": "/wp-json/demo/v1/items/7",
            },
        )

    def test_pass1_correlation_requires_exact_identity_fields_and_callback_proof(self) -> None:
        candidate = self.pass1_candidate()
        identity_id = canonical_identity_id(candidate)
        artifact = {
            "legacy_run_id": "legacy-1",
            "request_id": "pass1-1",
            "target_plugin": "demo-plugin",
            "canonical_identity_id": identity_id,
            "callback_id": "ajax-public",
            "http_method": "POST",
            "auth_variant": "unauthenticated",
            "hook_coverage": {"executed_callbacks": {"ajax-public": {"callback_id": "ajax-public"}}},
        }

        self.assertIs(
            correlate_pass1_artifact(
                candidate,
                artifact,
                legacy_run_id="legacy-1",
                pass1_request_id="pass1-1",
                plugin_slug="demo-plugin",
            ),
            artifact,
        )
        for field, wrong_value in (
            ("legacy_run_id", "other-run"),
            ("request_id", "other-request"),
            ("target_plugin", "other-plugin"),
            ("canonical_identity_id", "0" * 64),
            ("callback_id", "other-callback"),
            ("http_method", "GET"),
            ("auth_variant", "authenticated"),
            ):
            rejected = dict(artifact)
            rejected[field] = wrong_value
            self.assertIsNone(
                correlate_pass1_artifact(
                    candidate,
                    rejected,
                    legacy_run_id="legacy-1",
                    pass1_request_id="pass1-1",
                    plugin_slug="demo-plugin",
                ),
                field,
            )
        # PHP json_encode writes an empty callback map as [] (2026-11-18 run crashed the
        # coordinator on it); no executed callback is still "no proof", never an exception.
        for executed in ({}, [], None):
            rejected = dict(artifact)
            rejected["hook_coverage"] = {"executed_callbacks": executed}
            self.assertIsNone(
                correlate_pass1_artifact(
                    candidate,
                    rejected,
                    legacy_run_id="legacy-1",
                    pass1_request_id="pass1-1",
                    plugin_slug="demo-plugin",
                ),
                repr(executed),
            )
        legacy_artifact = dict(artifact)
        legacy_artifact.pop("legacy_run_id")
        legacy_artifact["run_id"] = "legacy-1"
        self.assertIsNotNone(
            correlate_pass1_artifact(
                candidate,
                legacy_artifact,
                legacy_run_id="legacy-1",
                pass1_request_id="pass1-1",
                plugin_slug="demo-plugin",
            )
        )

    def test_pass1_rejects_unknown_auth_but_normalizes_unauth_capable(self) -> None:
        candidate = self.pass1_candidate()
        candidate.pop("auth_mode")
        self.assertEqual(canonical_identity(candidate)["auth_variant"], "unresolved")
        artifact = self.pass1_artifact(candidate)
        artifact["auth_variant"] = "unresolved"
        self.assertIsNone(
            correlate_pass1_artifact(
                candidate,
                artifact,
                legacy_run_id="legacy-1",
                pass1_request_id="pass1-1",
                plugin_slug="demo-plugin",
            )
        )
        candidate["auth_mode"] = "unauth-capable"
        self.assertEqual(canonical_identity(candidate)["auth_variant"], "unauthenticated")

    def test_enrichment_ignores_runtime_fields_from_rejected_artifact(self) -> None:
        candidate = self.pass1_candidate()
        artifact = self.pass1_artifact(
            candidate,
            target_plugin="other-plugin",
            request_params={"query_params": {"untrusted_runtime_field": "must-not-import"}},
        )

        seed = enrich_current_run(candidate, {"callback_id": "ajax-public"}, artifact, StaticExtractor([]))

        self.assertFalse(seed["probe_replay_allowed"])
        self.assertFalse(seed["final_fuzz_export_allowed"])
        self.assertNotIn("untrusted_runtime_field", {row["name"] for row in seed["parameters"]})

    def test_enrichment_requires_callback_identity_before_extraction(self) -> None:
        candidate = self.pass1_candidate()

        seed = enrich_current_run(
            candidate,
            {"callback_id": "wrong-callback"},
            self.pass1_artifact(candidate),
            StaticExtractor([{"name": "term", "source": "POST"}]),
        )

        self.assertFalse(seed["probe_replay_allowed"])
        self.assertFalse(seed["final_fuzz_export_allowed"])
        self.assertEqual(seed["parameters"], [])

    def test_enrichment_blocks_body_params_without_explicit_transport_type(self) -> None:
        candidate = self.pass1_candidate()
        absent_type = self.pass1_artifact(
            candidate,
            request_params={"body_params": {"unknown_body": "value"}},
        )
        unsupported_type = self.pass1_artifact(
            candidate,
            request_content_type="text/plain",
            request_params={"body_params": {"plain_body": "value"}},
        )

        absent_seed = enrich_current_run(candidate, {"callback_id": "ajax-public"}, absent_type, StaticExtractor([]))
        unsupported_seed = enrich_current_run(candidate, {"callback_id": "ajax-public"}, unsupported_type, StaticExtractor([]))

        for seed in (absent_seed, unsupported_seed):
            self.assertFalse(seed["final_fuzz_export_allowed"])
            self.assertEqual(seed["parameters"][0]["location"], "unknown")
            self.assertTrue(seed["parameters"][0]["blocked"])
            self.assertEqual(seed["parameters"][0]["blocked_reason"], "unresolved_location")

    def test_enrichment_rejects_body_content_type_substring_matches(self) -> None:
        candidate = self.pass1_candidate()
        json_like = self.pass1_artifact(
            candidate,
            request_content_type="text/plain; profile=json",
            request_params={"body_params": {"json_like": "value"}},
        )
        form_like = self.pass1_artifact(
            candidate,
            request_content_type="text/plain; note=multipart/form-data",
            request_params={"body_params": {"form_like": "value"}},
        )

        for artifact in (json_like, form_like):
            seed = enrich_current_run(candidate, {"callback_id": "ajax-public"}, artifact, StaticExtractor([]))
            self.assertFalse(seed["final_fuzz_export_allowed"])
            self.assertEqual(seed["parameters"][0]["location"], "unknown")
            self.assertTrue(seed["parameters"][0]["blocked"])
            self.assertEqual(seed["parameters"][0]["blocked_reason"], "unresolved_location")

    def test_enrichment_resolves_direct_current_run_get_and_post_only(self) -> None:
        get_candidate = self.pass1_candidate()
        get_candidate["method"] = "GET"
        get_artifact = self.pass1_artifact(get_candidate)
        callback = {"callback_id": "ajax-public"}
        extractor = StaticExtractor([{"name": "search", "source": "GET"}, {"name": "term", "source": "POST"}])

        get_seed = enrich_current_run(get_candidate, callback, get_artifact, extractor)

        self.assertTrue(get_seed["probe_replay_allowed"])
        self.assertTrue(get_seed["final_fuzz_export_allowed"])
        self.assertEqual(get_seed["parameters"][0]["location"], "query")
        post = next(row for row in get_seed["parameters"] if row["name"] == "term")
        self.assertEqual(post["location"], "unknown")
        self.assertTrue(post["blocked"])
        self.assertEqual(post["blocked_reason"], "unresolved_location")

        post_candidate = self.pass1_candidate()
        post_seed = enrich_current_run(
            post_candidate,
            callback,
            self.pass1_artifact(post_candidate),
            StaticExtractor([{"name": "term", "source": "POST"}]),
        )
        self.assertEqual(post_seed["parameters"][0]["location"], "form")
        self.assertFalse(post_seed["parameters"][0]["blocked"])

    def test_enrichment_uses_runtime_query_form_and_json_without_values(self) -> None:
        candidate = self.pass1_candidate()
        artifact = self.pass1_artifact(
            candidate,
            request_params={
                "query_params": {"page": "this-value-must-not-persist"},
                "form_params": {"term": "also-secret-submitted-value"},
                "json_params": {"payload": {"nested": "private"}},
            },
        )

        seed = enrich_current_run(candidate, {"callback_id": "ajax-public"}, artifact, StaticExtractor([]))

        by_name = {row["name"]: row for row in seed["parameters"]}
        self.assertEqual(by_name["page"]["location"], "query")
        self.assertEqual(by_name["term"]["location"], "form")
        self.assertEqual(by_name["payload"]["location"], "json")
        self.assertEqual(by_name["payload"]["safe_observed_type"], "object")
        self.assertTrue(by_name["term"]["redacted_value_metadata"]["redacted"])
        encoded = json.dumps(seed, sort_keys=True)
        self.assertNotIn("this-value-must-not-persist", encoded)
        self.assertNotIn("also-secret-submitted-value", encoded)
        self.assertNotIn("private", encoded)

    def test_enrichment_blocks_schema_get_param_request_and_method_only_evidence(self) -> None:
        candidate = self.pass1_candidate()
        callback = {
            "callback_id": "ajax-public",
            "argument_definitions": {"schema_only": {"required": False}},
        }
        extractor = StaticExtractor(
            [
                {"name": "via_get_param", "source": "REST_GET_PARAM"},
                {"name": "via_request", "source": "REQUEST"},
                {"name": "method_only", "source": "METHOD"},
            ]
        )

        seed = enrich_current_run(candidate, callback, self.pass1_artifact(candidate), extractor)

        self.assertFalse(seed["final_fuzz_export_allowed"])
        self.assertEqual({row["location"] for row in seed["parameters"]}, {"unknown"})
        self.assertTrue(all(row["blocked"] for row in seed["parameters"]))
        evidence_kinds = {
            evidence["kind"]
            for row in seed["parameters"]
            for evidence in row["evidence"]
        }
        self.assertEqual(
            evidence_kinds,
            {"rest_schema_declared", "rest_get_param_name_only", "static_candidate", "zend_superglobal_read"},
        )

    def test_enrichment_blocks_sensitive_names_and_invalid_pass1_proof(self) -> None:
        candidate = self.pass1_candidate()
        artifact = self.pass1_artifact(candidate)
        artifact["hook_coverage"] = {"executed_callbacks": {}}

        seed = enrich_current_run(
            candidate,
            {"callback_id": "ajax-public"},
            artifact,
            StaticExtractor([{"name": "session_token", "source": "POST"}]),
        )

        self.assertFalse(seed["probe_replay_allowed"])
        self.assertFalse(seed["final_fuzz_export_allowed"])
        parameter = seed["parameters"][0]
        self.assertTrue(parameter["blocked"])
        self.assertEqual(parameter["blocked_reason"], "security_field")
        self.assertEqual(seed["blocked_parameters"], [parameter])

    def make_plugin_zip(self, root: Path) -> Path:
        plugin = root / "demo-plugin.zip"
        with zipfile.ZipFile(plugin, "w") as archive:
            archive.writestr(
                "demo-plugin/demo-plugin.php",
                "<?php\n/*\n * Plugin Name: Demo Plugin\n * Version: 1.2.3\n */\n",
            )
            archive.writestr(
                "demo-plugin/ajax.php",
                "<?php\nfunction demo_fetch_items() {\n    $term = $_POST['term'];\n}\n",
            )
        return plugin

    def registry(self) -> dict:
        return {
            "hook_coverage": {
                "registered_callbacks": {
                    "ajax-public": {
                        "callback_id": "ajax-public",
                        "hook_name": "wp_ajax_nopriv_demo_fetch_items",
                        "callback_repr": "Demo::fetch",
                        "source_file": "/var/www/html/wp-content/plugins/demo-plugin/ajax.php",
                        "input_params": [{"name": "term", "source": "POST"}],
                    },
                    "rest-get": {
                        "callback_id": "rest-get",
                        "entrypoint_type": "rest_route",
                        "namespace": "demo/v1",
                        "route": "/items",
                        "methods": ["GET", "POST"],
                        "callback_repr": "Demo::items",
                        "source_file": "/var/www/html/wp-content/plugins/demo-plugin/rest.php",
                    },
                    "ajax-write": {
                        "callback_id": "ajax-write",
                        "hook_name": "wp_ajax_nopriv_demo_save",
                        "callback_repr": "Demo::save",
                        "source_file": "/var/www/html/wp-content/plugins/demo-plugin/ajax.php",
                    },
                    "core": {
                        "callback_id": "core",
                        "hook_name": "wp_ajax_nopriv_core_fetch",
                        "callback_repr": "Core::fetch",
                        "source_file": "/var/www/html/wp-includes/core.php",
                    },
                }
            }
        }

    def test_zip_metadata_requires_selected_slug_and_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            plugin = self.make_plugin_zip(Path(tmp_dir))
            metadata = read_plugin_metadata(plugin, "demo-plugin")

            self.assertEqual(metadata["slug"], "demo-plugin")
            self.assertEqual(metadata["version"], "1.2.3")
            self.assertEqual(metadata["main_file"], "demo-plugin/demo-plugin.php")
            self.assertEqual(metadata["sha256"], hashlib.sha256(plugin.read_bytes()).hexdigest())

    def test_zip_metadata_accepts_wordpress_main_file_with_non_slug_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            plugin = Path(tmp_dir) / "show-all-comments-in-one-page.zip"
            with zipfile.ZipFile(plugin, "w") as archive:
                archive.writestr(
                    "show-all-comments-in-one-page/bt-comments.php",
                    "<?php\n/**\n * Plugin Name: BT Comments\n * Version: 7.0.0\n */\n",
                )

            metadata = read_plugin_metadata(plugin, "show-all-comments-in-one-page")

            self.assertEqual(metadata["main_file"], "show-all-comments-in-one-page/bt-comments.php")
            self.assertEqual(metadata["version"], "7.0.0")

    def test_zip_metadata_does_not_require_wordpress_plugin_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            plugin = Path(tmp_dir) / "show-all-comments-in-one-page.zip"
            with zipfile.ZipFile(plugin, "w") as archive:
                archive.writestr(
                    "show-all-comments-in-one-page/bt-comments.php",
                    "<?php\nfunction bt_comments_bootstrap() {}\n",
                )

            metadata = read_plugin_metadata(plugin, "show-all-comments-in-one-page")

            self.assertEqual(metadata["main_file"], "show-all-comments-in-one-page/bt-comments.php")
            self.assertEqual(metadata["version"], "")
            self.assertEqual(metadata["sha256"], hashlib.sha256(plugin.read_bytes()).hexdigest())

    def test_materialize_plugin_source_rejects_zip_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = root / "demo-plugin.zip"
            with zipfile.ZipFile(plugin, "w") as archive:
                archive.writestr("demo-plugin/../../escape.php", "<?php")

            with self.assertRaisesRegex(ValueError, "PLUGIN_ZIP_UNSAFE_MEMBER"):
                materialize_plugin_source(plugin, "demo-plugin", root / "source")

    def test_materialize_plugin_source_maps_container_callback_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = root / "demo-plugin.zip"
            with zipfile.ZipFile(plugin, "w") as archive:
                archive.writestr("demo-plugin/ajax.php", "<?php\n")

            source_root = materialize_plugin_source(plugin, "demo-plugin", root / "source")

            self.assertEqual(source_root / "ajax.php", root / "source" / "demo-plugin" / "ajax.php")
            self.assertTrue((source_root / "ajax.php").is_file())

    def test_ajax_seed_merges_literal_post_read_into_body_fuzz_parameter(self) -> None:
        endpoint = {"callback_id": "ajax-public", "kind": "ajax", "method": "POST"}
        callback = {
            "callback_id": "ajax-public",
            "source_file": "unused.php",
        }
        artifact = {"request_params": {}}
        extractor = StaticExtractor([{"name": "term", "source": "POST", "location": "body"}])

        seed = build_parameter_seed(endpoint, callback, artifact, extractor)

        self.assertEqual(
            seed["parameters"],
            [{"name": "term", "location": "body", "fuzzable": True, "evidence": ["static:POST"]}],
        )

    def test_rest_get_seed_uses_declared_route_method_and_query_location(self) -> None:
        endpoint = {"callback_id": "rest-get", "kind": "rest", "methods": ["GET", "POST"]}
        callback = {
            "callback_id": "rest-get",
            "argument_definitions": {"page": {"required": False}},
        }
        artifact = {"request_params": {"query_params": {"page": "redacted"}}}

        seed = build_parameter_seed(endpoint, callback, artifact, StaticExtractor([]))

        self.assertEqual(seed["method"], "GET")
        self.assertEqual(seed["parameters"][0]["name"], "page")
        self.assertEqual(seed["parameters"][0]["location"], "query")

    def test_nonce_cookie_and_secret_names_are_blocked_not_fuzzed(self) -> None:
        endpoint = {"callback_id": "ajax-public", "kind": "ajax", "method": "POST"}
        callback = {"callback_id": "ajax-public"}
        extractor = StaticExtractor(
            [
                {"name": "nonce", "source": "POST", "location": "body", "role": "security_nonce"},
                {"name": "session_token", "source": "COOKIE", "location": "cookie"},
            ]
        )

        seed = build_parameter_seed(endpoint, callback, {"request_params": {}}, extractor)

        self.assertEqual(seed["parameters"], [])
        self.assertEqual({row["name"] for row in seed["blocked_parameters"]}, {"nonce", "session_token"})

    def test_rest_array_access_static_seed_retains_name_but_blocks_without_transport(self) -> None:
        endpoint = {"callback_id": "rest-items", "kind": "rest", "methods": ["POST"]}
        callback = {"callback_id": "rest-items"}
        extractor = StaticExtractor(
            [{"name": "id", "source": "REST_ARRAY_ACCESS", "location": "unknown"}]
        )

        seed = build_parameter_seed(endpoint, callback, {"request_params": {}}, extractor)

        self.assertEqual(seed["parameters"], [])
        self.assertEqual(
            seed["blocked_parameters"],
            [{"name": "id", "reason": "unresolved_location", "evidence": ["rest_array_access_name_only"]}],
        )

    def test_rest_parameter_policy_retains_array_access_name_only_but_blocks_export(self) -> None:
        policy = _rest_parameter_policy(
            {"id": {"type": "integer", "required": False}},
            {"method": "POST", "input_params": [{"name": "id", "source": "REST_ARRAY_ACCESS", "location": "unknown"}]},
            {"substitutions": {}, "route_materialization_status": "ok"},
        )

        self.assertEqual(policy["block_reasons"], ["rest_schema_parameter_location_unknown"])
        self.assertEqual(len(policy["parameters"]), 1)
        self.assertEqual(
            {key: policy["parameters"][0][key] for key in (
                "name", "location", "location_candidates", "source", "schema_type", "materialized", "evidence_kind"
            )},
            {
                "name": "id",
                "location": "unknown",
                "location_candidates": ["query", "form", "json"],
                "source": "REST_ARRAY_ACCESS",
                "schema_type": "integer",
                "materialized": False,
                "evidence_kind": "rest_array_access_name_only",
            },
        )
        self.assertEqual(
            policy["parameters"][0]["probe_variants"],
            [
                {
                    "seed_variant_id": "rest_probe_form_id",
                    "location": "form",
                    "content_type": "application/x-www-form-urlencoded",
                    "candidate_value_redacted": True,
                    "schema_type": "integer",
                },
                {
                    "seed_variant_id": "rest_probe_json_id",
                    "location": "json",
                    "content_type": "application/json",
                    "candidate_value_redacted": True,
                    "schema_type": "integer",
                },
            ],
        )

    def test_catalog_keeps_only_selected_plugin_and_normalizes_ajax_rest(self) -> None:
        catalog = build_catalog(self.registry(), "demo-plugin")

        self.assertEqual([item["callback_id"] for item in catalog], ["ajax-public", "rest-get", "ajax-write"])
        self.assertEqual(catalog[0]["kind"], "ajax")
        self.assertEqual(catalog[0]["action"], "demo_fetch_items")
        self.assertEqual(catalog[1]["route"], "/wp-json/demo/v1/items")
        self.assertEqual(catalog[1]["methods"], ["GET", "POST"])
        self.assertEqual(catalog[2]["ownership"], "target")

    def test_auto_probe_selects_safe_read_operations_and_blocks_others(self) -> None:
        catalog = build_catalog(self.registry(), "demo-plugin")
        selected = select_auto_probes(catalog)

        self.assertEqual([(item["callback_id"], item["method"]) for item in selected], [("ajax-public", "POST"), ("rest-get", "GET")])
        blocked = next(item for item in catalog if item["callback_id"] == "ajax-write")
        self.assertEqual(blocked["status"], BLOCKED_UNSAFE_AUTO_PROBE)

    def raw_seed_item(self, *, callback_id: str = "ajax-public", action: str = "demo_fetch_items") -> dict:
        return {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "ajax",
            "hook_name": f"wp_ajax_nopriv_{action}",
            "callback_id": callback_id,
            "pass1_request_id": f"pass1-{callback_id}",
            "seed": {
                "method": "POST",
                "resolved_method": "POST",
                "method_status": "resolved",
                "path": "/wp-admin/admin-ajax.php",
                "body": {"action": action, "bootstrap": "preserve"},
                "query_params": {},
                "fixed_params": ["action", "bootstrap"],
                "fuzzable_params": [],
                "auth_mode": "unauth-capable",
            },
        }

    def pass1_artifact_for_raw(
        self, item: dict, *, raw_value: str = "never-write-this", include_param: bool = True
    ) -> dict:
        candidate = candidate_from_seed_item(item, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
        artifact = {
            "legacy_run_id": "legacy-1",
            "request_id": item["pass1_request_id"],
            "target_plugin": "demo-plugin",
            "canonical_identity_id": canonical_identity_id(candidate),
            "callback_id": candidate["callback_id"],
            "http_method": candidate["method"],
            "auth_variant": canonical_identity(candidate)["auth_variant"],
            "content_type": "application/x-www-form-urlencoded",
            "hook_coverage": {"executed_callbacks": {item["callback_id"]: {"callback_id": item["callback_id"]}}},
        }
        if include_param:
            artifact["request_params"] = {"body_params": {"term": raw_value}}
        return artifact

    def zend_artifact_for_raw(self, item: dict, *, source: str = "POST", name: str = "term") -> dict:
        callback = {
            "ajax-public": "Demo::fetch",
            "ajax-write": "Demo::save",
        }.get(item["callback_id"], str(item["callback_id"]))
        return {
            "schema_version": 3,
            "run_id": "legacy-1",
            "request_id": item["pass1_request_id"],
            "request_method": "POST",
            "target_loading": {"load_status": "loaded", "file_target_count": 1},
            "callback_summaries": [
                {
                    "callback": callback,
                    "unique_parameters": [
                        {
                            "source": source,
                            "path": [name],
                            "helper_depth": 0,
                            "observed_count": 1,
                        }
                    ],
                }
            ],
        }

    def test_run_enrichment_writes_only_value_free_zend_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = self.make_plugin_zip(root)
            item = self.raw_seed_item()
            summary = run_enrichment(
                plugin_zip=plugin,
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                registry=self.registry(),
                raw_seed_report={"suggested_seeds": [item]},
                pass1_artifacts=[self.pass1_artifact_for_raw(item)],
                zend_artifacts=[self.zend_artifact_for_raw(item)],
                output_root=root / "output",
            )

            output = root / "output" / "legacy-1"
            identity_id = canonical_identity_id(
                {
                    "plugin_slug": "demo-plugin",
                    "entrypoint_type": "ajax",
                    "action": "demo_fetch_items",
                    "callback_id": "ajax-public",
                    "method": "POST",
                    "auth_mode": "unauth-capable",
                }
            )
            self.assertEqual(
                {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()},
                {
                    f"seeds/{identity_id}--POST.json",
                    "zend_enriched_seeds.json",
                    "zend-enrichment-summary.json",
                    "endpoint-catalog.json",
                },
            )
            seed = json.loads((output / "seeds" / f"{identity_id}--POST.json").read_text(encoding="utf-8"))
            self.assertTrue(seed["accepted_pass1_proof"])
            self.assertTrue(seed["probe_replay_allowed"])
            self.assertTrue(seed["final_fuzz_export_allowed"])
            self.assertEqual(seed["fuzzable_params"], ["term"])
            self.assertEqual(
                seed["seed_patch"]["fixed_bootstrap"],
                [
                    {"name": "action", "provenance": "legacy_fixed_param"},
                    {"name": "bootstrap", "provenance": "legacy_fixed_param"},
                ],
            )
            self.assertNotIn("pass2_request_id", json.dumps(seed))
            self.assertNotIn("never-write-this", json.dumps(seed))
            self.assertEqual(summary["final_fuzz_export_allowed"], 1)

    def test_run_enrichment_blocks_zero_fuzz_but_continues_independent_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = self.make_plugin_zip(root)
            blocked = self.raw_seed_item(callback_id="ajax-write", action="demo_save")
            accepted = self.raw_seed_item()
            registry = self.registry()
            registry["hook_coverage"]["registered_callbacks"]["ajax-write"]["source_file"] = None
            summary = run_enrichment(
                plugin,
                "demo-plugin",
                "legacy-1",
                registry,
                {"suggested_seeds": [blocked, accepted]},
                [
                    self.pass1_artifact_for_raw(blocked, include_param=False),
                    self.pass1_artifact_for_raw(accepted),
                ],
                root / "output",
                zend_artifacts=[self.zend_artifact_for_raw(accepted)],
            )

            rows = {row["canonical_identity_id"]: row for row in summary["enriched_seeds"]}
            self.assertEqual(len(rows), 2)
            self.assertEqual(sum(row["final_fuzz_export_allowed"] for row in rows.values()), 1)
            self.assertEqual(summary["final_fuzz_export_allowed"], 1)

    def test_legacy_entrypoint_variants_keep_distinct_actions_and_seed_files(self) -> None:
        first = self.raw_seed_item()
        first["entrypoint_type"] = "ajax_unauthenticated"
        second = self.raw_seed_item(action="demo_fetch_other")
        second["entrypoint_type"] = "wp_ajax_nopriv"
        first_candidate = candidate_from_seed_item(first, plugin_slug="demo-plugin", legacy_run_id="legacy-1")
        second_candidate = candidate_from_seed_item(second, plugin_slug="demo-plugin", legacy_run_id="legacy-1")

        self.assertEqual(first_candidate["entrypoint_type"], "ajax")
        self.assertEqual(second_candidate["entrypoint_type"], "ajax")
        admin_post = self.raw_seed_item(action="demo_export")
        admin_post["entrypoint_type"] = "admin_post_authenticated"
        admin_post["hook_name"] = "admin_post_demo_export"
        admin_post["seed"]["auth_mode"] = "authenticated"
        rest = self.raw_seed_item(action="")
        rest["entrypoint_type"] = "wp_rest_route"
        rest["hook_name"] = "rest_route:demo/v1/items"
        self.assertEqual(candidate_from_seed_item(admin_post)["entrypoint_type"], "admin-post")
        self.assertEqual(candidate_from_seed_item(rest)["entrypoint_type"], "rest")
        self.assertNotEqual(canonical_identity_id(first_candidate), canonical_identity_id(second_candidate))

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = self.make_plugin_zip(root)
            summary = run_enrichment(
                plugin,
                "demo-plugin",
                "legacy-1",
                self.registry(),
                {"suggested_seeds": [first, second]},
                [self.pass1_artifact_for_raw(first), self.pass1_artifact_for_raw(second)],
                root / "output",
                zend_artifacts=[self.zend_artifact_for_raw(first), self.zend_artifact_for_raw(second)],
            )

            identities = {row["canonical_identity_id"] for row in summary["enriched_seeds"]}
            seed_files = list((root / "output" / "legacy-1" / "seeds").glob("*.json"))
            self.assertEqual(len(identities), 2)
            self.assertEqual(len(seed_files), 2)

    def test_zend_artifacts_exclude_raw_legacy_and_pass2_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            plugin = self.make_plugin_zip(root)
            item = self.raw_seed_item()
            item["pass2_request_id"] = "pass2-secret"
            item["authorization"] = "legacy-auth-secret"
            item["seed"]["body"]["token"] = "legacy-token-secret"
            artifact = self.pass1_artifact_for_raw(item, raw_value="submitted-secret")
            artifact["pass2_request_id"] = "artifact-pass2-secret"
            artifact["request_params"]["body_params"]["authorization"] = "artifact-auth-secret"

            run_enrichment(
                plugin,
                "demo-plugin",
                "legacy-1",
                self.registry(),
                {"suggested_seeds": [item]},
                [artifact],
                root / "output",
                zend_artifacts=[self.zend_artifact_for_raw(item)],
            )

            for path in (root / "output" / "legacy-1").rglob("*.json"):
                persisted = path.read_text(encoding="utf-8")
                for forbidden in (
                    "pass2_request_id",
                    "pass2-secret",
                    "artifact-pass2-secret",
                    "authorization",
                    "legacy-auth-secret",
                    "artifact-auth-secret",
                    "legacy-token-secret",
                    "submitted-secret",
                    "seed_item",
                ):
                    self.assertNotIn(forbidden, persisted, path)

    def test_run_enrichment_rejects_cross_plugin_raw_candidate_and_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = self.raw_seed_item()
            item["plugin_slug"] = "other-plugin"

            with self.assertRaisesRegex(ValueError, "RAW_CANDIDATE_PLUGIN_MISMATCH"):
                run_enrichment(
                    self.make_plugin_zip(root),
                    "demo-plugin",
                    "legacy-1",
                    self.registry(),
                    {"suggested_seeds": [item]},
                    [self.pass1_artifact_for_raw(item)],
                    root / "output",
                    zend_artifacts=[self.zend_artifact_for_raw(item)],
                )

            valid = self.raw_seed_item()
            foreign_artifact = self.pass1_artifact_for_raw(valid)
            foreign_artifact["legacy_run_id"] = "legacy-2"
            foreign_artifact["target_plugin"] = "other-plugin"
            result = run_enrichment(
                self.make_plugin_zip(root),
                "demo-plugin",
                "legacy-2",
                self.registry(),
                {"suggested_seeds": [valid]},
                [foreign_artifact],
                root / "output",
                zend_artifacts=[],
            )
            self.assertFalse(result["enriched_seeds"][0]["accepted_pass1_proof"])

    def test_pass1_correlation_rejects_mismatched_compatibility_request_id(self) -> None:
        candidate = self.pass1_candidate()
        artifact = self.pass1_artifact(candidate, compat_request_id_matches=False)

        self.assertIsNone(
            correlate_pass1_artifact(
                candidate,
                artifact,
                legacy_run_id="legacy-1",
                pass1_request_id="pass1-1",
                plugin_slug="demo-plugin",
            )
        )

    def test_uopz_captures_legacy_run_and_request_ids_from_legacy_headers(self) -> None:
        instrumentation = (
            FUZZER_DIR.parent / "web" / "instrumentation" / "hook_coverage" / "uopz_hook_wp.php"
        ).read_text(encoding="utf-8")

        self.assertIn("HTTP_X_HOOKPHUZZ_RUN_ID", instrumentation)
        self.assertIn("HTTP_X_FUZZER_COVID", instrumentation)
        self.assertIn("HTTP_X_HOOKPHUZZ_REQUEST_ID", instrumentation)
        self.assertIn("'legacy_run_id' =>", instrumentation)
        self.assertIn("'run_id' =>", instrumentation)
        self.assertNotIn("HTTP_X_ZEND_DISCOVERY_RUN_ID", instrumentation)

    def test_active_opcode_extension_reads_generated_run_header(self) -> None:
        extension = (
            FUZZER_DIR
            / "zend_discovery"
            / "extension"
            / "hookphuzz_opcode.c"
        ).read_text(encoding="utf-8")

        self.assertIn('#include "php_hookphuzz_opcode.h"', extension)
        self.assertIn("zend_module_entry hookphuzz_opcode_module_entry", extension)
        self.assertIn("HTTP_X_HOOKPHUZZ_RUN_ID", extension)
        self.assertIn('"rest_parameter_events"', extension)
        self.assertNotIn("phase9", extension.lower())

    def test_active_opcode_extension_exposes_complete_target_loading_and_event_capacities(self) -> None:
        extension_dir = FUZZER_DIR / "zend_discovery" / "extension"
        header = (extension_dir / "php_hookphuzz_opcode.h").read_text(encoding="utf-8")
        extension = (extension_dir / "hookphuzz_opcode.c").read_text(encoding="utf-8")

        self.assertIn("#define HOOKPHUZZ_MAX_TARGETS 512", header)
        self.assertIn("#define HOOKPHUZZ_OPCODE_MAX_EVENTS 65536", header)
        self.assertIn("HOOKPHUZZ_TARGET_ADDED", extension)
        self.assertIn("HOOKPHUZZ_TARGET_DUPLICATE", extension)
        self.assertIn("HOOKPHUZZ_TARGET_INVALID", extension)
        self.assertIn("HOOKPHUZZ_TARGET_CAPACITY_EXHAUSTED", extension)
        self.assertIn('add_assoc_long(&loading, "target_capacity"', extension)
        self.assertIn('add_assoc_long(&loading, "requested_target_count"', extension)
        self.assertIn('add_assoc_long(&loading, "capacity_exhausted_count"', extension)
        self.assertIn('add_assoc_zval(&loading, "loaded_callbacks"', extension)
        self.assertIn('add_assoc_long(&document, "event_capacity"', extension)
        self.assertEqual(extension.count("HOOKPHUZZ_G(requested_target_count)++;"), 2)
        self.assertIn("uint32_t requested_target_count;", header)
        self.assertIn("uint32_t target_capacity_exhausted_count;", header)
        self.assertIn("HOOKPHUZZ_G(requested_target_count) = 0;", extension)
        self.assertIn("HOOKPHUZZ_G(target_capacity_exhausted_count) = 0;", extension)
        self.assertIn(
            "hookphuzz_set_target_status((HOOKPHUZZ_G(target_rejected_count) || "
            "HOOKPHUZZ_G(target_capacity_exhausted_count))",
            extension,
        )

    def test_active_opcode_extension_fail_closes_rest_events_on_incomplete_evidence(self) -> None:
        extension = (
            FUZZER_DIR
            / "zend_discovery"
            / "extension"
            / "hookphuzz_opcode.c"
        ).read_text(encoding="utf-8")

        self.assertIn(
            "if (HOOKPHUZZ_PHASE5_G(dropped_event_count) > 0) return 0;",
            extension,
        )
        self.assertIn(
            "if (HOOKPHUZZ_G(target_callbacks_file_ini) == NULL "
            "|| HOOKPHUZZ_G(target_callbacks_file_ini)[0] == '\\0') return 1;",
            extension,
        )
        self.assertIn(
            "return HOOKPHUZZ_G(target_load_status) != NULL\n"
            "        && zend_string_equals_literal(HOOKPHUZZ_G(target_load_status), \"loaded\");",
            extension,
        )
        self.assertIn(
            "if (!hookphuzz_rest_events_export_allowed()) {\n"
            "        add_assoc_zval(document, \"rest_parameter_events\", &rest_events);\n"
            "        return;\n"
            "    }",
            extension,
        )

    def test_active_opcode_extension_tracks_wp_rest_request_params_fetch_obj(self) -> None:
        extension = (
            FUZZER_DIR
            / "zend_discovery"
            / "extension"
            / "hookphuzz_opcode.c"
        ).read_text(encoding="utf-8")

        self.assertIn("ZEND_FETCH_OBJ_R", extension)
        self.assertIn("WP_REST_Request", extension)
        self.assertIn('"bucket"', extension)
        self.assertIn('"parameter"', extension)

    def test_active_opcode_extension_propagates_provenance_across_function_returns(self) -> None:
        extension = (
            FUZZER_DIR
            / "zend_discovery"
            / "extension"
            / "hookphuzz_opcode.c"
        ).read_text(encoding="utf-8")

        self.assertIn("ZEND_RETURN", extension)
        self.assertIn("ZEND_RETURN_BY_REF", extension)
        self.assertIn("prev_execute_data", extension)
        self.assertIn("hookphuzz_propagate_return_provenance", extension)
        self.assertIn("hookphuzz_clear_provenance_for_result", extension)
        self.assertIn("hookphuzz_clear_provenance_for_opline_result", extension)
        self.assertIn("hookphuzz_release_provenance();", extension)
        self.assertIn("if (provenance == NULL)", extension)
        self.assertIn("cursor = execute_data == NULL ? NULL : execute_data->prev_execute_data", extension)
        self.assertIn("frame = &HOOKPHUZZ_G(contexts)[HOOKPHUZZ_G(context_count) - 1]", extension)
        # Accessors are followed by data, not by name. get_params() is the one exception: it builds a new
        # array, and with nothing sent no mark is left to follow.
        self.assertNotIn("get_query_params", extension)
        self.assertNotIn('"get_param"', extension)

    def test_phase2_fixture_uses_direct_post_dimension_reads(self) -> None:
        fixture = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-entrypoint-direct-fixture" / "hookphuzz-entrypoint-direct-fixture.php"
        source = fixture.read_text(encoding="utf-8")
        plugin_zip = FUZZER_DIR.parent / "web" / "applications" / "wordpress" / "_plugins" / "hookphuzz-entrypoint-direct-fixture.zip"

        self.assertIn("$_POST['name'];", source)
        self.assertIn("$_POST['age'];", source)
        self.assertIn("if ($name) {", source)
        self.assertNotIn("??", source)
        self.assertNotIn("isset($_POST", source)
        with zipfile.ZipFile(plugin_zip) as archive:
            archived = archive.read("hookphuzz-entrypoint-direct-fixture/hookphuzz-entrypoint-direct-fixture.php").decode("utf-8")
        self.assertEqual(archived.replace("\r\n", "\n"), source.replace("\r\n", "\n"))

    def test_admin_post_fixture_is_packaged_with_one_direct_post_read(self) -> None:
        fixture = FUZZER_DIR / "tests" / "fixtures" / "hp-ap" / "hp-ap.php"
        source = fixture.read_text(encoding="utf-8")
        plugin_zip = FUZZER_DIR.parent / "web" / "applications" / "wordpress" / "_plugins" / "hp-ap.zip"

        self.assertEqual(source.count("add_action("), 1)
        self.assertIn("admin_post_hookphuzz_admin_post_test", source)
        self.assertEqual(source.count('$_POST["probe"]'), 1)
        self.assertNotIn("admin_post_nopriv_", source)
        with zipfile.ZipFile(plugin_zip) as archive:
            archived = archive.read("hp-ap/hp-ap.php").decode("utf-8")
        self.assertEqual(archived.replace("\r\n", "\n"), source.replace("\r\n", "\n"))

    def test_rest_get_param_fixture_is_packaged_with_search_only_callback(self) -> None:
        fixture = (
            FUZZER_DIR
            / "tests"
            / "fixtures"
            / "hookphuzz-rest-get-param-fixture"
            / "hookphuzz-rest-get-param-fixture.php"
        )
        plugin_zip = FUZZER_DIR.parent / "web" / "applications" / "wordpress" / "_plugins" / "hookphuzz-rest-get-param-fixture.zip"
        source = fixture.read_text(encoding="utf-8")

        self.assertIn("get_param('search')", source)
        self.assertIn("get_query_params()['search']", source)
        self.assertIn("get_param('filters')['name']", source)
        self.assertNotIn("params['POST']['email']", source)
        self.assertNotIn("params['JSON']['name']", source)
        self.assertNotIn("params['URL']['id']", source)
        self.assertNotIn("get_param('mode')", source)
        self.assertIn("normal_array()['GET']['search']", source)
        self.assertIn("$foo->params['GET']['search']", source)
        self.assertIn("$array['GET']['search']", source)
        self.assertIn("register_rest_route('hookphuzz/v1', '/probe'", source)
        self.assertIn("register_rest_route('hookphuzz/v1', '/query-params'", source)
        self.assertIn("register_rest_route('hookphuzz/v1', '/nested-param'", source)
        self.assertNotIn("register_rest_route('hookphuzz/v1', '/form'", source)
        self.assertNotIn("register_rest_route('hookphuzz/v1', '/json'", source)
        self.assertNotIn("register_rest_route('hookphuzz/v1', '/item/(?P<id>\\\\d+)'", source)
        with zipfile.ZipFile(plugin_zip) as archive:
            self.assertTrue(all("\\" not in entry.filename for entry in archive.infolist()))
            self.assertIn("hookphuzz-rest-get-param-fixture/", archive.namelist())
            self.assertTrue(all(entry.create_system == 3 for entry in archive.infolist()))
            archived = archive.read(
                "hookphuzz-rest-get-param-fixture/hookphuzz-rest-get-param-fixture.php"
            ).decode("utf-8")
        self.assertEqual(archived.replace("\r\n", "\n"), source.replace("\r\n", "\n"))

    def test_convergence_identity_and_diff_keep_only_new_runtime_parameters(self) -> None:
        name = {
            "name": "name",
            "path": ["name"],
            "source": "POST",
            "location": "form",
            "helper_depth": 0,
            "observed_count": 1,
            "evidence_kind": "zend_runtime",
            "fuzzable": True,
            "canonical_callback": "Demo::fetch",
        }
        age = {**name, "name": "age", "path": ["age"]}

        self.assertEqual(canonical_runtime_parameter_identity(name), ("POST", ("name",)))
        first = advance_convergence_state([], [name, name])
        second = advance_convergence_state(first["known_parameters"], [name, age])

        self.assertEqual([item["name"] for item in first["new_parameters"]], ["name"])
        self.assertEqual([item["name"] for item in second["new_parameters"]], ["age"])
        self.assertEqual([item["name"] for item in second["known_parameters"]], ["name", "age"])

    def test_convergence_ignores_non_runtime_parameter_provenance(self) -> None:
        static = {
            "name": "age",
            "path": ["age"],
            "source": "POST",
            "location": "form",
            "helper_depth": 0,
            "observed_count": 1,
            "evidence_kind": "static_regex",
            "fuzzable": True,
        }

        result = advance_convergence_state([], [static])

        self.assertEqual(result["new_parameters"], [])
        self.assertEqual(result["known_parameters"], [])

    def test_convergence_state_prunes_nested_runtime_parent_when_leaf_is_observed(self) -> None:
        parent = {
            "name": "filters", "path": ["filters"], "source": "REST_QUERY", "location": "query",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
            "fuzzable": True, "canonical_callback": "Demo::list_items",
        }
        leaf = {**parent, "name": "filters[name]", "path": ["filters[name]"]}

        result = advance_convergence_state([], [parent, leaf])

        self.assertEqual([item["name"] for item in result["new_parameters"]], ["filters[name]"])
        self.assertEqual([item["name"] for item in result["known_parameters"]], ["filters[name]"])

    def test_convergence_materializes_rest_json_parameter_with_json_content_type(self) -> None:
        raw = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "seed": {
                "path": "/wp-json/demo/v1/items",
                "method": "POST",
                "auth_mode": "nopriv",
                "body": {},
                "query_params": {},
                "headers": {},
                "fixed_params": [],
            },
        }
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        parameter = {
            "name": "filters", "path": ["filters"], "source": "REST_JSON", "location": "json",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
            "fuzzable": True, "canonical_callback": "Demo::list_items",
        }

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[parameter],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["body"]["filters"], "FUZZ")
        self.assertEqual(seed["headers"]["Content-Type"], "application/json")
        self.assertEqual(seed["input_params"][0]["source"], "JSON")
        self.assertEqual(seed["input_params"][0]["evidence_kind"], "zend_rest_runtime")

    def test_convergence_materializes_rest_query_and_form_without_json_header(self) -> None:
        raw = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "seed": {
                "path": "/wp-json/demo/v1/items",
                "method": "POST",
                "auth_mode": "nopriv",
                "body": {},
                "query_params": {},
                "headers": {},
                "fixed_params": [],
            },
        }
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        query = {
            "name": "page", "path": ["page"], "source": "REST_QUERY", "location": "query",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
            "fuzzable": True, "canonical_callback": "Demo::list_items",
        }
        form = {**query, "name": "term", "path": ["term"], "source": "REST_FORM", "location": "form"}

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[query, form],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["query_params"]["page"], "FUZZ")
        self.assertEqual(seed["body"]["term"], "FUZZ")
        self.assertNotIn("Content-Type", seed["headers"])
        self.assertEqual([param["source"] for param in seed["input_params"]], ["GET", "POST"])

    def test_convergence_materializes_request_runtime_form_parameter_without_static_input(self) -> None:
        raw = self.raw_seed_item()
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        parameter = {
            "name": "post_type", "path": ["post_type"], "source": "POST", "location": "form",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
            "fuzzable": True, "canonical_callback": "Demo::fetch",
        }

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[parameter],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["body"]["post_type"], "FUZZ")
        self.assertEqual(seed["fuzzable_params"], ["post_type"])
        self.assertEqual(seed["input_params"], [{
            "name": "post_type",
            "path": ["post_type"],
            "source": "POST",
            "location": "form",
            "fuzzable": True,
            "evidence_kind": "zend_runtime",
        }])

    def test_convergence_materializes_nested_rest_query_leaf_without_parent(self) -> None:
        raw = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/items",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/items",
            "callback_id": "rest-items",
            "seed": {
                "path": "/wp-json/demo/v1/items",
                "method": "GET",
                "auth_mode": "nopriv",
                "body": {},
                "query_params": {"filters": "FUZZ"},
                "headers": {},
                "fixed_params": [],
            },
        }
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        parent = {
            "name": "filters", "path": ["filters"], "source": "REST_QUERY", "location": "query",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
            "fuzzable": True, "canonical_callback": "Demo::list_items",
        }
        leaf = {**parent, "name": "filters[name]", "path": ["filters[name]"]}

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[parent, leaf],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["query_params"], {"filters[name]": "FUZZ"})
        self.assertEqual(seed["fuzzable_params"], ["filters[name]"])
        self.assertEqual(seed["input_params"], [{
            "name": "filters[name]",
            "path": ["filters[name]"],
            "source": "GET",
            "location": "query",
            "fuzzable": True,
            "evidence_kind": "zend_rest_runtime",
        }])

    def test_convergence_keeps_rest_url_parameter_in_path_not_query(self) -> None:
        raw = {
            "plugin_slug": "demo-plugin",
            "entrypoint_type": "rest",
            "namespace": "demo/v1",
            "route_pattern": "/item/(?P<id>\\d+)",
            "endpoint_definition_index": 0,
            "materialized_route": "/wp-json/demo/v1/item/1",
            "callback_id": "rest-item",
            "seed": {
                "path": "/wp-json/demo/v1/item/1",
                "method": "GET",
                "auth_mode": "nopriv",
                "body": {},
                "query_params": {},
                "headers": {},
                "fixed_params": [],
            },
        }
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        parameter = {
            "name": "id", "path": ["id"], "source": "REST_URL", "location": "path",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_rest_runtime",
            "fuzzable": True, "canonical_callback": "Demo::get_item",
        }

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[parameter],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["path"], "/wp-json/demo/v1/item/1")
        self.assertEqual(seed["query_params"], {})
        self.assertEqual(seed["body"], {})
        self.assertEqual(seed["input_params"], [{
            "name": "id",
            "path": ["id"],
            "source": "URL",
            "location": "path",
            "fuzzable": True,
            "evidence_kind": "zend_rest_runtime",
        }])

    def test_convergence_materializes_only_known_runtime_parameters_into_seed(self) -> None:
        raw = self.raw_seed_item()
        candidate_key = canonical_identity_id(candidate_from_seed_item(raw, plugin_slug="demo-plugin"))
        name = {
            "name": "name", "path": ["name"], "source": "POST", "location": "form",
            "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
            "fuzzable": True, "canonical_callback": "Demo::fetch",
        }
        age = {**name, "name": "age", "path": ["age"]}

        result = materialize_convergence_seeds(
            {"suggested_seeds": [raw]},
            plugin_slug="demo-plugin",
            candidate_key=candidate_key,
            known_parameters=[name, age],
        )

        seed = result["suggested_seeds"][0]["seed"]
        self.assertEqual(seed["body"]["action"], raw["seed"]["body"]["action"])
        self.assertEqual(seed["body"]["name"], "FUZZ")
        self.assertEqual(seed["body"]["age"], "FUZZ")
        self.assertEqual(seed["fuzzable_params"], ["name", "age"])
        self.assertTrue(all(item["evidence_kind"] == "zend_runtime" for item in seed["input_params"]))

    def test_convergence_iteration_uses_only_the_matched_current_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = self.raw_seed_item()
            item["pass1_request_id"] = "request-0"
            uopz = self.pass1_artifact_for_raw(item)
            zend = self.zend_artifact_for_raw(item, name="name")
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                "seed_variant_id": "", "callback_reached": True, "matched_artifact": "request-0.json",
            }]}
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "request-0.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / "request-0.json").write_text(json.dumps(zend), encoding="utf-8")
            extra = json.loads(json.dumps(item))
            extra["hook_name"] = "wp_ajax_other"
            extra["callback_id"] = "other-callback"

            result = converge_iteration(
                raw_report={"suggested_seeds": [item, extra]}, pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=prepare_callback_registry(self.registry(), "demo-plugin"),
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
            )

            self.assertEqual(result["status"], "CONTINUE")
            self.assertEqual(result["request_id"], "request-0")
            self.assertEqual([row["name"] for row in result["new_parameters"]], ["name"])
            merged_seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertNotIn("name", merged_seed["body"])
            self.assertEqual(merged_seed["fuzzable_params"], [])

    def test_branch_transition_keeps_target_callback_proof_separate_from_guard_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            first = self.raw_seed_item()
            second = copy.deepcopy(first)
            first["pass1_request_id"] = "branch-guard"
            second["pass1_request_id"] = "branch-body"
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()

            first_uopz = self.pass1_artifact_for_raw(first)
            first_uopz["request_params"] = {"body_params": {"guard_value": "probe"}}
            first_zend = self.zend_artifact_for_raw(first, name="guard_value")
            first_zend["callback_summaries"][0]["unique_parameters"][0]["access_forms"] = ["empty"]
            first_zend["events"] = [{
                "source": "POST", "path": ["guard_value"], "operation": "empty",
                "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0},
            }]

            second_uopz = self.pass1_artifact_for_raw(second)
            second_uopz["request_params"] = {"body_params": {"body_candidate": "probe"}}
            second_zend = self.zend_artifact_for_raw(second, name="body_candidate")
            second_zend["callback_summaries"].append({
                "callback": "Demo::bootstrap",
                "unique_parameters": [{
                    "source": "POST", "path": ["guard_value"], "helper_depth": 0,
                    "observed_count": 1, "access_forms": ["read"],
                }],
            })
            second_zend["events"] = [
                {
                    "source": "POST", "path": ["body_candidate"], "operation": "read",
                    "callback_context": {"attributed": True, "root_callback": "Demo::fetch", "depth": 0},
                },
                {
                    "source": "POST", "path": ["guard_value"], "operation": "read",
                    "callback_context": {"attributed": True, "root_callback": "Demo::bootstrap", "depth": 0},
                },
            ]
            (uopz_dir / "branch-guard.json").write_text(json.dumps(first_uopz), encoding="utf-8")
            (zend_dir / "branch-guard.json").write_text(json.dumps(first_zend), encoding="utf-8")
            (uopz_dir / "branch-body.json").write_text(json.dumps(second_uopz), encoding="utf-8")
            (zend_dir / "branch-body.json").write_text(json.dumps(second_zend), encoding="utf-8")

            registry = prepare_callback_registry(self.registry(), "demo-plugin")
            first_result = converge_iteration(
                raw_report={"suggested_seeds": [first]},
                pass_run_summary={"legacy_run_id": "legacy-1", "runs": [{
                    "hook_name": first["hook_name"], "callback_id": first["callback_id"],
                    "seed_variant_id": "", "callback_reached": True,
                    "matched_artifact": "branch-guard.json",
                }]},
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=registry, plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
            )
            second_result = converge_iteration(
                raw_report={"suggested_seeds": [second]},
                pass_run_summary={"legacy_run_id": "legacy-1", "runs": [{
                    "hook_name": second["hook_name"], "callback_id": second["callback_id"],
                    "seed_variant_id": "", "callback_reached": True,
                    "matched_artifact": "branch-body.json",
                }]},
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=registry, plugin_slug="demo-plugin", legacy_run_id="legacy-1",
                known_state={"known_parameters": first_result["known_parameters"]},
            )

            self.assertEqual(first_result["new_parameters"][0]["name"], "guard_value")
            self.assertEqual([row["name"] for row in second_result["observed_parameters"]], ["body_candidate"])
            # A read attributed to another callback never proves the target field.
            self.assertEqual([row["name"] for row in second_result["unobserved_known_parameters"]], ["guard_value"])
            self.assertEqual(second_result["missing_parameters"], [])
            self.assertEqual(second_result["status"], "CONTINUE")
            self.assertEqual({row["name"] for row in second_result["known_parameters"]}, {"guard_value", "body_candidate"})

    def test_convergence_iteration_probes_correlated_get_param_names_before_converging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:demo/v1/items",
                "callback_id": "rest-items",
                "namespace": "demo/v1",
                "route": "/demo/v1/items",
                "seed": {
                    "method": "GET",
                    "resolved_method": "GET",
                    "method_status": "resolved",
                    "path": "/wp-json/demo/v1/items",
                    "query_params": {},
                    "body": {},
                    "fixed_params": [],
                    "fuzzable_params": [],
                    "input_params": [],
                    "auth_mode": "unauth-capable",
                },
            }
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"],
                "callback_id": item["callback_id"],
                "seed_variant_id": "",
                "callback_reached": True,
                "matched_artifact": "request-rest.json",
            }]}
            uopz = {
                "legacy_run_id": "legacy-1",
                "request_id": "request-rest",
                "target_plugin": "demo-plugin",
                "compat_request_id_matches": True,
                "http_method": "GET",
                "endpoint": "REST:/demo/v1/items",
                "hook_coverage": {
                    "executed_callbacks": {"rest-items": {"callback_id": "rest-items"}},
                    "registered_callbacks": {"rest-items": {
                        "callback_id": "rest-items", "argument_definitions": {"per_page": {"type": "integer"}},
                    }},
                },
                "request_params": {"query_params": {"rest_route": "/demo/v1/items"}},
                "rest_parameter_events": [
                    {"accessor": "WP_REST_Request::get_param", "name": "per_page"},
                    {"accessor": "WP_REST_Request::get_param", "name": "search"},
                ],
            }
            zend = {
                "schema_version": 4,
                "run_id": "legacy-1",
                "request_id": "request-rest",
                "method": "GET",
                "target_loading": {
                    "load_status": "loaded",
                    "file_target_count": 1,
                    "loaded_callbacks": ["Demo_REST::get_items"],
                    "rejected_count": 0,
                    "capacity_exhausted_count": 0,
                },
                "rest_parameter_events": [],
            }
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "request-rest.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / "request-rest.json").write_text(json.dumps(zend), encoding="utf-8")

            result = converge_iteration(
                raw_report={"suggested_seeds": [item]},
                pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir,
                zend_events_dir=zend_dir,
                registry={
                    "schema_version": 1,
                    "callback_map": {"rest-items": "Demo_REST::get_items"},
                    "registrations": [],
                },
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
            )

            seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertEqual(result["status"], "CONTINUE")
            self.assertEqual(result["probe_parameter_names"], ["per_page", "search"])
            # The online-linked coordinator only sends what pending_probes lists. This one request carries
            # every name, so a second row would only repeat it and take the campaign back to the parent.
            self.assertEqual([
                (row["name"], row["source"], row["location"], row["request_id"], row["canonical_callback"],
                 row["request_method"]) for row in result["pending_probes"]
            ], [("per_page", "REST_QUERY", "query", "request-rest", "Demo_REST::get_items", "GET")])
            self.assertTrue(seed["probe_variant"])
            self.assertEqual(seed["query_params"], {"per_page": "1", "search": "probe"})
            self.assertEqual(seed["fuzzable_params"], [])

    def follow_rest_probes(self, plugin, method: str = "GET") -> list[tuple[list[str], list[str], bool]]:
        """Send v0 and every REST probe it leads to; return (sent, proven, nested) for each probe.

        ``plugin(sent)`` lists the get_params() keys the callback guards. "=name" is a key the
        plugin has just written itself, so it proves nothing even when the request sent it.
        """
        item = {
            "plugin_slug": "demo-plugin", "entrypoint_type": "rest_route",
            "hook_name": "rest_route:demo/v1/items", "callback_id": "rest-items",
            "namespace": "demo/v1", "route": "/demo/v1/items",
            "seed": {
                "method": method, "resolved_method": method, "method_status": "resolved",
                "path": "/wp-json/demo/v1/items", "query_params": {}, "body": {},
                "fixed_params": [], "fuzzable_params": [], "input_params": [], "auth_mode": "unauth-capable",
            },
        }
        seed_bucket, request_bucket = ("query_params", "query_params") if method == "GET" else ("body", "body_params")
        rounds: list[tuple[list[str], list[str], bool]] = []
        nested = None
        for number in range(10):
            sent = item["seed"][seed_bucket]
            with tempfile.TemporaryDirectory() as tmp_dir:
                root, name = Path(tmp_dir), f"request-{number}.json"
                uopz_dir, zend_dir = root / "uopz", root / "zend"
                uopz_dir.mkdir()
                zend_dir.mkdir()
                (uopz_dir / name).write_text(json.dumps({
                    "legacy_run_id": "legacy-1", "request_id": Path(name).stem, "target_plugin": "demo-plugin",
                    "compat_request_id_matches": True, "http_method": method, "endpoint": "REST:/demo/v1/items",
                    "hook_coverage": {"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
                    "request_params": {"query_params": {"rest_route": "/demo/v1/items"}, request_bucket: sent},
                }), encoding="utf-8")
                (zend_dir / name).write_text(json.dumps({
                    "schema_version": 4, "run_id": "legacy-1", "request_id": Path(name).stem, "method": method,
                    "target_loading": {
                        "load_status": "loaded", "file_target_count": 1, "loaded_callbacks": ["Demo::list_items"],
                        "rejected_count": 0, "capacity_exhausted_count": 0,
                    },
                    "rest_parameter_events": [],
                    "events": [
                        self.rest_guard([method if key in sent else "ANY", key.lstrip("=")], operation="empty")
                        for key in plugin(sent)
                    ],
                }), encoding="utf-8")
                result = converge_iteration(
                    raw_report={"suggested_seeds": [item]},
                    pass_run_summary={"legacy_run_id": "legacy-1", "runs": [{
                        "hook_name": item["hook_name"], "callback_id": "rest-items", "seed_variant_id": "",
                        "callback_reached": True, "matched_artifact": name,
                    }]},
                    pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                    registry={"schema_version": 1, "callback_map": {"rest-items": "Demo::list_items"}, "registrations": []},
                    plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
                )
            proven = sorted(row["name"] for row in result["observed_parameters"] if row["fuzzable"])
            if number:
                rounds.append((sorted(sent), proven, nested))
            if not result["pending_probes"] or number and not proven:  # the coordinator drops a probe that proved nothing
                return rounds
            [row] = result["pending_probes"]
            self.assertNotIn(row["name"], proven)
            nested = row.get("nested") is True
            [item] = result["merged_suggested_seeds"]["suggested_seeds"]
            self.assertEqual(sorted(item["probe_request"]["parameters"]), sorted(item["seed"][seed_bucket]))
        self.fail(f"REST probes never stopped: {rounds}")

    def test_rest_names_hidden_by_other_names_get_a_request_of_their_own(self) -> None:
        # LearnPress: "popular" writes order_by, and only without it the callback reads "orderby".
        def plugin(sent):
            yield "popular"
            if "popular" not in sent:
                yield "orderby"
            yield "search"
            yield "=c_search" if "search" in sent else "c_search"
            yield "=return_type"

        self.assertEqual(self.follow_rest_probes(plugin), [
            (["c_search", "orderby", "popular", "return_type", "search"], ["popular", "search"], False),
            (["c_search", "orderby", "return_type"], ["c_search", "orderby"], False),
            # The plugin always writes this key: one last request, no parameter, and the search ends.
            (["return_type"], [], False),
        ])

    def test_rest_name_behind_another_name_is_probed_together_with_it(self) -> None:
        # if (!empty($params['page'])) { if (!empty($params['sort'])) { if (!empty($params['dir'])) ... } }
        def plugin(sent):
            for name in ("page", "sort", "dir"):
                yield name
                if name not in sent:
                    return

        for method in ("GET", "POST"):
            with self.subTest(method=method):
                self.assertEqual(self.follow_rest_probes(plugin, method), [
                    (["page"], ["page"], False),
                    (["page", "sort"], ["page", "sort"], True),
                    (["dir", "page", "sort"], ["dir", "page", "sort"], True),
                ])

    def test_rest_probe_that_proves_every_name_needs_no_other_request(self) -> None:
        self.assertEqual(self.follow_rest_probes(lambda sent: ["page", "sort"]), [
            (["page", "sort"], ["page", "sort"], False),
        ])

    def test_convergence_iteration_still_probes_when_only_a_route_default_was_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:demo/v1/items",
                "callback_id": "rest-items",
                "namespace": "demo/v1",
                "route": "/demo/v1/items",
                "seed": {
                    "method": "GET",
                    "resolved_method": "GET",
                    "method_status": "resolved",
                    "path": "/wp-json/demo/v1/items",
                    "query_params": {},
                    "body": {},
                    "fixed_params": [],
                    "fuzzable_params": [],
                    "input_params": [],
                    "auth_mode": "unauth-capable",
                },
            }
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"],
                "callback_id": item["callback_id"],
                "seed_variant_id": "",
                "callback_reached": True,
                "matched_artifact": "request-rest.json",
            }]}
            uopz = {
                "legacy_run_id": "legacy-1",
                "request_id": "request-rest",
                "target_plugin": "demo-plugin",
                "compat_request_id_matches": True,
                "http_method": "GET",
                "endpoint": "REST:/demo/v1/items",
                "hook_coverage": {
                    "executed_callbacks": {"rest-items": {"callback_id": "rest-items"}},
                    "registered_callbacks": {"rest-items": {
                        "callback_id": "rest-items", "argument_definitions": {"per_page": {"type": "integer"}},
                    }},
                },
                "request_params": {"query_params": {"rest_route": "/demo/v1/items"}},
                "rest_parameter_events": [
                    {"accessor": "WP_REST_Request::get_param", "name": "per_page"},
                    {"accessor": "WP_REST_Request::get_param", "name": "search"},
                ],
            }
            zend = {
                "schema_version": 4,
                "run_id": "legacy-1",
                "request_id": "request-rest",
                "method": "GET",
                "target_loading": {
                    "load_status": "loaded",
                    "file_target_count": 1,
                    "loaded_callbacks": ["Demo_REST::get_items"],
                    "rejected_count": 0,
                    "capacity_exhausted_count": 0,
                },
                # The request sent nothing, so get_param("per_page") fell back to the route's own default.
                "rest_parameter_events": [{
                    "source": "REST", "bucket": "defaults", "parameter": "per_page", "path": ["defaults", "per_page"],
                    "callback": "Demo_REST::get_items", "observed_count": 1,
                }],
            }
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "request-rest.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / "request-rest.json").write_text(json.dumps(zend), encoding="utf-8")

            result = converge_iteration(
                raw_report={"suggested_seeds": [item]},
                pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir,
                zend_events_dir=zend_dir,
                registry={
                    "schema_version": 1,
                    "callback_map": {"rest-items": "Demo_REST::get_items"},
                    "registrations": [],
                },
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
            )

            seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertEqual(result["status"], "CONTINUE")
            self.assertEqual(result["probe_parameter_names"], ["per_page", "search"])
            # The online-linked coordinator only sends what pending_probes lists. This one request carries
            # every name, so a second row would only repeat it and take the campaign back to the parent.
            self.assertEqual([
                (row["name"], row["source"], row["location"], row["request_id"], row["canonical_callback"],
                 row["request_method"]) for row in result["pending_probes"]
            ], [("per_page", "REST_QUERY", "query", "request-rest", "Demo_REST::get_items", "GET")])
            self.assertTrue(seed["probe_variant"])
            self.assertEqual(seed["query_params"], {"per_page": "1", "search": "probe"})
            self.assertEqual(seed["fuzzable_params"], [])

    def test_convergence_iteration_probes_correlated_post_get_param_names_before_converging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:demo/v1/items",
                "callback_id": "rest-items",
                "namespace": "demo/v1",
                "route": "/demo/v1/items",
                "seed": {
                    "method": "POST",
                    "resolved_method": "POST",
                    "method_status": "resolved",
                    "path": "/wp-json/demo/v1/items",
                    "query_params": {},
                    "body": {},
                    "fixed_params": [],
                    "fuzzable_params": [],
                    "input_params": [],
                    "auth_mode": "unauth-capable",
                },
            }
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"],
                "callback_id": item["callback_id"],
                "seed_variant_id": "",
                "callback_reached": True,
                "matched_artifact": "request-rest-post.json",
            }]}
            uopz = {
                "legacy_run_id": "legacy-1",
                "request_id": "request-rest-post",
                "target_plugin": "demo-plugin",
                "compat_request_id_matches": True,
                "http_method": "POST",
                "endpoint": "REST:/demo/v1/items",
                "hook_coverage": {"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
                "request_params": {
                    "query_params": {"rest_route": "/demo/v1/items"},
                    "body_params": [],
                },
                "rest_parameter_events": [
                    {"accessor": "WP_REST_Request::get_param", "name": "id"},
                    {"accessor": "WP_REST_Request::get_param", "name": "context"},
                ],
            }
            zend = {
                "schema_version": 4,
                "run_id": "legacy-1",
                "request_id": "request-rest-post",
                "method": "POST",
                "target_loading": {
                    "load_status": "loaded",
                    "file_target_count": 1,
                    "loaded_callbacks": ["Demo_REST::get_items"],
                    "rejected_count": 0,
                    "capacity_exhausted_count": 0,
                },
                "rest_parameter_events": [],
            }
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "request-rest-post.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / "request-rest-post.json").write_text(json.dumps(zend), encoding="utf-8")

            result = converge_iteration(
                raw_report={"suggested_seeds": [item]},
                pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir,
                zend_events_dir=zend_dir,
                registry={
                    "schema_version": 1,
                    "callback_map": {"rest-items": "Demo_REST::get_items"},
                    "registrations": [],
                },
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
            )

            seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertEqual(result["status"], "CONTINUE")
            self.assertEqual(result["probe_parameter_names"], ["id", "context"])
            self.assertEqual(
                [(row["name"], row["source"], row["location"]) for row in result["pending_probes"]],
                [("id", "REST_FORM", "form")],
            )
            self.assertTrue(seed["probe_variant"])
            self.assertEqual(seed["body"], {"id": "probe", "context": "probe"})
            self.assertEqual(seed["content_type"], "application/x-www-form-urlencoded")
            self.assertEqual(seed["fuzzable_params"], [])

    def test_convergence_iteration_filters_multi_candidate_input_by_candidate_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            first = self.raw_seed_item(callback_id="ajax-public", action="demo_fetch_items")
            second = self.raw_seed_item(callback_id="ajax-write", action="demo_save_items")
            first["pass1_request_id"] = "request-first"
            second["pass1_request_id"] = "request-second"
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            for item, name in ((first, "name"), (second, "title")):
                artifact_name = f"{item['pass1_request_id']}.json"
                (uopz_dir / artifact_name).write_text(json.dumps(self.pass1_artifact_for_raw(item)), encoding="utf-8")
                (zend_dir / artifact_name).write_text(json.dumps(self.zend_artifact_for_raw(item, name=name)), encoding="utf-8")
            summary = {"legacy_run_id": "legacy-1", "runs": [
                {
                    "hook_name": first["hook_name"], "callback_id": first["callback_id"],
                    "seed_variant_id": "", "callback_reached": True, "matched_artifact": "request-first.json",
                },
                {
                    "hook_name": second["hook_name"], "callback_id": second["callback_id"],
                    "seed_variant_id": "", "callback_reached": True, "matched_artifact": "request-second.json",
                },
            ]}
            second_key = canonical_identity_id(candidate_from_seed_item(second, plugin_slug="demo-plugin", legacy_run_id="legacy-1"))

            result = converge_iteration(
                raw_report={"suggested_seeds": [first, second]}, pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=prepare_callback_registry(self.registry(), "demo-plugin"),
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": []},
                candidate_key=second_key,
            )

            self.assertEqual(result["candidate_key"], second_key)
            self.assertEqual(result["request_id"], "request-second")
            self.assertEqual([row["name"] for row in result["new_parameters"]], ["title"])
            self.assertEqual(len(result["merged_suggested_seeds"]["suggested_seeds"]), 1)

    def test_build_enrichment_inputs_and_targets_keep_rest_probe_variants_separate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            form = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:learnpress/v1/items",
                "callback_id": "rest-items",
                "route": "/learnpress/v1/items",
                "namespace": "learnpress/v1",
                "endpoint_definition_index": 0,
                "seed": {
                    "seed_variant_id": "rest_probe_form_id",
                    "method": "POST",
                    "resolved_method": "POST",
                    "method_status": "resolved",
                    "path": "/wp-json/learnpress/v1/items",
                    "body": {"id": 1},
                    "query_params": {},
                    "fixed_params": ["id"],
                    "fuzzable_params": [],
                    "auth_mode": "unauth-capable",
                },
            }
            jsn = json.loads(json.dumps(form))
            jsn["seed"]["seed_variant_id"] = "rest_probe_json_id"
            jsn["seed"]["headers"] = {"Content-Type": "application/json"}

            pass1_summary = {
                "runs": [
                    {
                        "hook_name": form["hook_name"],
                        "callback_id": form["callback_id"],
                        "seed_variant_id": "rest_probe_form_id",
                        "callback_reached": True,
                        "matched_artifact": "request-form.json",
                    },
                    {
                        "hook_name": jsn["hook_name"],
                        "callback_id": jsn["callback_id"],
                        "seed_variant_id": "rest_probe_json_id",
                        "callback_reached": True,
                        "matched_artifact": "request-json.json",
                    },
                ]
            }
            artifacts_dir = root / "artifacts"
            artifacts_dir.mkdir()
            (artifacts_dir / "request-form.json").write_text(
                json.dumps({"request_id": "request-form", "hook_coverage": {"executed_callbacks": {"rest-items": {}}}}),
                encoding="utf-8",
            )
            (artifacts_dir / "request-json.json").write_text(
                json.dumps({"request_id": "request-json", "hook_coverage": {"executed_callbacks": {"rest-items": {}}}}),
                encoding="utf-8",
            )

            raw_copy, matched_artifacts = build_enrichment_inputs(
                {"suggested_seeds": [form, jsn]},
                pass1_summary,
                artifacts_dir,
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
            )

            self.assertEqual(
                [item["seed"]["seed_variant_id"] for item in raw_copy["suggested_seeds"]],
                ["rest_probe_form_id", "rest_probe_json_id"],
            )
            self.assertEqual(
                [item["pass1_request_id"] for item in raw_copy["suggested_seeds"]],
                ["request-form", "request-json"],
            )
            self.assertEqual([artifact["request_id"] for artifact in matched_artifacts], ["request-form", "request-json"])

            targets = list_convergence_targets(
                {"suggested_seeds": [form, jsn]},
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                generated_summary={"generated": pass1_summary["runs"]},
            )
            self.assertEqual(len(targets), 2)
            self.assertNotEqual(targets[0]["candidate_key"], targets[1]["candidate_key"])

    def test_convergence_iteration_accepts_variant_key_and_callback_reached_application_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            probe = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:learnpress/v1/items",
                "callback_id": "rest-items",
                "route": "/learnpress/v1/items",
                "namespace": "learnpress/v1",
                "endpoint_definition_index": 0,
                "probe_request": {
                    "parameter": "id",
                    "location": "form",
                    "content_type": "application/x-www-form-urlencoded",
                    "schema_type": "integer",
                    "candidate_value_redacted": True,
                },
                "seed": {
                    "seed_variant_id": "rest_probe_form_id",
                    "probe_variant": True,
                    "method": "POST",
                    "resolved_method": "POST",
                    "method_status": "resolved",
                    "path": "/wp-json/learnpress/v1/items",
                    "body": {"id": "redacted"},
                    "query_params": {},
                    "fixed_params": ["id"],
                    "fuzzable_params": [],
                    "auth_mode": "unauth-capable",
                },
            }
            candidate_key = canonical_identity_id(candidate_from_seed_item(probe, plugin_slug="demo-plugin", legacy_run_id="legacy-1")) + "::rest_probe_form_id"
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            uopz = {
                "legacy_run_id": "legacy-1",
                "request_id": "request-form",
                "target_plugin": "demo-plugin",
                "canonical_identity_id": canonical_identity_id(candidate_from_seed_item(probe, plugin_slug="demo-plugin", legacy_run_id="legacy-1")),
                "callback_id": "rest-items",
                "http_method": "POST",
                "auth_variant": canonical_identity(candidate_from_seed_item(probe, plugin_slug="demo-plugin", legacy_run_id="legacy-1"))["auth_variant"],
                "compat_request_id_matches": True,
                "hook_coverage": {"executed_callbacks": {"rest-items": {"callback_id": "rest-items"}}},
                "request_params": {"body_params": {"id": "redacted"}},
            }
            zend = {
                "schema_version": 3,
                "run_id": "legacy-1",
                "request_id": "request-form",
                "request_method": "POST",
                "target_loading": {
                    "load_status": "loaded",
                    "file_target_count": 1,
                    "loaded_callbacks": ["Demo::list_items"],
                    "duplicate_count": 1,
                    "rejected_count": 0,
                    "capacity_exhausted_count": 0,
                },
                "rest_parameter_events": [
                    {
                        "callback": "Demo::list_items",
                        "source": "REST",
                        "bucket": "POST",
                        "path": ["POST", "id"],
                        "parameter": "id",
                        "observed_count": 1,
                        "namespace": "learnpress/v1",
                        "route_pattern": "/learnpress/v1/items",
                        "materialized_route": "/wp-json/learnpress/v1/items",
                        "endpoint_definition_index": 0,
                        "method": "POST",
                    }
                ],
            }
            (uopz_dir / "request-form.json").write_text(json.dumps(uopz), encoding="utf-8")
            (zend_dir / "request-form.json").write_text(json.dumps(zend), encoding="utf-8")
            pass_summary = {
                "legacy_run_id": "legacy-1",
                "runs": [
                    {
                        "hook_name": probe["hook_name"],
                        "callback_id": probe["callback_id"],
                        "seed_variant_id": "rest_probe_form_id",
                        "callback_reached": True,
                        "matched_artifact": "request-form.json",
                        "status_code": 500,
                        "validation_status": "application_error",
                    }
                ],
            }

            result = converge_iteration(
                raw_report={"suggested_seeds": [probe]},
                pass_run_summary=pass_summary,
                pass_artifacts_dir=uopz_dir,
                zend_events_dir=zend_dir,
                registry={
                    "schema_version": 1,
                    "callback_map": {"rest-items": "Demo::list_items"},
                    "registrations": [
                        {
                            "callback": "Demo::list_items",
                            "canonical_callback": "Demo::list_items",
                            "callback_type": "static_method",
                        }
                    ],
                },
                plugin_slug="demo-plugin",
                legacy_run_id="legacy-1",
                known_state={"known_parameters": []},
                candidate_key=candidate_key,
            )

            self.assertEqual(result["candidate_key"], candidate_key)
            self.assertIn(result["status"], {"CONTINUE", "CONVERGED"})
            self.assertEqual(result["request_id"], "request-form")
            merged_seed = result["merged_suggested_seeds"]["suggested_seeds"][0]["seed"]
            self.assertEqual(merged_seed["body"]["id"], "FUZZ")
            self.assertEqual(merged_seed["fuzzable_params"], ["id"])
            self.assertNotIn("id", merged_seed["fixed_params"])

    def test_combine_final_seed_reports_blocks_ambiguous_rest_probe_locations_and_redacts_probe_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            shared = {
                "plugin_slug": "demo-plugin",
                "entrypoint_type": "rest_route",
                "hook_name": "rest_route:learnpress/v1/items",
                "callback_id": "rest-items",
                "route": "/learnpress/v1/items",
                "namespace": "learnpress/v1",
                "generation_status": "rest_schema_parameter_probe",
                "generated_reason": "rest_schema_parameter_probe",
                "missing_requirements": ["callback_attributed_runtime_bucket_evidence"],
            }
            form = {
                **shared,
                "probe_request": {
                    "parameter": "id",
                    "location": "form",
                    "content_type": "application/x-www-form-urlencoded",
                    "schema_type": "integer",
                    "candidate_value_redacted": True,
                },
                "seed": {
                    "seed_variant_id": "rest_probe_form_id",
                    "probe_variant": True,
                    "method": "POST",
                    "resolved_method": "POST",
                    "method_status": "resolved",
                    "path": "/wp-json/learnpress/v1/items",
                    "body": {"id": 1},
                    "query_params": {},
                    "headers": {},
                    "fixed_params": ["id"],
                    "fuzzable_params": ["id"],
                    "input_params": [{"name": "id", "location": "form", "source": "POST", "fuzzable": True}],
                    "auth_mode": "unauth-capable",
                    "export_allowed": True,
                    "replay_allowed": True,
                },
            }
            jsn = json.loads(json.dumps(form))
            jsn["probe_request"]["location"] = "json"
            jsn["probe_request"]["content_type"] = "application/json"
            jsn["seed"]["seed_variant_id"] = "rest_probe_json_id"
            jsn["seed"]["body"] = {"id": 1}
            jsn["seed"]["headers"] = {"Content-Type": "application/json"}
            jsn["seed"]["input_params"] = [{"name": "id", "location": "json", "source": "JSON", "fuzzable": True}]
            first = root / "first.json"
            second = root / "second.json"
            first.write_text(json.dumps({"suggested_seeds": [form]}), encoding="utf-8")
            second.write_text(json.dumps({"suggested_seeds": [jsn]}), encoding="utf-8")

            combined = combine_final_seed_reports([first, second], expected_count=2)

            self.assertEqual(len(combined["suggested_seeds"]), 2)
            blocked_reasons = {item["seed"]["block_reason"] for item in combined["suggested_seeds"]}
            self.assertEqual(blocked_reasons, {"ambiguous_runtime_probe_location"})
            self.assertTrue(all(item["seed"]["export_allowed"] is False for item in combined["suggested_seeds"]))
            self.assertTrue(all(item["seed"]["replay_allowed"] is True for item in combined["suggested_seeds"]))

            self.assertEqual({item["seed"]["body"]["id"] for item in combined["suggested_seeds"]}, {1})

            merged_path = root / "merged.json"
            self.assertEqual(
                main(
                    [
                        "--operation",
                        "combine-final",
                        "--final-seed-report",
                        str(first),
                        "--final-seed-report",
                        str(second),
                        "--expected-count",
                        "2",
                        "--merged-suggested-seeds",
                        str(merged_path),
                    ]
                ),
                0,
            )
            persisted = json.loads(merged_path.read_text(encoding="utf-8"))
            self.assertEqual({item["seed"]["body"]["id"] for item in persisted["suggested_seeds"]}, {"redacted"})

    def test_combine_final_seed_reports_blocks_only_ambiguous_parameter_in_canonical_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)

            def probe(
                route: str,
                callback_id: str,
                parameter: str,
                location: str,
                variant: str,
                *,
                endpoint_definition_index: int = 0,
                method: str = "POST",
            ) -> dict:
                return {
                    "plugin_slug": "demo-plugin",
                    "entrypoint_type": "rest_route",
                    "hook_name": f"rest_route:demo/v1{route}",
                    "callback_id": callback_id,
                    "route": route,
                    "namespace": "demo/v1",
                    "endpoint_definition_index": endpoint_definition_index,
                    "generation_status": "rest_schema_parameter_probe",
                    "probe_request": {"parameter": parameter, "location": location},
                    "seed": {
                        "seed_variant_id": variant,
                        "probe_variant": True,
                        "method": method,
                        "resolved_method": method,
                        "path": f"/wp-json/demo/v1{route}",
                        "body": {parameter: 1},
                        "query_params": {},
                        "headers": {},
                        "fixed_params": [parameter],
                        "fuzzable_params": [parameter],
                        "input_params": [{
                            "name": parameter,
                            "location": location,
                            "source": "JSON" if location == "json" else "POST",
                            "fuzzable": True,
                        }],
                        "auth_mode": "unauth-capable",
                        "export_allowed": True,
                        "replay_allowed": True,
                    },
                }

            items_form = probe("/items", "cb-items", "id", "form", "items-form-id")
            items_json = probe("/items", "cb-items", "id", "json", "items-json-id")
            for item in (items_form, items_json):
                item["seed"]["fuzzable_params"].append("title")
                item["seed"]["input_params"].append({
                    "name": "title",
                    "location": "query",
                    "source": "GET",
                    "fuzzable": True,
                })
            index_one_form = probe(
                "/items",
                "cb-items",
                "id",
                "form",
                "items-index-one-form-id",
                endpoint_definition_index=1,
            )
            get_form = probe(
                "/items",
                "cb-items",
                "id",
                "form",
                "items-get-form-id",
                method="GET",
            )
            reports = [
                {"suggested_seeds": [items_form]},
                {"suggested_seeds": [items_json]},
                {"suggested_seeds": [index_one_form]},
                {"suggested_seeds": [get_form]},
            ]
            paths = []
            for index, report in enumerate(reports):
                path = root / f"report-{index}.json"
                path.write_text(json.dumps(report), encoding="utf-8")
                paths.append(path)

            combined = combine_final_seed_reports(paths, expected_count=4)
            by_variant = {
                item["seed"]["seed_variant_id"]: item
                for item in combined["suggested_seeds"]
            }

            self.assertNotEqual(by_variant["items-form-id"]["seed"].get("block_reason"), "ambiguous_runtime_probe_location")
            self.assertNotEqual(by_variant["items-json-id"]["seed"].get("block_reason"), "ambiguous_runtime_probe_location")
            self.assertEqual(by_variant["items-form-id"]["seed"]["fuzzable_params"], ["title"])
            self.assertEqual(by_variant["items-json-id"]["seed"]["fuzzable_params"], ["title"])
            self.assertTrue(by_variant["items-form-id"]["seed"]["export_allowed"])
            self.assertTrue(by_variant["items-json-id"]["seed"]["export_allowed"])
            self.assertEqual(by_variant["items-form-id"]["seed"]["blocked_parameters"], ["id"])
            self.assertEqual(by_variant["items-json-id"]["seed"]["blocked_parameters"], ["id"])
            self.assertEqual(
                {
                    parameter["name"]: parameter["fuzzable"]
                    for parameter in by_variant["items-form-id"]["seed"]["input_params"]
                },
                {"id": False, "title": True},
            )
            self.assertNotEqual(by_variant["items-index-one-form-id"]["seed"].get("block_reason"), "ambiguous_runtime_probe_location")
            self.assertNotEqual(by_variant["items-get-form-id"]["seed"].get("block_reason"), "ambiguous_runtime_probe_location")

    def test_ajax_convergence_keeps_known_parameter_missing_from_trace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            item = self.raw_seed_item()
            item["pass1_request_id"] = "request-0"
            uopz_dir, zend_dir = root / "uopz", root / "zend"
            uopz_dir.mkdir()
            zend_dir.mkdir()
            (uopz_dir / "request-0.json").write_text(json.dumps(self.pass1_artifact_for_raw(item)), encoding="utf-8")
            (zend_dir / "request-0.json").write_text(json.dumps(self.zend_artifact_for_raw(item, name="name")), encoding="utf-8")
            known = [
                {
                    "name": "name", "path": ["name"], "source": "POST", "location": "form",
                    "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
                    "fuzzable": True, "canonical_callback": "Demo::fetch",
                },
                {
                    "name": "age", "path": ["age"], "source": "POST", "location": "form",
                    "helper_depth": 0, "observed_count": 1, "evidence_kind": "zend_runtime",
                    "fuzzable": True, "canonical_callback": "Demo::fetch",
                },
            ]
            summary = {"legacy_run_id": "legacy-1", "runs": [{
                "hook_name": item["hook_name"], "callback_id": item["callback_id"],
                "seed_variant_id": "", "callback_reached": True, "matched_artifact": "request-0.json",
            }]}

            result = converge_iteration(
                raw_report={"suggested_seeds": [item]}, pass_run_summary=summary,
                pass_artifacts_dir=uopz_dir, zend_events_dir=zend_dir,
                registry=prepare_callback_registry(self.registry(), "demo-plugin"),
                plugin_slug="demo-plugin", legacy_run_id="legacy-1", known_state={"known_parameters": known},
            )

            self.assertEqual(result["status"], "CONVERGED")
            self.assertEqual(result["missing_parameters"], [])
            self.assertEqual([row["name"] for row in result["unobserved_known_parameters"]], ["age"])
            self.assertEqual({row["name"] for row in result["known_parameters"]}, {"name", "age"})


    def test_combine_final_seed_reports_requires_every_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            first = root / "first.json"
            second = root / "second.json"
            first.write_text(json.dumps({"suggested_seeds": [self.raw_seed_item()]}), encoding="utf-8")
            second.write_text(json.dumps({"suggested_seeds": [self.raw_seed_item(callback_id="ajax-write", action="demo_save_items")]}), encoding="utf-8")

            combined = combine_final_seed_reports([first, second], expected_count=2)

            self.assertEqual(len(combined["suggested_seeds"]), 2)
            with self.assertRaises(ValueError):
                combine_final_seed_reports([first], expected_count=2)

    def test_list_convergence_targets_excludes_expected_auth_skip(self) -> None:
        nopriv = self.raw_seed_item(callback_id="ajax-nopriv", action="demo_save_items")
        authenticated = {
            **nopriv,
            "hook_name": "wp_ajax_demo_save_items",
            "callback_id": "ajax-auth",
        }
        targets = list_convergence_targets(
            {"suggested_seeds": [nopriv, authenticated]},
            plugin_slug="demo-plugin",
            legacy_run_id="legacy-1",
            generated_summary={
                "generated": [
                    {"hook_name": nopriv["hook_name"], "callback_id": nopriv["callback_id"]},
                    {"hook_name": authenticated["hook_name"], "callback_id": authenticated["callback_id"]},
                ]
            },
            pass1_run_summary={
                "runs": [
                    {
                        "hook_name": nopriv["hook_name"],
                        "callback_id": nopriv["callback_id"],
                        "expected_auth_skip": True,
                        "callback_reached": False,
                    },
                    {
                        "hook_name": authenticated["hook_name"],
                        "callback_id": authenticated["callback_id"],
                        "callback_reached": True,
                    }
                ]
            },
        )

        self.assertEqual([target["callback_id"] for target in targets], ["ajax-auth"])

    def test_list_convergence_targets_requires_pass1_callback_proof(self) -> None:
        reached = self.raw_seed_item(callback_id="ajax-reached", action="demo_reached")
        not_reached = self.raw_seed_item(callback_id="ajax-not-reached", action="demo_not_reached")
        generated = {
            "generated": [
                {"hook_name": reached["hook_name"], "callback_id": reached["callback_id"]},
                {"hook_name": not_reached["hook_name"], "callback_id": not_reached["callback_id"]},
            ]
        }
        targets = list_convergence_targets(
            {"suggested_seeds": [reached, not_reached]},
            plugin_slug="demo-plugin",
            legacy_run_id="legacy-1",
            generated_summary=generated,
            pass1_run_summary={
                "runs": [
                    {
                        "hook_name": reached["hook_name"],
                        "callback_id": reached["callback_id"],
                        "callback_reached": True,
                    },
                    {
                        "hook_name": not_reached["hook_name"],
                        "callback_id": not_reached["callback_id"],
                        "callback_reached": False,
                        "process_status": "runner_error",
                    },
                ]
            },
        )

        self.assertEqual([target["callback_id"] for target in targets], ["ajax-reached"])

    def test_engine_has_no_legacy_runner_imports(self) -> None:
        engine_source = (FUZZER_DIR / "zend_discovery" / "engine.py").read_text(encoding="utf-8")

        self.assertNotIn("config_exporter", engine_source)
        self.assertNotIn("generated_config_runner", engine_source)
        self.assertNotIn("run_discovery", engine_source)

    def test_zend_dockerfile_uses_only_zend_owned_extension_source(self) -> None:
        dockerfile = (FUZZER_DIR.parent / "web" / "Dockerfile.zend").read_text(encoding="utf-8")

        self.assertIn("phuzz-main/code/fuzzer/zend_discovery/extension/", dockerfile)
        self.assertNotIn("research/hookphuzz-opcode", dockerfile)
        self.assertNotIn("phase10", dockerfile.lower())
        self.assertNotIn("phase11", dockerfile.lower())
        self.assertNotIn("phase12", dockerfile.lower())
        self.assertNotIn("phase13", dockerfile.lower())

if __name__ == "__main__":
    unittest.main()
