import json
import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit


FUZZER_DIR = Path(__file__).resolve().parents[1]
EXTENSION_SOURCE = FUZZER_DIR / "zend_discovery" / "extension" / "hookphuzz_opcode.c"
FIXTURE_SOURCE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-cmplog-fixture.php"
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from fuzz_guidance.cmplog.function_guards import function_guard_candidates
from fuzz_guidance.cmplog.hints import apply_cmplog_hint, normalize_comparison_events
from core.candidate import Candidate
from fuzzer import Fuzzer


class CmpLogExtensionContractTests(unittest.TestCase):
    def test_null_type_check_handler_is_registered_and_unregistered(self):
        source = EXTENSION_SOURCE.read_text(encoding="utf-8")
        for expression in (
            "zend_get_user_opcode_handler(ZEND_TYPE_CHECK)",
            "zend_set_user_opcode_handler(ZEND_TYPE_CHECK, hookphuzz_null_check_handler)",
            "zend_set_user_opcode_handler(ZEND_TYPE_CHECK, NULL)",
        ):
            self.assertTrue(expression in source, expression)

    def test_bool_not_handler_is_registered_and_unregistered(self) -> None:
        source = EXTENSION_SOURCE.read_text(encoding="utf-8")
        for expression in (
            "zend_get_user_opcode_handler(ZEND_BOOL_NOT)",
            "zend_set_user_opcode_handler(ZEND_BOOL_NOT, hookphuzz_bool_not_handler)",
            "zend_set_user_opcode_handler(ZEND_BOOL_NOT, NULL)",
        ):
            self.assertTrue(expression in source, expression)

    def test_function_guard_contract_registers_in_array_and_names_event_fields(self) -> None:
        # Constant allowlists compile to ZEND_IN_ARRAY, which no function observer sees.
        source = EXTENSION_SOURCE.read_text(encoding="utf-8")
        for expression in (
            "zend_get_user_opcode_handler(ZEND_IN_ARRAY)",
            "zend_set_user_opcode_handler(ZEND_IN_ARRAY, hookphuzz_in_array_handler)",
            "zend_set_user_opcode_handler(ZEND_IN_ARRAY, NULL)",
            '"FUNCTION_GUARD"',
            '"allowed_values"',
            '"value_match_ambiguous"',
        ):
            self.assertTrue(expression in source, expression)

    def test_extension_has_additive_comparison_event_contract(self) -> None:
        source = EXTENSION_SOURCE.read_text(encoding="utf-8")

        self.assertIn("comparison_events", source)
        self.assertIn("ZEND_IS_EQUAL", source)
        self.assertIn("ZEND_IS_NOT_EQUAL", source)
        self.assertIn("ZEND_IS_IDENTICAL", source)
        self.assertIn("ZEND_IS_NOT_IDENTICAL", source)
        self.assertIn("ZEND_SWITCH_STRING", source)
        self.assertIn("ZEND_COALESCE", source)
        self.assertIn("ZEND_QM_ASSIGN", source)
        self.assertIn("ZEND_CAST", source)

    def test_fixture_contains_all_required_runtime_shapes(self) -> None:
        source = FIXTURE_SOURCE.read_text(encoding="utf-8")

        for expression in (
            "===",
            "==",
            "!==",
            "!=",
            "'reverse_target' === $copied",
            "switch ($copied)",
            "'constant_left' === 'constant_right'",
            "getenv('HOOKPHUZZ_UNLINKED')",
            "if (!$copied)",
            "if ($copied == false)",
        ):
            self.assertIn(expression, source)


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class BoolNotRuntimeTests(unittest.TestCase):
    def run_fixture(self, params, opcache=False, fixture=FIXTURE_SOURCE, callback="hookphuzz_cmplog_fixture"):
        container = os.environ["HOOKPHUZZ_OPCODE_TEST_CONTAINER"]
        extension = os.environ.get("HOOKPHUZZ_OPCODE_TEST_EXTENSION", "hookphuzz_opcode")
        request_id = "bool-not-test-" + uuid.uuid4().hex
        path = "/shared/opcode-events/" + request_id + ".json"
        script_path = "/tmp/" + request_id + ".php"
        source = "<?php $_GET = json_decode(getenv('HOOKPHUZZ_TEST_PARAMS'), true); ?>"
        source += fixture.read_text(encoding="utf-8")
        try:
            if opcache:
                subprocess.run(["docker", "exec", "-i", container, "sh", "-c", 'cat > "$1"', "sh", script_path],
                               input=source, text=True, capture_output=True, timeout=15, check=True)
            options = (["-d", "zend_extension=opcache", "-d", "opcache.enable_cli=1",
                        "-d", "opcache.file_update_protection=0"] if opcache else [])
            result = subprocess.run([
                "docker", "exec", "-i", "-e", "HTTP_X_FUZZER_COVID=" + request_id,
                "-e", "HOOKPHUZZ_TEST_PARAMS=" + json.dumps(params), container,
                "php", "-n", *options, "-d", "extension=" + extension,
                "-d", "hookphuzz_opcode.target_callbacks=" + callback,
                *([script_path] if opcache else []),
            ], input="" if opcache else source, text=True, capture_output=True, timeout=15, check=True)
            artifact = subprocess.run(["docker", "exec", container, "cat", path],
                                      capture_output=True, timeout=15, check=True)
            return json.loads(result.stdout), json.loads(artifact.stdout)
        finally:
            subprocess.run(["docker", "exec", container, "rm", "-f", "--", path, script_path],
                           capture_output=True, timeout=15, check=True)

    def test_local_copy_bool_not_hints_open_both_falsey_branches(self):
        self.check_falsey_branches(opcache=False)

    def test_optimized_bool_not_hints_open_both_falsey_branches(self):
        self.check_falsey_branches(opcache=True)

    def check_falsey_branches(self, opcache):
        params = {"mode": "fuzz", "other": "fuzz", "nonce": "fuzz"}
        before, artifact = self.run_fixture(params, opcache=opcache)
        self.assertNotIn("bool_not", before)
        self.assertNotIn("equals_false", before)
        hints = [hint for hint in normalize_comparison_events(artifact, {"query_params": params})
                 if hint["opcode"] in {"BOOL_NOT", "JMPZ", "JMPNZ"}]
        self.assertEqual([hint["candidate_value"] for hint in hints], ["", "0"])
        self.assertEqual({hint["parameter"] for hint in hints}, {"mode"})
        for hint in hints:
            with self.subTest(value=hint["candidate_value"]):
                child = apply_cmplog_hint({"query_params": params}, hint)
                after, artifact = self.run_fixture(child["fuzz_params"]["query_params"], opcache=opcache)
                self.assertIn("bool_not", after)
                self.assertIn("equals_false", after)
                self.assertFalse(any(e["opcode"] in {"BOOL_NOT", "JMPZ", "JMPNZ"}
                                     for e in artifact.get("comparison_events", [])))

    def test_typed_json_null_and_query_omission_reach_null_branches(self):
        fixture = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-null-check-fixture.php"
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                params = {"query": {"mode": "null", "keep": "query"},
                          "body": {"mode": "null", "keep": "body", "nonce": "fuzz"}}
                before, artifact = self.run_fixture(params, opcache, fixture, "hookphuzz_null_check_fixture")
                self.assertNotIn("json_null", before)
                self.assertNotIn("query_null", before)
                parent = Candidate(http_target="http://web/?mode=fuzz", http_method="POST",
                    fixed_params={"headers": {"Content-Type": "application/json"}},
                    fuzz_params={"query_params": params["query"], "body_params": params["body"]})
                hints = [h for h in normalize_comparison_events(artifact, parent.fuzz_params)
                         if h["opcode"] == "TYPE_CHECK"]
                self.assertEqual({h["source"] for h in hints}, {"GET", "REST_JSON"})
                self.assertEqual(len(hints), 2)
                for hint in hints:
                    worker = object.__new__(Fuzzer)
                    worker.config = {}
                    worker.fuzzer_id = 1
                    worker.scoring_formula = SimpleNamespace(calculate_priority=lambda c: 1)
                    worker.cmplog_hints = [hint]
                    child = worker.ff_mutate(parent)
                    prepared = worker.prepare_request(child)
                    sent = {"query": dict(parse_qsl(urlsplit(prepared.url).query)),
                            "body": json.loads(prepared.body)}
                    after, _ = self.run_fixture(sent, opcache, fixture, "hookphuzz_null_check_fixture")
                    if hint["source"] == "REST_JSON":
                        self.assertIn("mode", sent["body"])
                        self.assertIsNone(sent["body"]["mode"])
                        self.assertEqual(after["json_null"], "new-json-path")
                        self.assertTrue(after["is_null"])
                        self.assertNotIn("query_null", after)
                    else:
                        self.assertNotIn("mode", sent["query"])
                        self.assertEqual(after["query_null"], "new-query-path")
                        self.assertNotIn("json_null", after)


FUNCTION_GUARD_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-function-guard-fixture.php"
FUNCTION_GUARD_CALLBACK = "hookphuzz_function_guard_fixture"
NAMESPACED_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-function-guard-namespaced-fixture.php"
NAMESPACED_CALLBACK = "HP\\hookphuzz_function_guard_ns_fixture"
SUPERGLOBAL_IDENTITY_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-superglobal-identity-fixture.php"


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class FunctionGuardRuntimeTests(unittest.TestCase):
    """Guards made through internal PHP functions, observed with OPcache on (as in code-web-1)."""

    run_fixture = BoolNotRuntimeTests.run_fixture

    def run_guard_fixture(self, params):
        return self.run_fixture(params, True, FUNCTION_GUARD_FIXTURE, FUNCTION_GUARD_CALLBACK)

    @staticmethod
    def guards(artifact, function=None):
        return [event for event in artifact.get("comparison_events", [])
                if event["opcode"] == "FUNCTION_GUARD"
                and (function is None or event["function"] == function)]

    def single_guard(self, artifact, function):
        events = self.guards(artifact, function)
        self.assertEqual(len(events), 1, events)
        event = events[0]
        self.assertEqual(event["callback"], FUNCTION_GUARD_CALLBACK)
        self.assertTrue(event["callback_context"]["attributed"])
        return event

    def assert_candidate_flips(self, params, event, parameter, branch):
        # The guard is only useful if its suggested value really opens the blocked branch.
        candidates = function_guard_candidates(event)
        self.assertTrue(candidates, event)
        after, _ = self.run_guard_fixture({**params, parameter: candidates[0]["value"]})
        self.assertIn(branch, after)

    def test_contains_guard_reports_result_and_flips(self):
        params = {"file": "fuzz"}
        before, artifact = self.run_guard_fixture(params)
        self.assertEqual(before, ["contains_blocked"])
        event = self.single_guard(artifact, "strpos")
        self.assertEqual((event["source"], event["path"], event["link"]), ("GET", ["file"], "provenance"))
        self.assertEqual((event["runtime_value"], event["comparison_value"]), ("fuzz", "log_"))
        self.assertIs(event["result"], False)
        self.assert_candidate_flips(params, event, "file", "contains_passed")

    def test_variable_allowlist_after_sanitize_uses_value_match(self):
        # trim() returns a fresh string, so only the value links it back to the input.
        params = {"mode": "fuzz"}
        before, artifact = self.run_guard_fixture(params)
        self.assertEqual(before, ["allowlist_blocked"])
        event = self.single_guard(artifact, "in_array")
        self.assertEqual((event["source"], event["path"], event["link"]), ("GET", ["mode"], "value_match"))
        self.assertEqual(event["allowed_values"], ["alpha", "beta"])
        self.assertIs(event["allowed_values_truncated"], False)
        self.assertIs(event["strict"], False)
        self.assertIs(event["result"], False)
        self.assertIsNone(event["comparison_value"])
        self.assert_candidate_flips(params, event, "mode", "allowlist_passed")

    def test_constant_allowlist_is_seen_via_in_array_opcode(self):
        params = {"choice": "fuzz"}
        before, artifact = self.run_guard_fixture(params)
        self.assertEqual(before, ["constant_allowlist_blocked"])
        event = self.single_guard(artifact, "in_array")
        self.assertEqual((event["path"], event["link"]), (["choice"], "provenance"))
        self.assertEqual(event["allowed_values"], ["x", "y"])
        self.assertIs(event["strict"], True)
        self.assertIs(event["result"], False)
        self.assert_candidate_flips(params, event, "choice", "constant_allowlist_passed")

    def test_regex_must_match_and_must_not_match(self):
        params = {"report": "fuzz", "slug": "fuzz"}
        before, artifact = self.run_guard_fixture(params)
        self.assertEqual(before, ["regex_match_blocked", "regex_reject_blocked"])
        by_path = {tuple(event["path"]): event for event in self.guards(artifact, "preg_match")}
        self.assertEqual(set(by_path), {("report",), ("slug",)})
        must_match, must_not_match = by_path[("report",)], by_path[("slug",)]
        self.assertEqual((must_match["comparison_value"], must_match["result"]), (r"/^report-\d+\.csv$/", 0))
        self.assertEqual((must_not_match["comparison_value"], must_not_match["result"]), ("/^fu/", 1))
        flipped = {"report": function_guard_candidates(must_match)[0]["value"],
                   "slug": function_guard_candidates(must_not_match)[0]["value"]}
        after, _ = self.run_guard_fixture(flipped)
        self.assertEqual(after, ["regex_match_passed", "regex_reject_passed"])

    def test_two_inputs_with_same_value_are_ambiguous(self):
        # Two inputs carry the transformed value; the extension must not pick one.
        # The nonce holds the same value but must never be offered for rewriting.
        before, artifact = self.run_guard_fixture({"a": "fuzz", "b": "fuzz", "nonce": "fuzz"})
        self.assertEqual(before, ["ambiguous_blocked"])
        event = self.single_guard(artifact, "str_starts_with")
        self.assertEqual(event["link"], "value_match_ambiguous")
        self.assertIsNone(event["path"])
        self.assertCountEqual(event["candidate_paths"], [["a"], ["b"]])
        self.assertIs(event["result"], False)

    def test_ambiguous_match_keeps_paths_of_first_source(self):
        # The event names one source; a POST path listed under source GET would be sent to the wrong place.
        before, artifact = self.run_guard_fixture({"a": "fuzz", "b": "other", "__post": {"p": "fuzz"}})
        self.assertEqual(before, ["ambiguous_blocked"])
        event = self.single_guard(artifact, "str_starts_with")
        self.assertEqual((event["link"], event["source"]), ("value_match_ambiguous", "GET"))
        self.assertEqual(event["candidate_paths"], [["a"]])

    def run_namespaced_fixture(self, params):
        # A namespace must open the file, so the namespaced code is required from a second file.
        container = os.environ["HOOKPHUZZ_OPCODE_TEST_CONTAINER"]
        path = "/tmp/hookphuzz-function-guard-ns-" + uuid.uuid4().hex + ".php"
        subprocess.run(["docker", "exec", "-i", container, "sh", "-c", 'cat > "$1"', "sh", path],
                       input=NAMESPACED_FIXTURE.read_text(encoding="utf-8"), text=True,
                       capture_output=True, timeout=15, check=True)
        main = SimpleNamespace(read_text=lambda encoding: "<?php require " + json.dumps(path)
                               + "; echo json_encode(\\HP\\hookphuzz_function_guard_ns_fixture());")
        try:
            return self.run_fixture(params, True, main, NAMESPACED_CALLBACK)
        finally:
            subprocess.run(["docker", "exec", container, "rm", "-f", "--", path],
                           capture_output=True, timeout=15, check=True)

    def test_namespaced_call_result_is_not_mistaken_for_input(self):
        # trim() runs through DO_FCALL_BY_NAME here; its result slot may still hold the provenance of $_GET['a'].
        before, artifact = self.run_namespaced_fixture({"a": "fuzz", "b": "fuzz"})
        self.assertEqual(before, ["ambiguous_blocked"])
        events = self.guards(artifact, "str_starts_with")
        self.assertEqual(len(events), 1, events)
        self.assertEqual(events[0]["callback"], NAMESPACED_CALLBACK)
        self.assertEqual(events[0]["link"], "value_match_ambiguous")
        self.assertCountEqual(events[0]["candidate_paths"], [["a"], ["b"]])

    def test_namespaced_allowlist_from_call_result_is_still_a_guard(self):
        # A stale link on the explode() result would make the haystack look like input and hide the guard.
        params = {"mode": "fuzz"}
        before, artifact = self.run_namespaced_fixture(params)
        self.assertEqual(before, ["allowlist_blocked"])
        events = self.guards(artifact, "in_array")
        self.assertEqual(len(events), 1, events)
        event = events[0]
        self.assertEqual((event["path"], event["link"]), (["mode"], "value_match"))
        self.assertEqual(event["allowed_values"], ["alpha", "beta"])
        after, _ = self.run_namespaced_fixture({"mode": function_guard_candidates(event)[0]["value"]})
        self.assertEqual(after, ["allowlist_passed"])

    def test_no_function_guard_outside_target_callback(self):
        # The fixture calls strpos/in_array/preg_match on the same input before the callback.
        pre_lines = {number for number, line in enumerate(
            FUNCTION_GUARD_FIXTURE.read_text(encoding="utf-8").splitlines(), start=1)
            if "hookphuzz_pre_guard" in line}
        self.assertEqual(len(pre_lines), 3)
        _, artifact = self.run_guard_fixture({"file": "fuzz", "mode": "fuzz"})
        events = self.guards(artifact)
        self.assertEqual({event["function"] for event in events}, {"strpos", "in_array"})
        for event in events:
            self.assertNotIn(event["line"], pre_lines)
            self.assertEqual(event["callback"], FUNCTION_GUARD_CALLBACK)


IDENTITY_CALLBACK = "hookphuzz_identity_fixture"
POSITIVE_INPUT = {
    "case": "hp_positive", "get": {"g_read": "1", "g_direct": "1", "p_each": {"p_item": "1"},
                              "p_co": {"k_co": "1"}, "p_te": {"k_te": "1"}}, "cookie": {"c_read": "1"},
    "post": {"p_read": "1", "p_coalesce": "1", "p_empty": "1", "p_compare": "x", "rows": {"leaf": "1", "leaf2": "1"},
             "p_prop": "1", "p_prop_isset": "1", "p_same": "1", "p_same_isset": "1", "p_after_get": "1",
             "p_alias_isset": "1", "p_after_write": "1", "p_ref": "1", "p_mark_read": "1", "p_after_mark_read": "1",
             "p_mark_isset": "1", "p_after_mark_isset": "1", "p_mark_foreach": "1"},
}


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class SuperglobalIdentityRuntimeTests(unittest.TestCase):
    """A request array passed as an argument, property or alias is still request input."""

    run_fixture = BoolNotRuntimeTests.run_fixture

    def run_identity_fixture(self, params, opcache):
        _, artifact = self.run_fixture(params, opcache, SUPERGLOBAL_IDENTITY_FIXTURE, IDENTITY_CALLBACK)
        return artifact

    def reads(self, artifact):
        # Set of (source, dotted path, operation) attributed to the target callback.
        return {(e["source"], ".".join(map(str, e["path"])), e["operation"]) for e in artifact["events"]
                if e["callback_context"]["root_callback"] == IDENTITY_CALLBACK}

    def assert_reads(self, params, expected):
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                self.assertEqual(self.reads(self.run_identity_fixture(params, opcache)), expected)

    def test_whole_array_is_followed_through_arguments_properties_and_aliases(self):
        # A plugin that reads input through a helper must expose the same parameters as a direct read.
        self.assert_reads(POSITIVE_INPUT, {
            ("POST", "p_read", "read"), ("POST", "p_coalesce", "null_coalesce"),
            ("POST", "p_unsent", "isset"), ("POST", "p_empty", "empty"),
            ("POST", "p_compare", "read"), ("POST", "rows.leaf", "read"),
            ("GET", "g_read", "read"), ("GET", "g_direct", "read"), ("COOKIE", "c_read", "read"),
            ("POST", "p_prop", "read"), ("POST", "p_prop_isset", "isset"),
            ("POST", "p_same", "null_coalesce"), ("POST", "p_same_isset", "isset"), ("POST", "p_after_get", "isset"),
            ("POST", "p_alias_isset", "isset"), ("POST", "p_after_write", "read"), ("POST", "p_ref", "read"),
            # The address of the array being read wins over an older mark left in the same slot.
            ("POST", "p_mark_read", "read"), ("POST", "p_after_mark_read", "null_coalesce"),
            ("POST", "p_mark_isset", "read"), ("POST", "p_after_mark_isset", "isset"),
            ("POST", "p_mark_foreach", "read"), ("POST", "rows.leaf2", "null_coalesce"),
            ("GET", "p_each", "read"), ("GET", "p_each.p_item", "read"),
            ("GET", "p_co", "null_coalesce"), ("GET", "p_co.k_co", "read"),
            ("GET", "p_te", "isset"), ("GET", "p_te", "read"), ("GET", "p_te.k_te", "read"),
        })

    def test_comparison_inside_helper_is_recorded(self):
        # Branch hints need the value the helper compares against.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture(POSITIVE_INPUT, opcache)
                comparisons = [(e["source"], e["path"], e["comparison_value"])
                               for e in artifact.get("comparison_events", [])]
                self.assertIn(("POST", ["p_compare"], "pay"), comparisons)
                self.assertIn(("GET", ["p_co", "k_co"], "zz"), comparisons)

    def test_unrelated_arrays_are_not_reported_as_input(self):
        # A false parameter costs probes and versions. real_helper comes from a helper that PHP first saw
        # outside the callback, and must still be attributed to it.
        self.assert_reads({"case": "hp_negative", "post": {"real": "1", "real_helper": "1"}},
                          {("POST", "real", "read"), ("POST", "real_helper", "read")})

    def test_empty_post_array_is_still_followed_into_a_helper(self):
        # On a GET request $_POST is empty; a helper's isset/empty must still expose the POST parameters.
        self.assert_reads({"case": "hp_empty_post"},
                          {("POST", "p_blank_isset", "isset"), ("POST", "p_blank_empty", "empty")})

    def test_request_sharing_the_post_array_is_reported_as_post(self):
        # $_GET is empty, so array_merge() hands $_REQUEST the $_POST array itself.
        self.assert_reads({"case": "hp_request", "post": {"r_helper": "1", "r_direct": "1"}},
                          {("POST", "r_helper", "read"), ("REQUEST", "r_direct", "read")})

    def test_request_with_its_own_array_is_reported_as_request(self):
        self.assert_reads({"case": "hp_request", "get": {"action": "a"},
                           "post": {"r_helper": "1", "r_direct": "1"}},
                          {("REQUEST", "r_helper", "read"), ("REQUEST", "r_direct", "read")})


if __name__ == "__main__":
    unittest.main()
