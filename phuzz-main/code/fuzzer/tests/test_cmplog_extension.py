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
    def run_fixture(self, params, opcache=False, fixture=FIXTURE_SOURCE, callback="hookphuzz_cmplog_fixture",
                    libc_malloc=False):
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
                "-e", "HOOKPHUZZ_TEST_PARAMS=" + json.dumps(params),
                *(["-e", "USE_ZEND_ALLOC=0", "-e", "MALLOC_PERTURB_=85"] if libc_malloc else []), container,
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
COPIED_REQUEST_ARRAY_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-copied-request-array-fixture.php"
REST_ARRAY_GUARD_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-rest-array-guard-fixture.php"
KEY_EXISTS_AND_LIST_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-key-exists-and-list-fixture.php"
REQUEST_SUBARRAY_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-request-subarray-fixture.php"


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


COPY_INPUT = {
    "case": "hp_positive", "get": {"g": "1"}, "cookie": {"k_isset": "1"},
    "post": {"u_read": "1", "u_isset": "1", "u_coalesce": "1", "u_empty": "1", "u_helper": "1", "u_prop": "1",
             "m_isset": "1", "f_isset": "1", "c_chain": "1", "r_isset": "1", "e_isset": "1",
             "rows": {"leaf": "1", "s_isset": "1", "s_chain": "1"}},
}


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class CopiedRequestArrayRuntimeTests(unittest.TestCase):
    """A request array copied by a known function, such as wp_unslash($_POST), is still request input."""

    run_fixture = BoolNotRuntimeTests.run_fixture
    reads = SuperglobalIdentityRuntimeTests.reads
    assert_reads = SuperglobalIdentityRuntimeTests.assert_reads

    def run_identity_fixture(self, params, opcache):
        _, artifact = self.run_fixture(params, opcache, COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
        return artifact

    def test_copies_made_by_known_functions_are_still_request_input(self):
        # wp_unslash($_POST) is how WordPress plugins read input; losing it hides real parameters.
        self.assert_reads(COPY_INPUT, {
            ("POST", "u_read", "read"), ("POST", "u_isset", "isset"), ("POST", "u_coalesce", "null_coalesce"),
            ("POST", "u_empty", "empty"), ("POST", "u_unsent", "isset"), ("POST", "u_helper", "read"),
            ("POST", "rows.leaf", "read"), ("POST", "u_prop", "isset"), ("POST", "m_isset", "isset"),
            ("POST", "f_isset", "isset"), ("POST", "a_default", "isset"), ("POST", "c_chain", "isset"),
            ("POST", "rows", "read"), ("POST", "rows.s_isset", "isset"), ("POST", "rows.s_chain", "isset"),
            ("COOKIE", "k_isset", "isset"), ("REQUEST", "r_isset", "isset"), ("POST", "e_isset", "isset"),
        })

    def test_other_arrays_are_not_reported_as_copies(self):
        # A false parameter costs probes and versions.
        self.assert_reads({"case": "hp_negative", "post": {"real": "1"}}, set())

    def test_known_limit_isset_on_a_copy_the_plugin_wrote_to_is_missed(self):
        # PHP gives the written copy a new address. The correct result is {("POST", "after_write", "isset")}.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                reads = self.reads(self.run_identity_fixture({"case": "hp_modified_copy", "post": {"k": "1"}}, opcache))
                self.assertEqual(reads, set(), "Known limit, not correct behaviour: a copy is lost once the plugin "
                                 "writes to it. If POST after_write is reported now, the extension improved: expect it here.")

    def test_a_copy_does_not_take_over_marks_of_a_freed_array(self):
        # The plugin reads these from $_POST; a GET label would send the probe to the wrong place.
        params = {"get": {"id": "g", "page": "2"}, "post": {"id": "p", "a": "1"}}
        built = {("GET", "id", "read"), ("GET", "page", "read")}
        for case, read in (("hp_stale_filter", ("POST", "id", "read")), ("hp_stale_map", ("POST", "id", "read")),
                           ("hp_stale_unslash", ("POST", "page", "null_coalesce"))):
            with self.subTest(case=case):
                self.assert_reads({"case": case, **params}, built | {read})

    def test_plugin_array_does_not_take_over_marks_of_a_freed_array(self):
        # hp_read() gets a database row. The set cannot tell a second GET id read apart, so look at the function.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture({"case": "hp_stale_plugin_array", "get": {"id": "g"}}, opcache)
                self.assertEqual([(e["source"], e["path"], e["function"]) for e in artifact["events"]
                                  if e["callback_context"]["attributed"]], [("GET", ["id"], "hp_build_args_once")])

    def test_first_write_to_a_shared_array_does_not_pick_up_marks_of_a_freed_array(self):
        # Rows are often built as $row = $defaults; $row['id'] = ...; nothing here reads $_GET['id'].
        params = {"get": {"id": "g", "page": "2"}, "post": {"id": "p", "a": "1"}}
        for case, expected in (("hp_first_write_constant", set()), ("hp_first_write_post", {("POST", "id")}),
                               ("hp_first_write_alias", {("POST", "id")})):
            for opcache in (False, True):
                with self.subTest(case=case, opcache=opcache):
                    artifact = self.run_identity_fixture({"case": case, **params}, opcache)
                    self.assertEqual({(e["source"], ".".join(e["path"])) for e in artifact["events"]
                                      if e["function"] == case}, expected)
                    self.assertNotIn("GET", {e["source"] for e in artifact.get("comparison_events", [])})

    def test_nested_calls_do_not_read_a_freed_callback_context(self):
        # The table of callback frames grows on every nested call. Zend's allocator hides a read of the old
        # table; here libc overwrites memory when it is freed.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, artifact = self.run_fixture({"case": "hp_nested_calls", "post": {"deep": "1"}}, opcache,
                                                    COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK, libc_malloc=True)
                self.assertEqual(output, "1")
                contexts = [e["callback_context"] for e in artifact["events"] if e["path"] == ["deep"]]
                self.assertEqual([(c["root_callback"], c["current_function"], c["depth"]) for c in contexts],
                                 [(IDENTITY_CALLBACK, "hp_depth", 22)])

    def test_copies_of_request_are_reported_as_post_when_get_is_empty(self):
        # WordPress builds $_REQUEST with array_merge(), which returns $_POST itself when $_GET is empty.
        self.assert_reads({"case": "hp_request", "post": {"q_whole": "1", "rows": {"s": "1"}}},
                          {("POST", "q_whole", "isset"), ("REQUEST", "rows", "read"), ("POST", "rows.s", "isset")})

    def test_copies_of_a_merged_request_are_reported_as_request(self):
        # Now $_REQUEST is an array of its own, but its rows are still the array inside $_POST.
        self.assert_reads({"case": "hp_request", "get": {"g": "1"}, "post": {"q_whole": "1", "rows": {"s": "1"}}},
                          {("REQUEST", "q_whole", "isset"), ("REQUEST", "rows", "read"), ("POST", "rows.s", "isset")})

    def test_empty_post_copy_is_followed_but_defaults_are_not(self):
        # array_merge($defaults, []) returns $defaults itself.
        self.assert_reads({"case": "hp_empty_post"}, {("POST", "u_blank", "isset")})

    def test_plugin_changes_to_a_copy_keep_php_semantics(self):
        # The extension holds a reference to the copy; the plugin must not notice. The third array is written
        # through a reference, which must still reach the plugin's variable.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, _ = self.run_fixture({"case": "hp_write", "post": {"x": "1", "k": "1"}}, opcache,
                                             COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                self.assertEqual(output, [{"x": "2!", "k": "1!"}, {"x": "1", "k": "1"}, {"x": "1", "k": "r"}])

    def test_objects_in_a_result_are_destroyed_on_time(self):
        # Plugins release locks and files in destructors.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, _ = self.run_fixture({"case": "hp_destructor", "post": {"a": "1", "b": "2"}}, opcache,
                                             COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                self.assertEqual(output, ["d1", "d2", "after"])

    def test_references_and_resources_in_a_result_are_not_held(self):
        # A held reference would leak a write into the plugin's other array; a held file would keep its lock.
        for opcache in (False, True):
            for case, expected in (("hp_reference", "1"), ("hp_resource", 0)):
                with self.subTest(opcache=opcache, case=case):
                    output, _ = self.run_fixture({"case": case, "post": {"k": "1"}}, opcache,
                                                 COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                    self.assertEqual(output, expected)

    def test_nested_references_and_objects_in_a_result_are_not_held(self):
        # "deep" and "long" lie past the depth and element limits: what was not checked must not be held.
        for opcache in (False, True):
            for case, expected in (("hp_nested_reference", "1"),
                                   ("hp_nested_destructors", ["dnested", "ddeep", "dlong", "after"])):
                with self.subTest(opcache=opcache, case=case):
                    output, _ = self.run_fixture({"case": case, "post": {"rows": {"k": "1"}}}, opcache,
                                                 COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                    self.assertEqual(output, expected)

    def test_unslashing_a_mixed_copy_does_not_turn_plugin_arrays_into_input(self):
        # Reading "styles" is real: the request can override that default. Its default content is not input.
        self.assert_reads({"case": "hp_unslashed_options", "post": {"real": "1"}}, {("POST", "styles", "read")})

    def test_value_written_into_a_copy_keeps_its_own_source(self):
        # A POST label here would send the branch hint to a parameter the plugin never reads.
        params = {"case": "hp_overwrite", "get": {"c_id": "7", "a_id": "7", "r_id": "7"},
                  "post": {"c_id": "9", "a_id": "9", "k": "1", "rows": {"r_id": "9"}}}
        self.assert_reads(params, {("GET", "c_id", "read"), ("GET", "a_id", "read"), ("GET", "r_id", "read"),
                                   ("POST", "rows", "read")})
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture(params, opcache)
                self.assertEqual({(e["source"], ".".join(e["path"]), e["comparison_value"])
                                  for e in artifact["comparison_events"]},
                                 {("GET", "c_id", "zz"), ("GET", "a_id", "zz"), ("GET", "r_id", "zz")})

    def test_large_copies_do_not_exhaust_memory(self):
        # Holding every copy of a 5 MB upload would kill a request that plain PHP serves.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, artifact = self.run_fixture({"case": "hp_large", "post": {"l_small": "1"}}, opcache,
                                                    COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                self.assertEqual(output, 40 * 5 * 1024 * 1024)
                self.assertEqual(self.reads(artifact), {("POST", "content", "read"), ("POST", "l_small", "isset")})

    def test_nested_rows_count_towards_the_memory_limit(self):
        # Short rows have few string bytes, but each row is an array of about 380 bytes.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                held, artifact = self.run_fixture({"case": "hp_held_rows"}, opcache,
                                                  COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                self.assertLess(held, 9 * 1024 * 1024)
                self.assertEqual(self.reads(artifact), {("POST", "first", "isset")})

    def test_copies_are_released_before_the_trace_is_written(self):
        # A request close to its memory limit must not lose the trace because copies are still held.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                self.assertEqual(self.reads(self.run_identity_fixture(
                    {"case": "hp_tight_shutdown", "get": {"g": "1"}, "post": {"a": "1"}}, opcache)),
                    {("GET", "g", "read")})

    def test_method_named_like_a_known_function_is_not_followed(self):
        self.assert_reads({"case": "hp_methods", "post": {"real": "1"}}, set())

    def test_merging_cookies_with_post_keeps_the_last_source(self):
        # $_REQUEST does not carry cookies here, so REQUEST would name a parameter that cannot reach the code.
        self.assert_reads({"case": "hp_cookie_merge", "post": {"p": "1"}, "cookie": {"c": "1"}},
                          {("POST", "post_last", "isset"), ("COOKIE", "cookie_last", "isset")})

    def test_rows_of_a_copied_nested_array_keep_their_path(self):
        self.assert_reads({"case": "hp_nested", "post": {"list": [{"leaf": "1"}]}},
                          {("POST", "list", "read"), ("POST", "list.0.leaf", "read")})

    def test_rest_parameters_are_still_reported_as_rest(self):
        # The REST exporter reads only REST events; relabelling them as GET/POST would hide every parameter.
        params = {"case": "hp_rest", "get": {"id": "1"}, "post": {"body": "2"}}
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture(params, opcache)
                self.assertEqual({(e["bucket"], e["parameter"]) for e in artifact["rest_parameter_events"]},
                                 {("GET", "id"), ("POST", "body")})
                self.assertEqual({source for source, _, _ in self.reads(artifact)}, {"REST"})

    def test_rest_form_body_of_a_put_request_is_still_reported_as_rest(self):
        # WP_REST_Request merges the parsed body with the empty $_POST; that result is not a copy of $_POST.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, artifact = self.run_fixture({"case": "hp_rest_put"}, opcache,
                                                    COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
                self.assertEqual(output, ["5", "a"])
                self.assertEqual({(e["bucket"], e["parameter"]) for e in artifact["rest_parameter_events"]},
                                 {("POST", "id"), ("POST", "name")})

    def test_many_copies_stay_bounded(self):
        # n_last is read from the 100th copy: past the limit nothing is remembered.
        self.assert_reads({"case": "hp_many", "post": {"n_first": "1", "n_last": "1"}}, {("POST", "n_first", "isset")})


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class RestArrayGuardRuntimeTests(unittest.TestCase):
    """isset() and empty() on a variable holding a WP_REST_Request array name a REST parameter."""

    run_fixture = BoolNotRuntimeTests.run_fixture
    reads = SuperglobalIdentityRuntimeTests.reads
    assert_reads = SuperglobalIdentityRuntimeTests.assert_reads

    def run_identity_fixture(self, params, opcache):
        _, artifact = self.run_fixture(params, opcache, REST_ARRAY_GUARD_FIXTURE, IDENTITY_CALLBACK)
        return artifact

    def assert_plugin_guards(self, params, expected):
        # get_json_params() itself reads its bucket, so compare only the paths that name a key.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                reads = self.reads(self.run_identity_fixture(params, opcache))
                self.assertEqual({row for row in reads if "." in row[1]}, expected)

    def test_guards_on_each_request_array_name_its_place_in_the_request(self):
        expected = {
            ("REST", "JSON.j_isset", "isset"), ("REST", "JSON.j_empty", "empty"),
            ("REST", "JSON.j_coalesce", "null_coalesce"),
            ("REST", "POST.b_isset", "isset"), ("REST", "POST.b_empty", "empty"),
            ("REST", "POST.b_coalesce", "null_coalesce"),
            ("REST", "GET.q_isset", "isset"), ("REST", "GET.q_empty", "empty"),
            ("REST", "GET.q_coalesce", "null_coalesce"),
            ("REST", "JSON.w_isset", "isset"),
        }
        # The first request sends nothing: get_json_params() is null, get_query_params() is the empty $_GET
        # itself (reported as GET, the REST exporter would drop it), and only the guards name the keys.
        self.assert_plugin_guards({"case": "hr_guards"}, expected)
        self.assert_plugin_guards({"case": "hr_guards", "params": {
            "JSON": {"j_isset": "1", "j_empty": "1", "other": "1"}, "POST": {"b_isset": "1"}, "GET": {"q_empty": "1"},
        }}, expected)

    def test_get_params_guard_on_an_unsent_key_names_no_place(self):
        # get_params() merges every place, so a key that was not sent can only be reported as ANY.
        expected = {("REST", "ANY.a_isset", "isset"), ("REST", "ANY.a_empty", "empty"),
                    ("REST", "ANY.a_coalesce", "null_coalesce")}
        self.assert_plugin_guards({"case": "hr_all"}, expected)
        self.assert_plugin_guards({"case": "hr_all", "params": {"GET": {"other": "1"}}}, expected)

    def test_get_params_key_that_was_sent_keeps_its_place(self):
        self.assert_plugin_guards(
            {"case": "hr_all_written", "params": {"JSON": {"j_sent": "1"}, "GET": {"q_sent": "1"}}},
            {("REST", "JSON.j_sent", "read"), ("REST", "GET.q_sent", "read")})

    def test_guards_in_a_helper_that_receives_the_array_are_reported(self):
        expected = {("REST", "ANY.h_isset", "isset"), ("REST", "ANY.h_empty", "empty"),
                    ("REST", "ANY.h_coalesce", "null_coalesce"), ("REST", "ANY.h_deeper", "isset"),
                    ("REST", "JSON.h_json", "isset")}
        self.assert_plugin_guards({"case": "hr_helper"}, expected)
        self.assert_plugin_guards({"case": "hr_helper", "params": {"JSON": {"o": "1"}, "GET": {"o": "1"}}}, expected)

    def test_sent_keys_keep_their_place_when_a_helper_adds_a_key(self):
        # PHP copies the shared array on that write. ANY for a sent form or JSON key would never become a parameter.
        self.assert_plugin_guards(
            {"case": "hr_converted", "params": {"JSON": {"v_sent": "1", "v_flag": "1"}}},
            {("REST", "JSON.v_sent", "read"), ("REST", "ANY.v_own", "read"), ("REST", "ANY.v_unsent", "isset"),
             ("REST", "JSON.v_flag", "empty")})

    def test_guard_on_an_unsent_key_with_a_route_default_names_the_default(self):
        # The probe selection relies on it: such a key was not sent, so it has to be tried.
        self.assert_plugin_guards(
            {"case": "hr_converted", "params": {"defaults": {"v_flag": "1"}, "JSON": {"v_sent": "1"}}},
            {("REST", "JSON.v_sent", "read"), ("REST", "ANY.v_own", "read"), ("REST", "ANY.v_unsent", "isset"),
             ("REST", "defaults.v_flag", "empty")})

    def test_arrays_that_reuse_a_slot_are_not_reported_as_rest_input(self):
        # A false parameter costs a probe and a version.
        for params in ({}, {"JSON": {"x": "1"}, "GET": {"x": "1"}}):
            with self.subTest(params=params):
                self.assert_plugin_guards({"case": "hr_negative", "params": params}, set())
                self.assert_plugin_guards({"case": "hr_negative_other", "params": params}, set())


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class KeyExistsAndListRuntimeTests(unittest.TestCase):
    """array_key_exists('k', $_POST) and ['k' => $x] = $_POST name a parameter like isset() and a plain read do."""

    run_fixture = BoolNotRuntimeTests.run_fixture
    reads = SuperglobalIdentityRuntimeTests.reads
    assert_reads = SuperglobalIdentityRuntimeTests.assert_reads

    def run_identity_fixture(self, params, opcache):
        _, artifact = self.run_fixture(params, opcache, KEY_EXISTS_AND_LIST_FIXTURE, IDENTITY_CALLBACK)
        return artifact

    def test_array_key_exists_names_the_parameter_as_isset_does(self):
        # Reported as isset: the consumers probe the key when it was not sent and remove it when it was.
        self.assert_reads({"case": "hk_exists_positive", "get": {"g": "1"}, "cookie": {"c": "1"},
                           "post": {"e_direct": "1", "rows": {"o": "1"}}}, {
            ("POST", "e_direct", "isset"), ("POST", "e_unsent", "isset"), ("POST", "e_alias", "isset"),
            ("GET", "e_get", "isset"), ("COOKIE", "e_cookie", "isset"), ("POST", "e_helper", "isset"),
            ("POST", "rows", "read"), ("POST", "rows.e_nested", "isset"), ("POST", "e_returned", "isset"),
            ("POST", "e_reference", "isset"), ("POST", "l_prop", "read"), ("POST", "e_prop", "isset"),
        })

    def test_array_key_exists_compiled_to_a_call_is_reported_too(self):
        # Namespaced plugins write the same expression, but PHP compiles it to a function call.
        self.assert_reads({"case": "hk_exists_called", "post": {"o": "1"}}, {
            ("POST", "e_key_exists", "isset"), ("POST", "e_namespaced", "isset"),
            ("POST", "e_namespaced_alias", "isset")})

    def test_destructuring_reads_each_key(self):
        params = {"case": "hk_list_positive", "get": {"l_get": "1"},
                  "post": {"l_first": "1", "rows": {"l_nested": "1"}, "items": [{"l_item": "1"}]}}
        self.assert_reads(params, {
            ("POST", "l_first", "read"), ("POST", "l_second", "read"), ("POST", "l_alias", "read"),
            ("POST", "rows", "read"), ("POST", "rows.l_nested", "read"), ("GET", "l_get", "read"),
            ("POST", "l_returned", "read"), ("POST", "items", "read"), ("POST", "items.0.l_item", "read"),
            ("POST", "items.0.l_other", "read"), ("POST", "l_helper", "read"), ("POST", "l_prop", "read"),
            ("POST", "e_prop", "isset"),
        })
        # The variable keeps the source of its value, so the comparison gives a branch hint.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture(params, opcache)
                self.assertIn(("POST", ["l_first"], "pay"), [
                    (e["source"], e["path"], e["comparison_value"]) for e in artifact.get("comparison_events", [])])

    def test_rest_json_array_is_followed(self):
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                reads = self.reads(self.run_identity_fixture({"case": "hk_rest"}, opcache))
                self.assertEqual({row for row in reads if "." in row[1]}, {
                    ("REST", "JSON.l_json", "read"), ("REST", "JSON.l_json_call", "read"),
                    ("REST", "JSON.e_json", "isset"), ("REST", "JSON.e_json_call", "isset")})

    def test_plugin_arrays_are_not_reported_as_input(self):
        # A false parameter costs probes and versions.
        for case in ("hk_negative", "hk_negative_more"):
            with self.subTest(case=case):
                self.assert_reads({"case": case, "post": {"real": "x"}}, {("POST", "real", "read")})

    def test_result_of_array_key_exists_is_not_a_request_value(self):
        # A comparison on true/false would become a branch hint that no request value can satisfy.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture({"case": "hk_result", "post": {"real": "1"}}, opcache)
                self.assertEqual(artifact.get("comparison_events", []), [])

    def test_php_semantics_are_unchanged(self):
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                output, _ = self.run_fixture({"case": "hk_semantics", "post": {"s": "v"}}, opcache,
                                             KEY_EXISTS_AND_LIST_FIXTURE, IDENTITY_CALLBACK)
                self.assertEqual(output, [1, None, 2, "v", True, False, True, False, True])


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class RequestSubarrayRuntimeTests(unittest.TestCase):
    """$r = $_POST['rows'] and helper($_POST['rows']) hold a part of the request: its keys are parameters too."""

    run_fixture = BoolNotRuntimeTests.run_fixture
    reads = SuperglobalIdentityRuntimeTests.reads
    assert_reads = SuperglobalIdentityRuntimeTests.assert_reads
    ROWS = {"rows": {"o": "1", "deep": {"o": "1"}}, "items": [{"o": "1"}]}

    def run_identity_fixture(self, params, opcache):
        _, artifact = self.run_fixture(params, opcache, REQUEST_SUBARRAY_FIXTURE, IDENTITY_CALLBACK)
        return artifact

    def assert_nested_reads(self, params, expected):
        # Reads of the part itself, such as $_POST['rows'], are not what these tests are about.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                reads = self.reads(self.run_identity_fixture(params, opcache))
                self.assertEqual({row for row in reads if "." in row[1]}, expected)

    def test_parts_of_a_request_array_keep_their_path(self):
        # Plugins copy one form section to a variable or helper; its keys are parameters all the same.
        self.assert_nested_reads({"case": "hs_guards", "post": self.ROWS}, {
            ("POST", "rows.v_isset", "isset"), ("POST", "rows.v_empty", "empty"), ("POST", "rows.v_exists", "isset"),
            ("POST", "rows.v_default", "isset"), ("POST", "rows.v_ternary", "isset"), ("POST", "rows.v_cast", "isset"),
            ("POST", "rows.deep", "read"), ("POST", "rows.deep.v_deep", "isset"),
            ("POST", "items.0.v_item", "isset"), ("POST", "items.0.v_item_exists", "isset"),
            ("POST", "rows.v_helper", "isset"), ("POST", "rows.v_helper_read", "read"),
            ("POST", "rows.v_prop", "isset"), ("POST", "rows.v_ret_list", "read"),
            ("POST", "rows.v_ret_exists", "isset"), ("POST", "rows.v_ret_var", "isset"),
        })

    def test_part_sent_as_a_string_still_names_its_keys(self):
        # The fuzzer first sends rows=fuzz; only this event makes it send rows[key] next. The fixture also checks
        # $r[0] and $r['1']: a character offset is not a parameter, and rows[0] would replace rows in the config.
        self.assert_reads({"case": "hs_scalar", "post": {"rows": "fuzz"}}, {
            ("POST", "rows", "read"), ("POST", "rows", "isset"), ("POST", "rows", "null_coalesce"),
            ("POST", "rows.s_isset", "isset"), ("POST", "rows.s_empty", "empty"),
            ("POST", "rows.s_default", "isset"), ("POST", "rows.s_ternary", "isset"),
            ("POST", "rows.s_return", "isset"),
            # Not through a variable: recorded since before 0.14.0.
            ("POST", "rows.2", "isset"), ("POST", "rows", "silent_read"),
        })

    def test_part_keeps_the_source_it_was_read_from(self):
        # $_REQUEST shares the nested array of $_POST, so the address alone would name POST.
        self.assert_nested_reads({"case": "hs_sources", "post": self.ROWS}, {
            ("REQUEST", "rows.r_isset", "isset"), ("POST", "rows.u_isset", "isset")})

    def test_part_removed_from_post_keeps_its_source(self):
        # $_REQUEST still holds the array, but the plugin took it from $_POST.
        self.assert_nested_reads({"case": "hs_moved", "post": self.ROWS}, {
            ("POST", "rows.m_read", "null_coalesce"), ("POST", "rows.m_isset", "isset")})

    def test_foreach_over_a_part_names_the_compared_element(self):
        # The expected value of a comparison is only useful with the parameter it belongs to.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                artifact = self.run_identity_fixture({"case": "hs_foreach", "post": {"rows": {"role": "1"}}}, opcache)
                self.assertIn(("POST", ["rows", "role"], "hs-expected"), [
                    (e["source"], e["path"], e["comparison_value"]) for e in artifact.get("comparison_events", [])])

    def test_part_of_a_rest_array_stays_rest(self):
        # The REST exporter drops GET and POST events, so a relabelled read would hide the parameter.
        self.assert_nested_reads({"case": "hs_rest", "post": self.ROWS}, {
            ("REST", "POST.rows", "read"), ("REST", "POST.rows.q_read", "null_coalesce")})

    def test_large_request_stays_bounded(self):
        # The variable names its own path; the helper needs a search, which stops after 256 elements.
        post = {**{f"p{index}": "1" for index in range(300)}, **self.ROWS}
        self.assert_nested_reads({"case": "hs_large", "post": post}, {("POST", "rows.l_mark", "isset")})

    def test_plugin_values_are_not_reported_as_parts(self):
        # A false parameter costs probes and versions.
        for rows in ({"o": "1"}, "fuzz"):
            for opcache in (False, True):
                with self.subTest(rows=rows, opcache=opcache):
                    reads = self.reads(self.run_identity_fixture({"case": "hs_negative", "post": {"rows": rows}}, opcache))
                    self.assertEqual({row for row in reads if "no_" in row[1]}, set())

    def test_known_limit_plugin_array_stored_in_post_is_reported(self):
        # The correct result is set(): $cfg is the plugin's own. Once stored in $_POST it has the address of input.
        self.assert_reads({"case": "hs_stored", "post": {"o": "1"}}, {("POST", "cfg.x", "isset")})


SANITIZED_FIXTURE = FUZZER_DIR / "tests" / "fixtures" / "hookphuzz-sanitized-comparison-fixture.php"


@unittest.skipUnless(os.environ.get("HOOKPHUZZ_OPCODE_TEST_CONTAINER"), "requires a Zend test container")
class SanitizedComparisonRuntimeTests(unittest.TestCase):
    """Plugins clean input before they compare it; the expected value must still reach the fuzzer."""

    run_fixture = BoolNotRuntimeTests.run_fixture

    def run_sanitized(self, params, opcache):
        return self.run_fixture(params, opcache, SANITIZED_FIXTURE, "hookphuzz_sanitized_fixture")

    def assert_hint_opens(self, params, parameter, expected, branch):
        for opcache in (False, True):
            with self.subTest(parameter=parameter, expected=expected, opcache=opcache):
                before, artifact = self.run_sanitized(params, opcache)
                self.assertNotIn(branch, before)
                hints = [hint for hint in normalize_comparison_events(artifact, {"query_params": params})
                         if hint["candidate_value"] == expected]
                self.assertEqual([hint["parameter"] for hint in hints], [parameter])
                child = apply_cmplog_hint({"query_params": params}, hints[0])
                after, _ = self.run_sanitized(child["fuzz_params"]["query_params"], opcache)
                self.assertIn(branch, after)

    def compared_values(self, artifact):
        return {(event["runtime_value"], event["comparison_value"])
                for event in artifact.get("comparison_events", []) if event["opcode"] != "FUNCTION_GUARD"}

    def test_switch_after_nested_sanitizers_opens_every_case(self):
        self.assert_hint_opens({"kind": "fuzz"}, "kind", "taxonomy", "kind_taxonomy")
        self.assert_hint_opens({"kind": "fuzz"}, "kind", "user", "kind_user")

    def test_inline_call_result_is_compared(self):
        self.assert_hint_opens({"step": "fuzz"}, "step", "next", "step_next")

    def test_ternary_default_keeps_the_cleaned_input(self):
        self.assert_hint_opens({"plan": "fuzz"}, "plan", "pro", "plan_pro")

    def test_plugin_helper_that_returns_a_cleaned_value(self):
        self.assert_hint_opens({"tab": "fuzz"}, "tab", "general", "tab_general")

    def test_equal_values_still_name_their_own_parameter(self):
        # The first request sends the same value everywhere, so matching by value could not tell these apart.
        params = {"kind": "fuzz", "step": "fuzz", "plan": "fuzz", "tab": "fuzz"}
        self.assert_hint_opens(params, "kind", "user", "kind_user")
        self.assert_hint_opens(params, "plan", "pro", "plan_pro")

    def test_nonce_is_never_reported(self):
        _, artifact = self.run_sanitized({"nonce": "fuzz"}, True)
        self.assertNotIn("expected-nonce", {expected for _, expected in self.compared_values(artifact)})

    def test_value_of_the_plugin_is_not_taken_for_input(self):
        # A false link makes the fuzzer write a value of the plugin into an unrelated parameter.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                _, artifact = self.run_sanitized({"loop": "fuzz", "reuse": "fuzz"}, opcache)
                self.assertEqual({row for row in self.compared_values(artifact) if row[1].endswith("-target")},
                                 {("fuzz", "loop-target"), ("fuzz", "reuse-target")})

    def test_character_offset_of_a_cleaned_value_is_no_parameter(self):
        # offset[0] as a parameter would replace offset in the config.
        for opcache in (False, True):
            with self.subTest(opcache=opcache):
                _, artifact = self.run_sanitized({"offset": "fuzz"}, opcache)
                self.assertIn(["offset"], [event["path"] for event in artifact["events"]])
                self.assertEqual([event["path"] for event in artifact["events"] if len(event["path"]) > 1], [])


if __name__ == "__main__":
    unittest.main()
