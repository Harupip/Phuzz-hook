import re
import sys
import unittest
from pathlib import Path

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from fuzz_guidance.cmplog.function_guards import (
    function_guard_candidates,
    regex_candidates,
)


def guard_event(function, runtime_value="fuzz", comparison_value=None, result=False,
                allowed_values=None, strict=None):
    return {
        "request_id": "r-1", "callback": "Demo::handle", "opcode": "FUNCTION_GUARD",
        "function": function, "source": "GET", "path": ["mode"],
        "runtime_value": runtime_value, "comparison_value": comparison_value,
        "allowed_values": allowed_values, "allowed_values_truncated": False,
        "strict": strict, "result": result, "link": "provenance", "line": 10,
        "callback_context": {"attributed": True, "current_function": "Demo::handle", "depth": 1},
    }


def values(candidates):
    return [candidate["value"] for candidate in candidates]


class ContainsCandidateTests(unittest.TestCase):
    def test_contains_false_prefixes_needle(self):
        candidates = function_guard_candidates(guard_event("strstr", comparison_value="pre_"))
        self.assertEqual(values(candidates)[0], "pre_fuzz")
        self.assertIs(candidates[0]["expected_result"], True)
        self.assertEqual(candidates[0]["reason"], "function_guard:strstr")

    def test_ends_with_false_appends_needle(self):
        candidates = function_guard_candidates(guard_event("str_ends_with", comparison_value=".log"))
        self.assertEqual(values(candidates), ["fuzz.log"])
        self.assertTrue(all(c["expected_result"] is True for c in candidates))

    def test_contains_true_removes_needle_case_insensitive(self):
        candidates = function_guard_candidates(
            guard_event("stripos", runtime_value="aXYb", comparison_value="xy", result=1))
        self.assertEqual(values(candidates), ["ab"])
        self.assertIs(candidates[0]["expected_result"], False)

    def test_case_sensitive_function_removes_only_exact_needle(self):
        candidates = function_guard_candidates(
            guard_event("strpos", runtime_value="aXYbxy", comparison_value="xy", result=4))
        self.assertEqual(values(candidates), ["aXYb"])

    def test_contains_true_removing_everything_gives_x(self):
        candidates = function_guard_candidates(
            guard_event("strpos", runtime_value="xy", comparison_value="xy", result=0))
        self.assertEqual(values(candidates), ["x"])
        self.assertIs(candidates[0]["expected_result"], False)

    def test_removal_repeats_until_needle_is_gone(self):
        candidates = function_guard_candidates(
            guard_event("str_contains", runtime_value="aabb", comparison_value="ab", result=True))
        self.assertEqual(values(candidates), ["x"])

    def test_starts_with_false_only_prefixes(self):
        candidates = function_guard_candidates(
            guard_event("str_starts_with", comparison_value="p_"))
        self.assertEqual(values(candidates), ["p_fuzz"])

    def test_strstr_matched_substring_counts_as_contains(self):
        candidates = function_guard_candidates(
            guard_event("strstr", runtime_value="ab", comparison_value="b", result="b"))
        self.assertEqual(values(candidates), ["a"])
        self.assertIs(candidates[0]["expected_result"], False)

    def test_empty_needle_gives_no_candidate(self):
        for result in (False, 0):
            self.assertEqual(function_guard_candidates(
                guard_event("strpos", comparison_value="", result=result)), [])

    def test_unknown_or_malformed_event_gives_nothing(self):
        self.assertEqual(function_guard_candidates(None), [])
        self.assertEqual(function_guard_candidates(guard_event("strlen", comparison_value="a")), [])
        self.assertEqual(function_guard_candidates(guard_event("strpos", comparison_value=None)), [])
        self.assertEqual(function_guard_candidates(guard_event("strpos", comparison_value=5)), [])
        event = guard_event("strpos", comparison_value="a")
        event["opcode"] = "IS_EQUAL"
        self.assertEqual(function_guard_candidates(event), [])


class InArrayCandidateTests(unittest.TestCase):
    def test_in_array_false_offers_first_three_allowed_values(self):
        candidates = function_guard_candidates(
            guard_event("in_array", allowed_values=["a", "b", "c", "d"]))
        self.assertEqual(values(candidates), ["a", "b", "c"])
        self.assertTrue(all(c["expected_result"] is True for c in candidates))

    def test_in_array_integer_allowlist_gives_strings(self):
        candidates = function_guard_candidates(guard_event("in_array", allowed_values=[1, 2]))
        self.assertEqual(values(candidates), ["1", "2"])
        self.assertTrue(all(isinstance(v, str) for v in values(candidates)))

    def test_in_array_strict_skips_non_string_items(self):
        candidates = function_guard_candidates(
            guard_event("in_array", allowed_values=[1, "b", 2, "c"], strict=True))
        self.assertEqual(values(candidates), ["b", "c"])
        self.assertEqual(function_guard_candidates(
            guard_event("in_array", allowed_values=[1, 2], strict=True)), [])

    def test_in_array_true_offers_value_outside_list(self):
        candidates = function_guard_candidates(
            guard_event("in_array", runtime_value="a", allowed_values=["a"], result=True))
        self.assertEqual(values(candidates), ["a_x"])
        self.assertIs(candidates[0]["expected_result"], False)

    def test_in_array_without_allowed_values_gives_nothing(self):
        self.assertEqual(function_guard_candidates(guard_event("in_array")), [])
        self.assertEqual(function_guard_candidates(
            guard_event("in_array", allowed_values=[])), [])

    def test_candidate_never_equals_runtime_value_or_exceeds_256(self):
        candidates = function_guard_candidates(
            guard_event("in_array", allowed_values=["fuzz", "b", "z" * 257]))
        self.assertEqual(values(candidates), ["b"])
        self.assertEqual(function_guard_candidates(
            guard_event("strpos", comparison_value="n" * 300)), [])


class RegexCandidateTests(unittest.TestCase):
    def test_wpvivid_shape_pattern_generates_matching_name(self):
        found = regex_candidates(r'/wpvivid-.*_.*_.*\.zip$/', "fuzz", True)
        self.assertTrue(found)
        for value in found:
            self.assertTrue(re.search(r'wpvivid-.*_.*_.*\.zip$', value), value)

    def test_anchored_class_and_counted_quantifier(self):
        found = regex_candidates(r'/^[a-z]{3}\d+$/', "fuzz", True)
        self.assertTrue(found)
        for value in found:
            self.assertTrue(re.search(r'^[a-z]{3}\d+$', value), value)

    def test_case_insensitive_flag(self):
        found = regex_candidates('/^ABC$/i', "fuzz", True)
        self.assertTrue(found)
        for value in found:
            self.assertTrue(re.search('^ABC$', value, re.I), value)

    def test_alternation_takes_first_branch(self):
        self.assertEqual(regex_candidates(r'#^(foo|bar)-\w+$#', "fuzz", True), ["foo-a"])

    def test_negated_class_gets_a_valid_character(self):
        found = regex_candidates(r'/^[^a-z]+$/', "fuzz", True)
        self.assertTrue(found and re.search(r'^[^a-z]+$', found[0]))

    def test_not_match_direction(self):
        found = regex_candidates('/^safe/', "fuzz", False)
        self.assertTrue(found)
        for value in found:
            self.assertIsNone(re.search('^safe', value), value)

    def test_not_match_direction_drops_candidates_that_still_match(self):
        self.assertEqual(regex_candidates('/a*/', "fuzz", False), [])

    def test_unsupported_constructs_return_none(self):
        for pattern in ('/a/u', '/a/s', '/a/x', '/(?=a)/', r'/(a)\1/', r'/\bword/',
                        '/(?P<n>a)/', '/a+?/', '/((((a))))/', '/[[:alpha:]]/', 'nodelimiter',
                        '/unterminated'):
            with self.subTest(pattern=pattern):
                self.assertIsNone(regex_candidates(pattern, "fuzz", True))

    def test_huge_repeat_counts_are_unsupported_and_fast(self):
        import time
        start = time.monotonic()
        for pattern in ('/^a{1000000000}$/', '/^a{257}$/', '/^(a{200}){200}$/',
                        '/^((a{100}){100}){100}$/'):
            with self.subTest(pattern=pattern):
                self.assertIsNone(regex_candidates(pattern, "fuzz", True))
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertTrue(regex_candidates('/^a{256}$/', "fuzz", True))

    def test_preg_match_zero_result_wants_match_and_flips_to_one(self):
        candidates = function_guard_candidates(
            guard_event("preg_match", comparison_value='/^x+$/', result=0))
        self.assertEqual(values(candidates), ["x"])
        self.assertEqual(candidates[0]["expected_result"], 1)
        self.assertEqual(candidates[0]["reason"], "function_guard:preg_match")

    def test_preg_match_one_result_wants_non_match_and_flips_to_zero(self):
        candidates = function_guard_candidates(
            guard_event("preg_match", comparison_value='/^fuzz$/', result=1))
        self.assertTrue(candidates)
        self.assertTrue(all(c["expected_result"] == 0 for c in candidates))
        self.assertTrue(all(not re.search('^fuzz$', v) for v in values(candidates)))

    def test_preg_match_error_result_gives_no_candidate(self):
        # result False is a PCRE error, not a non-match: flipping it is meaningless
        self.assertEqual(function_guard_candidates(
            guard_event("preg_match", comparison_value='/^x+$/', result=False)), [])

    def test_preg_match_unsupported_pattern_gives_no_candidate(self):
        self.assertEqual(function_guard_candidates(
            guard_event("preg_match", comparison_value=r'/\bw/', result=0)), [])


if __name__ == "__main__":
    unittest.main()
