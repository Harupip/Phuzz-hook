"""Benchmark harness tests.

The harness is the yardstick for every online-linked change: if it silently
skips runs, pairs hooks wrongly, or misses a drop versus the baseline, a
regression in config discovery looks like progress. Each test pins one of
those failure modes.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path


FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from config_comparison import benchmark  # noqa: E402


AJAX = "http://web/wp-admin/admin-ajax.php"


def ajax_config(action: str, body: list[dict], fixed: list[str], fuzz: list[str], *, header: bool = False) -> dict:
    config = {
        "target": AJAX,
        "methods": ["POST"],
        "query_params": {"weight": 1, "fixed": ["action"], "fuzz": [], "data": [{"name": "action", "value": action}]},
        "body_params": {"weight": 1, "fixed": fixed, "fuzz": fuzz, "data": body},
    }
    if header:
        config["headers"] = {
            "weight": 1,
            "fixed": ["Content\\-Type"],
            "fuzz": [],
            "data": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
        }
    return config


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_run(runs: Path, slug: str, stamp: str, status: str, exports: dict[str, dict], reasons: dict[str, str] | None = None) -> Path:
    run_dir = runs / f"{slug}-{stamp}"
    candidates = []
    batch_candidates = []
    for hook, config in exports.items():
        name = f"fuzzer-config.{hook}.json"
        write_json(run_dir / "final-configs" / name, config)
        candidates.append({
            "hook_name": hook,
            "selected_version": "v2",
            # Absolute path from another machine: the harness must fall back to final-configs/<name>.
            "exported_configs": [
                {"version": "v1", "config_path": f"C:/elsewhere/final-configs/{hook}.v1.json"},
                {"version": "v2", "config_path": f"C:/elsewhere/final-configs/{name}"},
            ],
        })
    for hook, reason in (reasons or {}).items():
        batch_candidates.append({"hook_name": hook, "terminal_status": "BOUNDED_ONLINE_COMPLETE", "terminal_reason": reason})
    write_json(run_dir / "final-config-summary.json", {"schema_version": 1, "candidates": candidates})
    write_json(run_dir / "batch-state.json", {
        "mode": "online-linked-batch",
        "plugin_slug": slug,
        "legacy_run_id": run_dir.name,
        "campaign_status": status,
        "candidates": batch_candidates,
    })
    return run_dir


def write_reference(refs: Path, dirname: str, endpoint: str, config: dict) -> None:
    write_json(refs / dirname / endpoint / f"fuzzer-config.{endpoint}.json", config)


class BenchmarkFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.runs = root / "runs"
        self.refs = root / "refs"
        self.runs.mkdir()
        self.refs.mkdir()
        self.root = root

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def score(self) -> dict:
        return benchmark.build_report(self.runs, self.refs)


class PairingAndMetricsTests(BenchmarkFixture):
    def test_exact_config_scores_perfect_and_matches(self) -> None:
        ref = ajax_config("do-a", [{"name": "nonce", "value": "x"}], ["nonce"], ["id"])
        write_reference(self.refs, "1000-alpha.1.2.zip", "a", ref)
        actual = ajax_config("do-a", [{"name": "nonce", "value": "x"}], ["nonce"], ["id"])
        write_run(self.runs, "alpha", "20261101T000000Z", "complete", {"wp_ajax_do-a": actual})

        plugin = self.score()["plugins"]["alpha"]

        self.assertEqual(plugin["status"], "SCORED")
        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)
        self.assertEqual(plugin["metrics"]["param_recall"], 1.0)
        self.assertEqual(plugin["metrics"]["param_precision"], 1.0)
        self.assertEqual(plugin["metrics"]["classification_agreement"], 1.0)
        self.assertEqual(plugin["metrics"]["param_match_count"], 1)

    def test_missing_param_and_wrong_classification_lower_scores(self) -> None:
        # Reference: token fixed, other fuzz, option_id fuzz via selector only (no data entry).
        ref = ajax_config("do-b", [{"name": "token", "value": "fuzz"}, {"name": "other", "value": "fuzz"}], ["token"], ["option_id", "other"])
        write_reference(self.refs, "1000-beta.zip", "b", ref)
        # Actual: has token + option_id, misses other, puts option_id in fixed. Content-Type header is noise.
        actual = ajax_config(
            "do-b",
            [{"name": "token", "value": "probe"}, {"name": "option_id", "value": "fuzz"}],
            ["token", "option_id"],
            [],
            header=True,
        )
        write_run(self.runs, "beta", "20261101T000000Z", "complete", {"wp_ajax_do-b": actual})

        plugin = self.score()["plugins"]["beta"]
        pair = plugin["pairs"][0]

        # Reference params: action, token, other, option_id (selector literal counts). Actual hits 3 of 4.
        self.assertEqual(pair["missing_params"], ["body_params:other"])
        # option_id is in the reference fuzz selector, so it is not extra; the header is excluded as noise.
        self.assertEqual(pair["extra_params"], [])
        self.assertEqual(pair["ignored_params"], ["headers:Content-Type"])
        self.assertEqual(plugin["metrics"]["param_recall"], 0.75)
        self.assertEqual(plugin["metrics"]["param_precision"], 1.0)
        # Shared: action(fixed/fixed), token(fixed/fixed), option_id(fuzz/fixed) -> 2/3 agree.
        self.assertEqual(pair["classification_mismatches"], ["body_params:option_id"])
        # The diff report needs both what is shared and which side made a param fixed or fuzz.
        self.assertEqual(pair["shared_params"], ["body_params:option_id", "body_params:token", "query_params:action"])
        self.assertEqual(pair["classification_differences"],
                         [{"param": "body_params:option_id", "reference": "fuzz", "actual": "fixed"}])
        # The side-by-side view also needs fixed/fuzz of params only one side has (`other`).
        self.assertEqual(pair["param_classes"]["reference"], {
            "body_params:option_id": "fuzz", "body_params:other": "fuzz", "body_params:token": "fixed",
            "query_params:action": "fixed"})
        self.assertEqual(pair["param_classes"]["actual"], {
            "body_params:option_id": "fixed", "body_params:token": "fixed", "query_params:action": "fixed"})
        self.assertAlmostEqual(plugin["metrics"]["classification_agreement"], 2 / 3)
        self.assertEqual(plugin["metrics"]["param_match_count"], 0)

    def test_same_callback_and_param_names_is_param_match_despite_value_differences(self) -> None:
        # Reviewers judge a config by "right callback + right params". Placeholder spelling
        # (fuzz/FUZZ), weight, the always-present Content-Type header and fixed/fuzz choice
        # must not hide that.
        ref = ajax_config("p-a", [{"name": "nonce", "value": "fuzz"}, {"name": "other", "value": "fuzz"}], ["nonce"], ["option_id", "other"])
        actual = ajax_config(
            "p-a",
            [{"name": "nonce", "value": "FUZZ"}, {"name": "other", "value": "x"}, {"name": "option_id", "value": "fuzz"}],
            ["nonce", "other"],
            ["option_id"],
            header=True,
        )
        actual["body_params"]["weight"] = 3
        write_reference(self.refs, "1000-pi.zip", "a", ref)
        write_run(self.runs, "pi", "20261101T000000Z", "complete", {"wp_ajax_p-a": actual})

        plugin = self.score()["plugins"]["pi"]
        pair = plugin["pairs"][0]

        self.assertTrue(pair["param_match"])
        self.assertEqual(plugin["metrics"]["param_match_count"], 1)

    def test_missing_or_extra_param_name_is_not_param_match(self) -> None:
        ref = ajax_config("q-a", [{"name": "nonce", "value": "x"}, {"name": "id", "value": "x"}], ["nonce"], ["id"])
        write_reference(self.refs, "1000-tau.zip", "a", ref)
        write_reference(self.refs, "1000-tau.zip", "b", ajax_config("q-b", [{"name": "id", "value": "x"}], [], ["id"]))
        write_run(self.runs, "tau", "20261101T000000Z", "complete", {
            "wp_ajax_q-a": ajax_config("q-a", [{"name": "nonce", "value": "x"}], ["nonce"], []),
            "wp_ajax_q-b": ajax_config("q-b", [{"name": "id", "value": "x"}, {"name": "debug", "value": "x"}], [], ["id"]),
        })

        plugin = self.score()["plugins"]["tau"]
        pairs = {pair["hook"]: pair for pair in plugin["pairs"]}

        self.assertFalse(pairs["wp_ajax_q-a"]["param_match"])  # missing id
        self.assertFalse(pairs["wp_ajax_q-b"]["param_match"])  # extra debug
        self.assertEqual(plugin["metrics"]["param_match_count"], 0)

    def test_body_action_beside_query_action_is_ignored_on_both_sides(self) -> None:
        # admin-ajax dispatches on $_REQUEST['action']; a body copy next to the query action names
        # the same hook, so it is a transport detail, not a discovered parameter. References add it
        # inconsistently (fuzz in one, absent in others), so it is dropped from both sides.
        ref_without = ajax_config("u-a", [{"name": "id", "value": "x"}], [], ["id"])
        ref_with = ajax_config("u-b", [{"name": "action", "value": "fuzz"}, {"name": "id", "value": "x"}], [], ["action", "id"])
        write_reference(self.refs, "1000-ups.zip", "a", ref_without)
        write_reference(self.refs, "1000-ups.zip", "b", ref_with)
        write_run(self.runs, "ups", "20261101T000000Z", "complete", {
            "wp_ajax_u-a": ajax_config("u-a", [{"name": "action", "value": "u-a"}, {"name": "id", "value": "x"}], ["action"], ["id"]),
            "wp_ajax_u-b": ajax_config("u-b", [{"name": "id", "value": "x"}], [], ["id"]),
        })

        plugin = self.score()["plugins"]["ups"]
        pairs = {pair["hook"]: pair for pair in plugin["pairs"]}

        self.assertTrue(pairs["wp_ajax_u-a"]["param_match"])
        self.assertEqual(pairs["wp_ajax_u-a"]["ignored_params"], ["body_params:action"])
        self.assertTrue(pairs["wp_ajax_u-b"]["param_match"])
        self.assertEqual(plugin["metrics"]["param_match_count"], 2)

    def test_body_action_without_query_action_still_counts(self) -> None:
        # Without a query action the body action is the dispatch parameter itself: dropping it
        # would hide a config that cannot reach its callback.
        ref = ajax_config("v-a", [{"name": "id", "value": "x"}], [], ["id"])
        body_only = {"target": AJAX, "methods": ["POST"], "body_params": {"weight": 1, "fixed": ["action"], "fuzz": ["id"], "data": [
            {"name": "action", "value": "v-a"}, {"name": "id", "value": "x"}]}}
        write_reference(self.refs, "1000-phi.zip", "a", ref)
        write_run(self.runs, "phi", "20261101T000000Z", "complete", {"wp_ajax_v-a": body_only})

        pair = self.score()["plugins"]["phi"]["pairs"][0]

        self.assertFalse(pair["param_match"])
        self.assertEqual(pair["missing_params"], ["query_params:action"])
        self.assertEqual(pair["extra_params"], ["body_params:action"])

    def test_nonce_only_in_generated_config_is_not_scored_but_reported(self) -> None:
        # check_ajax_referer(..., 'security') reads security, then WordPress falls back to
        # _ajax_nonce and _wpnonce. Discovery sees all three; only 15% of experiment references
        # list any nonce, so scoring them would grade the reference author, not the tool.
        ref = ajax_config("n-a", [{"name": "slug", "value": "x"}], [], ["slug"])
        actual = ajax_config("n-a", [{"name": "slug", "value": "x"}, {"name": "security", "value": "FUZZ"},
                                     {"name": "_ajax_nonce", "value": "FUZZ"}, {"name": "_wpnonce", "value": "FUZZ"}],
                             ["security", "_ajax_nonce", "_wpnonce"], ["slug"])
        write_reference(self.refs, "1000-nu.zip", "a", ref)
        write_run(self.runs, "nu", "20261101T000000Z", "complete", {"wp_ajax_n-a": actual})

        plugin = self.score()["plugins"]["nu"]
        pair = plugin["pairs"][0]

        self.assertTrue(pair["param_match"])
        self.assertEqual(pair["extra_params"], [])
        self.assertEqual(plugin["metrics"]["param_precision"], 1.0)
        # Not scored, but a reviewer can still see the tool found nonces the reference lacks.
        self.assertEqual(pair["nonce_differences"], {
            "only_reference": [],
            "only_actual": ["body_params:_ajax_nonce", "body_params:_wpnonce", "body_params:security"],
        })

    def test_nonce_only_in_reference_is_not_scored_but_reported(self) -> None:
        ref = ajax_config("n-b", [{"name": "slug", "value": "x"}, {"name": "nonce", "value": "fuzz"}], ["nonce"], ["slug"])
        actual = ajax_config("n-b", [{"name": "slug", "value": "x"}], [], ["slug"])
        write_reference(self.refs, "1000-xi.zip", "a", ref)
        write_run(self.runs, "xi", "20261101T000000Z", "complete", {"wp_ajax_n-b": actual})

        plugin = self.score()["plugins"]["xi"]
        pair = plugin["pairs"][0]

        self.assertTrue(pair["param_match"])
        self.assertEqual(pair["missing_params"], [])
        self.assertEqual(plugin["metrics"]["param_recall"], 1.0)
        # A tool that stops discovering nonces must stay visible even though it costs no score.
        self.assertEqual(pair["nonce_differences"], {"only_reference": ["body_params:nonce"], "only_actual": []})

    def test_ignoring_nonce_does_not_hide_a_missing_ordinary_param(self) -> None:
        ref = ajax_config("n-c", [{"name": "slug", "value": "x"}, {"name": "nonce", "value": "fuzz"}], ["nonce"], ["slug"])
        actual = ajax_config("n-c", [{"name": "nonce", "value": "FUZZ"}], ["nonce"], [])
        write_reference(self.refs, "1000-omicron.zip", "a", ref)
        write_run(self.runs, "omicron", "20261101T000000Z", "complete", {"wp_ajax_n-c": actual})

        pair = self.score()["plugins"]["omicron"]["pairs"][0]

        self.assertFalse(pair["param_match"])
        self.assertEqual(pair["missing_params"], ["body_params:slug"])
        self.assertEqual(pair["nonce_differences"], {"only_reference": [], "only_actual": []})

    def test_reference_with_placeholder_copy_of_query_action_is_scored(self) -> None:
        # 12 experiment references list query `action` twice: the hook name and a "fuzz" placeholder,
        # with `action` in both fixed and fuzz. PHUZZ lets fixed win, so action is never mutated;
        # dropping the placeholder row is what the fuzzer effectively runs, and the hook can be scored.
        ref = ajax_config("w-a", [{"name": "nonce", "value": "fuzz"}], [], ["nonce"])
        ref["query_params"] = {"weight": 1, "fixed": ["action", "nonce"], "fuzz": ["action"], "data": [
            {"name": "action", "value": "w-a"}, {"name": "action", "value": "fuzz"}]}
        actual = ajax_config("w-a", [{"name": "nonce", "value": "fuzz"}], [], ["nonce"])
        actual["query_params"] = {"weight": 1, "fixed": ["action", "nonce"], "fuzz": ["action"], "data": [
            {"name": "action", "value": "w-a"}]}
        write_reference(self.refs, "1000-omega.zip", "a", ref)
        write_run(self.runs, "omega", "20261101T000000Z", "complete", {"wp_ajax_w-a": actual})

        plugin = self.score()["plugins"]["omega"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)
        self.assertTrue(plugin["pairs"][0]["param_match"])
        self.assertEqual(len(plugin["reference_adjustments"]), 1)
        self.assertIn("query_params:action", plugin["reference_adjustments"][0])

    def test_reference_with_two_real_query_actions_stays_an_error(self) -> None:
        # Two different hook names cannot be resolved by dropping a placeholder: fail loud.
        ref = ajax_config("x-a", [], [], [])
        ref["query_params"]["data"].append({"name": "action", "value": "x-b"})
        write_reference(self.refs, "1000-chi.zip", "a", ref)
        write_run(self.runs, "chi", "20261101T000000Z", "complete", {"wp_ajax_x-a": ajax_config("x-a", [], [], [])})

        plugin = self.score()["plugins"]["chi"]

        self.assertEqual(plugin["reference_adjustments"], [])
        self.assertTrue(any("duplicate_parameter" in e for e in plugin["errors"]))
        self.assertEqual(plugin["metrics"]["hook_recall"], None)

    def test_request_metric_ignores_query_vs_body_transport(self) -> None:
        # Plugins reading $_REQUEST accept a param from GET or POST; the strict metric still
        # tells them apart (needed for query `action` fixed vs body `action` fuzz), the request metric does not.
        ref = {"target": AJAX, "methods": ["GET"], "query_params": {"weight": 1, "fixed": ["action"], "fuzz": ["url"], "data": [
            {"name": "action", "value": "r-a"}, {"name": "url", "value": "fuzz"}, {"name": "width", "value": "fuzz"}]}}
        actual = {"target": AJAX, "methods": ["POST"], "body_params": {"weight": 1, "fixed": ["action"], "fuzz": ["url"], "data": [
            {"name": "action", "value": "r-a"}, {"name": "url", "value": "fuzz"}]}}
        write_reference(self.refs, "1000-rho.zip", "a", ref)
        write_run(self.runs, "rho", "20261101T000000Z", "complete", {"wp_ajax_r-a": actual})

        metrics = self.score()["plugins"]["rho"]["metrics"]

        self.assertEqual(metrics["param_recall"], 0.0)
        self.assertEqual(metrics["request_param_recall"], 2 / 3)
        self.assertEqual(metrics["request_param_precision"], 1.0)

    def test_request_metric_counts_action_in_both_sections_once(self) -> None:
        both = ajax_config("s-a", [{"name": "action", "value": "fuzz"}, {"name": "id", "value": "x"}], [], ["action", "id"])
        write_reference(self.refs, "1000-sig.zip", "a", both)
        write_run(self.runs, "sig", "20261101T000000Z", "complete", {"wp_ajax_s-a": both})

        plugin = self.score()["plugins"]["sig"]

        self.assertEqual(plugin["counts"]["request_reference_params"], 2)  # action, id
        self.assertEqual(plugin["metrics"]["request_param_recall"], 1.0)

    def test_reference_hook_without_export_lowers_hook_recall(self) -> None:
        write_reference(self.refs, "1000-gamma.zip", "a", ajax_config("g-a", [], [], []))
        write_reference(self.refs, "1000-gamma.zip", "b", ajax_config("g-b", [], [], []))
        write_run(self.runs, "gamma", "20261101T000000Z", "complete", {
            "wp_ajax_g-a": ajax_config("g-a", [], [], []),
            "wp_ajax_g-extra": ajax_config("g-extra", [], [], []),
        })

        plugin = self.score()["plugins"]["gamma"]

        self.assertEqual(plugin["metrics"]["hook_recall"], 0.5)
        self.assertEqual(plugin["missing_hooks"], ["wp_ajax_g-b"])
        self.assertEqual(plugin["unreferenced_exports"], ["wp_ajax_g-extra"])

    def test_missing_reference_hooks_use_wordpress_hook_names(self) -> None:
        """PHUZZ-old-only hooks are named like HookPhuzz exports (wp_ajax_[nopriv_]x, admin_post_x).

        The report lists both sides next to each other; two naming schemes make the same hook look different.
        """
        write_json(self.refs / "1000-omicron.zip" / "h" / "fuzzer-config.nopriv_o-a.json", ajax_config("o-a", [], [], []))
        admin_post = {**ajax_config("o-p", [], [], []), "target": "http://web/wp-admin/admin-post.php"}
        write_reference(self.refs, "1000-omicron.zip", "p", admin_post)
        write_run(self.runs, "omicron", "20261101T000000Z", "complete", {})

        plugin = self.score()["plugins"]["omicron"]

        self.assertEqual(plugin["missing_hooks"], ["admin_post_o-p", "wp_ajax_nopriv_o-a"])

    def test_auth_and_nopriv_exports_both_pair_with_one_reference(self) -> None:
        write_reference(self.refs, "1000-delta.zip", "a", ajax_config("d-a", [], [], []))
        write_run(self.runs, "delta", "20261101T000000Z", "complete", {
            "wp_ajax_d-a": ajax_config("d-a", [], [], []),
            "wp_ajax_nopriv_d-a": ajax_config("d-a", [], [], []),
        })

        plugin = self.score()["plugins"]["delta"]

        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)
        self.assertEqual(sorted(pair["hook"] for pair in plugin["pairs"]), ["wp_ajax_d-a", "wp_ajax_nopriv_d-a"])

    def test_auth_and_nopriv_references_pair_with_matching_export(self) -> None:
        # Experiment marks the unauthenticated variant only by the `nopriv_` filename prefix.
        write_json(self.refs / "1000-iota.zip" / "h" / "fuzzer-config.i-a.json",
                   ajax_config("i-a", [{"name": "auth_only", "value": "x"}], ["auth_only"], []))
        write_json(self.refs / "1000-iota.zip" / "h" / "fuzzer-config.nopriv_i-a.json", ajax_config("i-a", [], [], []))
        write_run(self.runs, "iota", "20261101T000000Z", "complete", {
            "wp_ajax_i-a": ajax_config("i-a", [{"name": "auth_only", "value": "x"}], ["auth_only"], []),
            "wp_ajax_nopriv_i-a": ajax_config("i-a", [], [], []),
        })

        plugin = self.score()["plugins"]["iota"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["counts"]["reference_hooks"], 2)
        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)
        self.assertEqual(plugin["metrics"]["param_recall"], 1.0)
        self.assertEqual(plugin["metrics"]["param_precision"], 1.0)

    def test_action_in_query_and_body_uses_query_action(self) -> None:
        # Fuzzing POST `action` puts it in both sections; the query value names the hook.
        def both(action: str) -> dict:
            return ajax_config(action, [{"name": "action", "value": "fuzz"}], [], ["action"])
        write_reference(self.refs, "1000-kappa.zip", "a", both("k-a"))
        write_run(self.runs, "kappa", "20261101T000000Z", "complete", {"wp_ajax_k-a": both("k-a")})

        plugin = self.score()["plugins"]["kappa"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["metrics"]["param_match_count"], 1)

    def test_unexported_candidate_is_missing_hook_not_error(self) -> None:
        write_reference(self.refs, "1000-lam.zip", "a", ajax_config("l-a", [], [], []))
        run_dir = write_run(self.runs, "lam", "20261101T000000Z", "complete", {})
        write_json(run_dir / "final-config-summary.json", {"schema_version": 1, "candidates": [
            {"hook_name": "wp_ajax_l-a", "selected_version": None, "exported_configs": []}]})

        plugin = self.score()["plugins"]["lam"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["missing_hooks"], ["wp_ajax_l-a"])
        self.assertEqual(plugin["counts"]["unexported_candidates"], 1)

    def test_static_fallback_covers_a_reference_hook_without_raising_recall(self) -> None:
        # Static primary copies the PHUZZ old config of a hook the run exported nothing for: the result is
        # not below PHUZZ old, but the run did not prove that hook, so hook recall stays the run's own.
        config_b = ajax_config("f-b", [{"name": "q", "value": "fuzz"}], [], ["q"])
        write_reference(self.refs, "1000-phi.zip", "a", ajax_config("f-a", [], [], []))
        write_reference(self.refs, "1000-phi.zip", "b", config_b)
        run_dir = write_run(self.runs, "phi", "20261101T000000Z", "PARTIAL", {"wp_ajax_f-a": ajax_config("f-a", [], [], [])})
        write_json(run_dir / "static-fallback-configs" / "fuzzer-config.f-b.json", config_b)
        summary = json.loads((run_dir / "final-config-summary.json").read_text(encoding="utf-8"))
        summary["static_fallback"] = [{"hook_name": "wp_ajax_f-b", "reason": "NOT_RUN", "configs": [
            {"config_path": "C:/elsewhere/static-fallback-configs/fuzzer-config.f-b.json"}]}]
        write_json(run_dir / "final-config-summary.json", summary)

        plugin = benchmark.build_run_report(run_dir, self.refs / "1000-phi.zip")["plugins"]["phi"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["missing_hooks"], [])
        self.assertEqual(plugin["fallback_hooks"], ["wp_ajax_f-b"])
        self.assertEqual(plugin["counts"]["fallback_reference_hooks"], 1)
        self.assertEqual(plugin["metrics"]["hook_recall"], 0.5)
        # Some fallback hooks were fuzzed, so the label may only say the run verified no config for them.
        self.assertIn("(static fallback, no verified config from this run):\n  - `wp_ajax_f-b`", benchmark.render_markdown(
            benchmark.build_run_report(run_dir, self.refs / "1000-phi.zip")))

    def test_static_fallback_of_a_run_made_before_the_folder_rename_still_loads(self) -> None:
        # Runs before 2026-12-24 keep fallback-configs/ on disk; they must stay comparable.
        config = ajax_config("o-a", [], [], [])
        write_reference(self.refs, "1000-psi.zip", "a", config)
        run_dir = write_run(self.runs, "psi", "20261101T000000Z", "PARTIAL", {})
        write_json(run_dir / "fallback-configs" / "fuzzer-config.o-a.json", config)
        summary = json.loads((run_dir / "final-config-summary.json").read_text(encoding="utf-8"))
        summary["static_fallback"] = [{"hook_name": "wp_ajax_o-a", "reason": "NOT_RUN", "configs": [
            {"config_path": "C:\\elsewhere\\fallback-configs\\fuzzer-config.o-a.json"}]}]
        write_json(run_dir / "final-config-summary.json", summary)

        plugin = benchmark.build_run_report(run_dir, self.refs / "1000-psi.zip")["plugins"]["psi"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["fallback_hooks"], ["wp_ajax_o-a"])

    def test_static_fallback_accepts_the_placeholder_action_its_reference_accepts(self) -> None:
        # PHUZZ old adds a second query action ("fuzz") when the plugin reads $_REQUEST['action']. The fallback
        # is a byte copy of that config, so it must load whenever the reference does.
        config = ajax_config("d-a", [], [], [])
        config["query_params"]["data"].append({"name": "action", "value": "fuzz"})
        config["query_params"]["fuzz"].append("action")
        write_reference(self.refs, "1000-chi.zip", "a", config)
        run_dir = write_run(self.runs, "chi", "20261101T000000Z", "PARTIAL", {})
        write_json(run_dir / "static-fallback-configs" / "fuzzer-config.d-a.json", config)
        summary = json.loads((run_dir / "final-config-summary.json").read_text(encoding="utf-8"))
        summary["static_fallback"] = [{"hook_name": "wp_ajax_d-a", "reason": "NOT_RUN",
                                       "configs": [{"config_path": "static-fallback-configs/fuzzer-config.d-a.json"}]}]
        write_json(run_dir / "final-config-summary.json", summary)

        plugin = benchmark.build_run_report(run_dir, self.refs / "1000-chi.zip")["plugins"]["chi"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["missing_hooks"], [])
        self.assertEqual(plugin["fallback_hooks"], ["wp_ajax_d-a"])

    def test_older_summary_schema_uses_candidate_config_path(self) -> None:
        write_reference(self.refs, "1000-mu.zip", "a", ajax_config("m-a", [], [], []))
        run_dir = write_run(self.runs, "mu", "20261101T000000Z", "complete", {"wp_ajax_m-a": ajax_config("m-a", [], [], [])})
        write_json(run_dir / "final-config-summary.json", {"schema_version": 1, "candidates": [
            {"hook_name": "wp_ajax_m-a", "selected_version": "v3",
             "config_path": "C:\\elsewhere\\final-configs\\fuzzer-config.wp_ajax_m-a.json"}]})

        plugin = self.score()["plugins"]["mu"]

        self.assertEqual(plugin["errors"], [])
        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)

    def test_export_without_action_is_plugin_error_not_crash(self) -> None:
        write_reference(self.refs, "1000-eta.zip", "a", ajax_config("h-a", [], [], []))
        no_action = {"target": AJAX, "methods": ["POST"], "body_params": {"fixed": [], "fuzz": [], "data": []}}
        write_run(self.runs, "eta", "20261101T000000Z", "complete", {
            "wp_ajax_h-a": ajax_config("h-a", [], [], []),
            "wp_ajax_broken": no_action,
        })

        plugin = self.score()["plugins"]["eta"]

        self.assertEqual(plugin["metrics"]["hook_recall"], 1.0)
        self.assertEqual(len(plugin["errors"]), 1)
        self.assertIn("wp_ajax_broken", plugin["errors"][0])

    def test_terminal_reasons_are_counted(self) -> None:
        write_reference(self.refs, "1000-eps.zip", "a", ajax_config("e-a", [], [], []))
        write_run(self.runs, "eps", "20261101T000000Z", "complete", {"wp_ajax_e-a": ajax_config("e-a", [], [], [])},
                  reasons={"h1": "BUDGET_EXPIRED", "h2": "BUDGET_EXPIRED", "h3": "HARD_CANDIDATE_TIME_CAP"})

        report = self.score()

        self.assertEqual(report["plugins"]["eps"]["terminal_reasons"], {"BUDGET_EXPIRED": 2, "HARD_CANDIDATE_TIME_CAP": 1})
        self.assertEqual(report["aggregate"]["terminal_reasons"]["BUDGET_EXPIRED"], 2)


class RunSelectionTests(BenchmarkFixture):
    def test_uses_latest_completed_run_and_lists_newer_incomplete_as_skipped(self) -> None:
        write_reference(self.refs, "1000-alpha.zip", "a", ajax_config("do-a", [], [], []))
        write_run(self.runs, "alpha", "20261101T000000Z", "complete", {"wp_ajax_do-a": ajax_config("do-a", [], [], [])})
        newer = write_run(self.runs, "alpha", "20261102T000000Z", "PARTIAL", {})

        report = self.score()

        self.assertEqual(report["plugins"]["alpha"]["run"], "alpha-20261101T000000Z")
        self.assertIn({"run": newer.name, "reason": "campaign_status=PARTIAL"}, report["skipped_runs"])

    def test_plugin_without_completed_run_is_reported_not_dropped(self) -> None:
        write_reference(self.refs, "1000-alpha.zip", "a", ajax_config("do-a", [], [], []))
        write_run(self.runs, "alpha", "20261102T000000Z", "PARTIAL", {})

        self.assertEqual(self.score()["plugins"]["alpha"]["status"], "NO_COMPLETED_RUN")

    def test_plugin_without_reference_is_no_reference(self) -> None:
        write_run(self.runs, "zeta", "20261101T000000Z", "complete", {"wp_ajax_z": ajax_config("z", [], [], [])})

        plugin = self.score()["plugins"]["zeta"]

        self.assertEqual(plugin["status"], "NO_REFERENCE")
        self.assertNotIn("zeta", [p for p, v in self.score()["plugins"].items() if v["status"] == "SCORED"])

    def test_reference_dir_slug_parsing(self) -> None:
        self.assertEqual(benchmark.reference_slug("1000000-cookie-notice.2.4.8.zip"), "cookie-notice")
        self.assertEqual(benchmark.reference_slug("300000-cmb2.zip"), "cmb2")
        self.assertEqual(benchmark.reference_slug("1000000-wp-file-manager.zip"), "wp-file-manager")
        self.assertEqual(benchmark.reference_slug("400000-intuitive-custom-post-order.3.1.4.1.zip"), "intuitive-custom-post-order")


class BaselineAndCliTests(BenchmarkFixture):
    def _setup_beta(self, actual_body: list[dict]) -> None:
        ref = ajax_config("do-b", [{"name": "token", "value": "x"}, {"name": "other", "value": "x"}], ["token"], ["other"])
        write_reference(self.refs, "1000-beta.zip", "b", ref)
        write_run(self.runs, "beta", "20261101T000000Z", "complete",
                  {"wp_ajax_do-b": ajax_config("do-b", actual_body, ["token"], ["other"])})

    def test_metric_drop_versus_baseline_is_regression(self) -> None:
        self._setup_beta([{"name": "token", "value": "x"}, {"name": "other", "value": "x"}])
        baseline = self.score()
        self.runs = self.root / "runs2"
        self.runs.mkdir()
        write_run(self.runs, "beta", "20261102T000000Z", "complete",
                  {"wp_ajax_do-b": ajax_config("do-b", [{"name": "token", "value": "x"}], ["token"], [])})

        regressions = benchmark.diff_baseline(baseline, self.score())["regressions"]

        # Reference params action/token/other; the new run lost `other`.
        self.assertIn({"plugin": "beta", "metric": "param_recall", "baseline": 1.0, "current": 2 / 3}, regressions)

    def test_plugin_scored_in_baseline_but_not_now_is_regression(self) -> None:
        self._setup_beta([{"name": "token", "value": "x"}, {"name": "other", "value": "x"}])
        baseline = self.score()
        (self.root / "empty-runs").mkdir()
        current = benchmark.build_report(self.root / "empty-runs", self.refs)

        regressions = benchmark.diff_baseline(baseline, current)["regressions"]

        self.assertEqual(regressions[0]["plugin"], "beta")
        self.assertEqual(regressions[0]["metric"], "status")

    def test_cli_exit_codes(self) -> None:
        self._setup_beta([{"name": "token", "value": "x"}, {"name": "other", "value": "x"}])
        out = self.root / "report.json"
        args = ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]

        self.assertEqual(benchmark.main(args), 0)
        same_args = ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(self.root / "r2.json")]
        self.assertEqual(benchmark.main(same_args + ["--baseline", str(out)]), 0)

        worse = json.loads(out.read_text(encoding="utf-8"))
        worse["plugins"]["beta"]["metrics"]["param_recall"] = 2.0  # pretend baseline was better
        better_baseline = self.root / "better.json"
        better_baseline.write_text(json.dumps(worse), encoding="utf-8")
        self.assertEqual(benchmark.main(same_args + ["--baseline", str(better_baseline)]), 1)

        self.assertEqual(benchmark.main(["--runs", str(self.root / "missing"), "--references", str(self.refs), "--output", str(out)]), 2)

    def test_output_must_not_overwrite_or_land_inside_inputs(self) -> None:
        """A report written over a reference config or into a run would destroy benchmark input."""
        self._setup_beta([{"name": "token", "value": "x"}])
        reference = next(self.refs.rglob("fuzzer-config*.json"))
        run_file = next(self.runs.rglob("final-config-summary.json"))
        for target in (reference, run_file, self.refs / "report.json", self.runs / "report.json"):
            with self.subTest(target=target.name):
                before = target.read_bytes() if target.exists() else None
                args = ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(target)]
                self.assertEqual(benchmark.main(args), 2)
                self.assertEqual(target.read_bytes() if target.exists() else None, before)

    def test_missing_or_malformed_export_summary_is_not_scored(self) -> None:
        """No export summary means nothing was scored; it must not read as a perfect-looking SCORED run."""
        for name, content in (("missing", None), ("list", []), ("candidates-not-list", {"candidates": {}}),
                              ("candidate-not-object", {"candidates": ["x"]}),
                              ("exports-not-list", {"candidates": [{"hook_name": "wp_ajax_do-b",
                                                                    "selected_version": "v2",
                                                                    "exported_configs": "x"}]})):
            with self.subTest(name=name):
                self._setup_beta([{"name": "token", "value": "x"}])
                summary = next(self.runs.rglob("final-config-summary.json"))
                if content is None:
                    summary.unlink()
                else:
                    summary.write_text(json.dumps(content), encoding="utf-8")
                plugin = self.score()["plugins"]["beta"]
                if name == "exports-not-list":
                    # The summary is readable, but its only selected export is not: nothing was scored.
                    self.assertEqual(plugin["status"], "INVALID_EXPORTS")
                    self.assertTrue(any("exported_configs" in error for error in plugin["errors"]))
                else:
                    self.assertEqual(plugin["status"], "INVALID_EXPORT_SUMMARY")
                    self.assertTrue(plugin["errors"])
                # Callers must see a failure when bad input left nothing to score; the report is still written.
                out = self.root / f"{name}.json"
                self.assertEqual(benchmark.main(
                    ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]), 2)
                self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["plugins"]["beta"]["status"],
                                 plugin["status"])
                shutil.rmtree(self.runs)
                shutil.rmtree(self.refs)
                self.runs.mkdir()
                self.refs.mkdir()

    def test_malformed_export_record_is_a_plugin_error_not_a_crash(self) -> None:
        """One bad record must not lose the whole batch report."""
        good = {"hook_name": "wp_ajax_do-b", "selected_version": "v2",
                "exported_configs": [{"version": "v2", "config_path": "C:/x/final-configs/fuzzer-config.wp_ajax_do-b.json"}]}
        for name, bad in (
            ("missing-config-path", {"hook_name": "wp_ajax_x", "selected_version": "v2",
                                     "exported_configs": [{"version": "v2"}]}),
            ("numeric-config-path", {"hook_name": "wp_ajax_x", "selected_version": "v2",
                                     "exported_configs": [{"version": "v2", "config_path": 7}]}),
            ("missing-hook-name", {"selected_version": "v2", "exported_configs": [
                {"version": "v2", "config_path": "C:/x/final-configs/fuzzer-config.wp_ajax_do-b.json"}]}),
        ):
            with self.subTest(name=name):
                self._setup_beta([{"name": "token", "value": "x"}, {"name": "other", "value": "x"}])
                summary = next(self.runs.rglob("final-config-summary.json"))
                summary.write_text(json.dumps({"candidates": [bad, good]}), encoding="utf-8")
                plugin = self.score()["plugins"]["beta"]
                self.assertEqual(plugin["status"], "SCORED")
                self.assertEqual(plugin["metrics"]["hook_recall"], 1.0, "the valid record is still scored")
                self.assertEqual(len(plugin["errors"]), 1)
                shutil.rmtree(self.runs)
                shutil.rmtree(self.refs)
                self.runs.mkdir()
                self.refs.mkdir()

    def test_run_whose_every_selected_export_is_unreadable_fails(self) -> None:
        """0 pairs + 1 error must not pass as a SCORED run with exit 0."""
        self._setup_beta([{"name": "token", "value": "x"}])
        summary = next(self.runs.rglob("final-config-summary.json"))
        summary.write_text(json.dumps({"candidates": [
            {"hook_name": "wp_ajax_do-b", "selected_version": "v2", "exported_configs": [{"version": "v2"}]}]}),
            encoding="utf-8")
        plugin = self.score()["plugins"]["beta"]
        self.assertEqual(plugin["status"], "INVALID_EXPORTS")
        self.assertEqual(len(plugin["errors"]), 1)
        out = self.root / "report.json"
        self.assertEqual(benchmark.main(
            ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]), 2)
        self.assertTrue(out.exists(), "the report is still written for inspection")

    def test_valid_summary_without_selected_exports_is_scored_as_zero_coverage(self) -> None:
        """A campaign that exported nothing is a real (bad) result, not broken input."""
        self._setup_beta([{"name": "token", "value": "x"}])
        summary = next(self.runs.rglob("final-config-summary.json"))
        summary.write_text(json.dumps({"candidates": [
            {"hook_name": "wp_ajax_do-b", "selected_version": None}]}), encoding="utf-8")
        plugin = self.score()["plugins"]["beta"]
        self.assertEqual(plugin["status"], "SCORED")
        self.assertEqual(plugin["metrics"]["hook_recall"], 0.0)
        out = self.root / "report.json"
        self.assertEqual(benchmark.main(
            ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]), 0)

    def test_output_must_not_overwrite_baseline(self) -> None:
        self._setup_beta([{"name": "token", "value": "x"}])
        out = self.root / "report.json"
        args = ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]
        self.assertEqual(benchmark.main(args), 0)
        before = out.read_bytes()

        # Writing the report over its own baseline would silently destroy the baseline.
        self.assertEqual(benchmark.main(args + ["--baseline", str(out)]), 2)
        self.assertEqual(out.read_bytes(), before)


class MarkdownTests(BenchmarkFixture):
    """The Markdown report answers "where do PHUZZ-old (experiment) and HookPhuzz configs differ".

    Reference = PHUZZ old (experiment output of 01-analyze-plugin.py), actual = HookPhuzz final config.
    A swapped side would tell the reader the opposite tool found a parameter.
    """

    def _section(self, markdown: str, heading: str) -> str:
        start = markdown.index(heading)
        end = markdown.find("\n#", start + len(heading))
        return markdown[start:] if end == -1 else markdown[start:end]

    def test_markdown_puts_each_param_on_its_side(self) -> None:
        ref = ajax_config("do-m", [{"name": "token", "value": "x"}, {"name": "other", "value": "x"}], ["token"], ["other"])
        write_reference(self.refs, "1000-mu.zip", "m", ref)
        actual = ajax_config("do-m", [{"name": "token", "value": "x"}, {"name": "extra", "value": "x"}], [], ["token", "extra"])
        write_run(self.runs, "mu", "20261101T000000Z", "complete", {"wp_ajax_do-m": actual})

        markdown = benchmark.render_markdown(self.score())
        hook = self._section(markdown, "### wp_ajax_do-m")

        # PHUZZ old on the left, HookPhuzz on the right, one param per row; a swapped side would credit the wrong tool.
        self.assertIn("| PHUZZ old | HookPhuzz |", hook)
        self.assertIn("| `query_params:action` (fixed) | `query_params:action` (fixed) |", hook)
        self.assertIn("| `body_params:token` (fixed) | `body_params:token` (fuzz) |", hook)
        self.assertIn("| `body_params:other` (fuzz) | — |", hook)
        self.assertIn("| — | `body_params:extra` (fuzz) |", hook)
        # The last row holds both config paths side by side so the two files can be opened together.
        self.assertRegex(hook, r"\| Config: `[^`]*fuzzer-config\.m\.json` \| Config: `[^`]*fuzzer-config\.wp_ajax_do-m\.json` \|")
        # Totals row of the plugin: hooks both/only-old/only-new, params both/only-old/only-new, fixed/fuzz diffs.
        self.assertIn("| mu | mu-20261101T000000Z | 1 | 0 | 0 | 2 | 1 | 1 | 1 |", markdown)

    def test_markdown_nonce_rows_stay_on_their_side(self) -> None:
        ref = ajax_config("do-n", [{"name": "id", "value": "x"}], [], ["id"])
        write_reference(self.refs, "1000-nu.zip", "n", ref)
        actual = ajax_config("do-n", [{"name": "id", "value": "x"}, {"name": "nonce", "value": "x"}], ["nonce"], ["id"])
        write_run(self.runs, "nu", "20261101T000000Z", "complete", {"wp_ajax_do-n": actual})

        hook = self._section(benchmark.render_markdown(self.score()), "### wp_ajax_do-n")

        self.assertIn("| — | nonce `body_params:nonce` |", hook)

    def test_markdown_identical_hook_is_one_line(self) -> None:
        config = ajax_config("do-s", [{"name": "id", "value": "x"}], [], ["id"])
        write_reference(self.refs, "1000-sigma.zip", "s", config)
        write_run(self.runs, "sigma", "20261101T000000Z", "complete", {"wp_ajax_do-s": config})

        markdown = benchmark.render_markdown(self.score())

        self.assertIn("- Identical hooks:\n  - `wp_ajax_do-s` (2 params)", markdown)
        self.assertNotIn("### wp_ajax_do-s", markdown)

    def test_markdown_lists_only_side_hooks_and_unscored_plugins(self) -> None:
        write_reference(self.refs, "1000-tau.zip", "a", ajax_config("only-old", [], [], []))
        write_reference(self.refs, "1000-tau.zip", "b", ajax_config("both", [], [], []))
        write_run(self.runs, "tau", "20261101T000000Z", "complete", {
            "wp_ajax_both": ajax_config("both", [], [], []),
            "wp_ajax_only-new": ajax_config("only-new", [], [], []),
        })
        write_reference(self.refs, "1000-norun.zip", "n", ajax_config("n", [], [], []))
        write_run(self.runs, "noref", "20261101T000000Z", "complete", {"wp_ajax_z": ajax_config("z", [], [], [])})

        markdown = benchmark.render_markdown(self.score())
        plugin = self._section(markdown, "## tau")

        self.assertIn("- Hooks only PHUZZ old:\n  - `wp_ajax_only-old`", plugin)
        self.assertIn("- Hooks only HookPhuzz:\n  - `wp_ajax_only-new`", plugin)
        self.assertIn("- NO_RUN (1):\n  - norun", markdown)
        self.assertIn("- NO_REFERENCE (1):\n  - noref", markdown)

    def test_markdown_escapes_pipe(self) -> None:
        ref = ajax_config("do-p", [{"name": "a|b", "value": "x"}], [], ["a\\|b"])
        write_reference(self.refs, "1000-pi.zip", "p", ref)
        write_run(self.runs, "pi", "20261101T000000Z", "complete", {"wp_ajax_do-p": ajax_config("do-p", [], [], [])})

        markdown = benchmark.render_markdown(self.score())

        self.assertIn("| `body_params:a\\|b` (fuzz) | — |", markdown)

    def test_cli_writes_markdown_and_rejects_conflicts(self) -> None:
        write_reference(self.refs, "1000-beta.zip", "b", ajax_config("do-b", [], [], []))
        write_run(self.runs, "beta", "20261101T000000Z", "complete", {"wp_ajax_do-b": ajax_config("do-b", [], [], [])})
        out, md = self.root / "report.json", self.root / "report.md"
        args = ["--runs", str(self.runs), "--references", str(self.refs), "--output", str(out)]

        self.assertEqual(benchmark.main(args + ["--markdown", str(md)]), 0)
        self.assertIn("# PHUZZ old vs HookPhuzz", md.read_text(encoding="utf-8"))

        baseline = self.root / "baseline.json"
        baseline.write_bytes(out.read_bytes())
        for target in (out, self.runs / "r.md", self.refs / "r.md", baseline):
            with self.subTest(target=target.name):
                fresh_out = self.root / "fresh.json"
                before = target.read_bytes() if target.exists() else None
                code = benchmark.main(["--runs", str(self.runs), "--references", str(self.refs),
                                       "--output", str(fresh_out if target != out else out),
                                       "--baseline", str(baseline), "--markdown", str(target)])
                self.assertEqual(code, 2)
                self.assertEqual(target.read_bytes() if target.exists() else None, before)
                if target != out:
                    self.assertFalse(fresh_out.exists(), "a rejected run must not write the JSON either")
