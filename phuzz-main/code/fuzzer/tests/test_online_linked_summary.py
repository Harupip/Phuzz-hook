"""summary.md is the one page a person reads after a run instead of five JSON files.

It must answer three things without opening anything else: how each hook ended, what static and
Zend each saw, and what needs attention. A param listed on the wrong side would mislead the reader.
"""

import json
import tempfile
import unittest
from pathlib import Path

from online_linked.summary import write_run_summary


def config(*fuzz, fixed=()):
    names = [*fuzz, *fixed]
    return {
        "query_params": {"data": [{"name": "action", "value": "x"}], "fixed": ["action"], "fuzz": []},
        "body_params": {"data": [{"name": name, "value": "fuzz"} for name in names],
                        "fixed": list(fixed), "fuzz": list(fuzz)},
    }


class RunSummaryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.batch = Path(folder.name) / "plugin-run"
        self.batch.mkdir()
        self.candidates, self.entries, self.static_rows = [], [], []
        self.batch_extra, self.fallback = {"experiment": {"validity": "valid", "invalid_reasons": []}}, []

    def hook(self, name, *, status="BOUNDED_ONLINE_COMPLETE", reason="BUDGET_EXPIRED", config=None,
             static=None, findings=0, pending=()):
        """One candidate; ``static`` maps its static body params to reached (True) or not observed (False)."""
        identity = f"id-{len(self.candidates)}"
        state = self.batch / f"{identity}-state.json"
        state.write_text(json.dumps({"pending_runtime_candidates": [{"name": param} for param in pending]}),
                         encoding="utf-8")
        self.candidates.append({
            "identity": identity, "state_path": str(state), "hook_name": name, "terminal_status": status, "terminal_reason": reason,
            "discovery_source": "runtime" if static is None else "static+runtime",
            "vulnerability_findings": {"status": "done", "count": findings},
        })
        path = None
        if config is not None:
            path = self.batch / "final-configs" / f"{identity}.json"
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(config), encoding="utf-8")
        self.entries.append({"identity": identity, "hook_name": name, "selected_version": "v0" if path else None,
                             "config_path": str(path) if path else None})
        if static is not None:
            self.static_rows.append({"hook_name": name, "static_params": [
                {"location": "body", "name": param, "reach": "reached" if reached else "not_observed"}
                for param, reached in static.items()]})

    def keep_static(self, name, config, *, reason="NOT_RUN"):
        """The PHUZZ old config export_static_fallback keeps for a hook without a final config."""
        path = self.batch / "static-fallback-configs" / f"fuzzer-config.{name}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(config), encoding="utf-8")
        self.fallback.append({"hook_name": name, "reason": reason, "configs": [{"config_path": str(path)}]})

    def render(self, *, static_report=True) -> str:
        def write(name, payload):
            (self.batch / name).write_text(json.dumps(payload), encoding="utf-8")
        write("batch-state.json", {"candidates": self.candidates, **self.batch_extra})
        write("final-config-summary.json", {"candidates": self.entries, "static_fallback": self.fallback})
        if static_report:
            write("static-params.json", {"schema_version": 2, "candidates": self.static_rows})
        path = write_run_summary(self.batch)
        self.assertEqual(path, self.batch / "summary.md")
        return path.read_text(encoding="utf-8")

    def row(self, text, section, hook):
        """Cells of ``hook``'s only table row under the heading that starts with ``section``."""
        body = text.split(f"## {section}", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in body.splitlines() if line.startswith(f"| {hook} |")]
        self.assertEqual(len(rows), 1, body)
        return [cell.strip() for cell in rows[0].strip("|").split("|")]

    def test_each_param_is_on_the_side_that_saw_it(self):
        self.hook("wp_ajax_save", config=config("request", "pass", "found", fixed=("nonce",)),
                  static={"request": True, "pass": False, "nonce": True})
        row = self.row(self.render(), "Static so với Zend", "save")
        self.assertEqual(row[1:], ["`request`, `nonce`", "`pass`", "`found`", "`nonce`"])

    def test_same_hook_twice_keeps_each_candidates_own_params(self):
        # One hook can run as two candidates (GET and POST): matching by hook name would mix their params.
        self.hook("wp_ajax_save", config=config("a"), static={"a": True})
        self.hook("wp_ajax_save", config=config("b"), static={"b": False})
        body = self.render().split("## Static so với Zend", 1)[1]
        self.assertIn("| save | `a` | — | — | — |", body)
        self.assertIn("| save | — | `b` | — | — |", body)

    def test_result_row_links_the_config_and_counts_what_is_fuzzed(self):
        self.hook("wp_ajax_save", config=config("a", "b", fixed=("nonce",)), static={"a": True}, findings=2)
        self.hook("wp_ajax_purge", reason="NO_FUZZABLE_INPUTS")
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "save")[1:],
                         ["OK", "[v0](final-configs/id-0.json)", "2", "2"])
        self.assertEqual(self.row(text, "Kết quả", "purge")[1:],
                         ["Không tìm thấy param", "không có", "0", "0"])

    def test_every_hook_lists_the_config_to_use(self):
        # The page is read to pick a config: a hook shown with params but "no config", or a static hook the
        # run never reached, would hide one. Older versions are only noise beside the newest.
        self.hook("wp_ajax_save", config=config("a"), static={"a": True})
        other = self.batch / "final-configs" / "id-0.v0.json"
        other.write_text(json.dumps(config("a")), encoding="utf-8")
        self.entries[-1].update(selected_version="v1", exported_configs=[
            {"version": "v1", "config_path": self.entries[-1]["config_path"]},
            {"version": "v0", "config_path": str(other)}])
        self.hook("wp_ajax_popup", static={"popup": True}, status="PARTIAL", reason="GUARD_SATISFACTION_UNKNOWN")
        self.keep_static("wp_ajax_popup", config("popup"), reason="GUARD_SATISFACTION_UNKNOWN")
        self.keep_static("wp_ajax_never", config("x", "y", fixed=("nonce",)))
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "save")[2], "[v1](final-configs/id-0.json)")
        self.assertEqual(self.row(text, "Kết quả", "popup")[1:4], [
            "Chưa xong: plugin không chấp nhận request thử",
            "[static](static-fallback-configs/fuzzer-config.wp_ajax_popup.json)", "1"])
        self.assertEqual(self.row(text, "Kết quả", "never")[1:], [
            "Chưa chạy", "[static](static-fallback-configs/fuzzer-config.wp_ajax_never.json)", "2", "—"])
        self.assertIn("2 hook đã chạy · 1 final config · 2 config static", text)

    def test_header_counts_partial_configs(self):
        # The console no longer names runtime-draft-configs/, so this page is the only place that mentions it.
        self.hook("wp_ajax_save", config=config("a"), static={"a": True})
        self.assertNotIn("runtime-draft-configs", self.render())
        self.entries[-1]["partial_configs"] = [{"config_path": "runtime-draft-configs/x.partial.json"}]
        self.assertIn("0 config static · 1 config nháp runtime (`runtime-draft-configs/`) · 0 phát hiện", self.render())

    def test_hook_found_only_at_runtime_lists_all_its_params_as_added(self):
        self.hook("wp_ajax_save", config=config("a"), static={"a": True})
        self.hook("wp_ajax_late", config=config("x"))
        self.assertEqual(self.row(self.render(), "Static so với Zend", "late")[1:], ["—", "—", "`x`", "—"])

    def test_attention_lists_what_went_wrong_and_nothing_else(self):
        self.hook("wp_ajax_save", config=config("a"), static={"a": True})
        self.assertIn("Không có gì.", self.render().split("## Cần chú ý", 1)[1])

        self.hook("wp_ajax_slow", status="PARTIAL", reason="NO_NEW_PROGRESS", config=config("a"),
                  static={"a": True, "dropped": True})
        self.batch_extra = {"experiment": {"validity": "invalid", "invalid_reasons": ["DISK_FULL"]}}
        self.keep_static("wp_ajax_other", config("x"))
        attention = self.render().split("## Cần chú ý", 1)[1]
        self.assertIn("Run không hợp lệ: đầy bộ nhớ tạm.", attention)
        self.assertIn("`slow`", attention)
        self.assertIn("`dropped`", attention)
        self.assertIn("run này chưa kiểm chứng", attention)
        self.assertNotIn("`save`", attention)

    def test_hook_that_used_its_whole_budget_is_not_called_unfinished(self):
        # "Chưa chạy xong" read as a hook cut short; it had fuzzed as long as the others and only left
        # params Zend reported unprocessed. A hook stopped for another reason must still say so.
        self.hook("wp_ajax_slow", status="PARTIAL", reason="NO_NEW_PROGRESS", config=config("a"),
                  static={"a": True}, pending=("a", "b", "a"))
        self.hook("wp_ajax_cut", status="PARTIAL", reason="HARD_CANDIDATE_TIME_CAP", static={}, pending=("c",))
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "slow")[1], "Đủ thời gian, còn param chưa xử lý")
        self.assertIn("- `slow` đã fuzz đủ thời gian, nhưng còn param chưa xử lý: `a`, `b`.", text)
        self.assertEqual(self.row(text, "Kết quả", "cut")[1], "Chưa xong: hết thời gian tối đa cho một hook")
        self.assertIn("- `cut` chưa chạy xong: hết thời gian tối đa cho một hook.", text)

    def test_hook_fuzzed_after_a_rejected_first_request_says_so(self):
        # It has no final config, so "0 params" would read as a hook that was never fuzzed. Zend reports
        # "popup" again in the rejected child, but v0 did fuzz it, so it is not left unprocessed.
        v0 = self.batch / "v0-config.json"
        v0.write_text(json.dumps(config("popup", fixed=("nonce",))), encoding="utf-8")
        for name, workers in (("wp_ajax_popup", [{"version": "v0"}]), ("wp_ajax_blocked", [])):
            self.hook(name, static={"popup": True}, status="PARTIAL",
                      reason="NO_NEW_PROGRESS" if workers else "GUARD_SATISFACTION_UNKNOWN")
            Path(self.candidates[-1]["state_path"]).write_text(json.dumps({
                "versions": [{"version": "v0", "config_path": str(v0),
                              "readiness": {"passed": False, "reason": "GUARD_SATISFACTION_UNKNOWN"}}],
                "workers": workers,
                "pending_runtime_candidates": [{"name": "popup"}, {"name": "security"}],
            }), encoding="utf-8")
            self.keep_static(name, config("popup", fixed=("nonce",)))
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "popup")[2:4],
                         ["[static](static-fallback-configs/fuzzer-config.wp_ajax_popup.json)", "1"])
        self.assertIn("- `popup` vẫn được fuzz, nhưng plugin trả lỗi cho request thử nên chỉ có config static.", text)
        state = Path(self.candidates[0]["state_path"])
        state.write_text(state.read_text(encoding="utf-8").replace(
            '"passed": false', '"passed": false, "response_status": 302'), encoding="utf-8")
        self.assertIn("- `popup` vẫn được fuzz, nhưng plugin chuyển hướng request thử nên chỉ có config static.",
                      self.render())
        self.assertIn("- `popup` đã fuzz đủ thời gian, nhưng còn param chưa xử lý: `security`.", text)
        # A run from before this rule sent no fuzz request at all.
        self.assertNotIn("`blocked` vẫn được fuzz", text)

    def test_params_of_a_rejected_child_are_reported_as_unprocessed(self):
        # The coordinator stops retrying them and ends the hook as complete, but no config fuzzes them:
        # a plain "OK" would hide that. A remembered param the config already sends is not missing.
        self.hook("wp_ajax_popup", config=config("popup"), static={"popup": True}, reason="NO_NEW_PROGRESS")
        Path(self.candidates[-1]["state_path"]).write_text(json.dumps({"versions": [{
            "version": "v0", "duplicate_parameters": [{"name": "popup"}, {"name": "security"}]}]}), encoding="utf-8")
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "popup")[1], "Đủ thời gian, còn param chưa xử lý")
        self.assertIn("- `popup` đã fuzz đủ thời gian, nhưng còn param chưa xử lý: `security`.", text)

    def test_hook_only_the_static_config_revealed_is_marked(self):
        # HookPhuzz missed it at start and saw it register only while the static config was being sent. A plain
        # "OK" would credit HookPhuzz with a hook it did not find; one both sources found must stay unmarked.
        self.hook("wp_ajax_late", config=config("a"), static={"a": True})
        self.candidates[-1].update(discovery_source="static", registration="registered_during_run")
        self.hook("wp_ajax_save", config=config("b"), static={"b": True})
        self.candidates[-1]["registration"] = "registered_at_start"
        self.hook("wp_ajax_pro", status="NOT_VERIFIED", reason="STATIC_HOOK_NOT_REGISTERED", static={})
        self.candidates[-1].update(discovery_source="static", registration="never_registered")
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "late")[1], "OK (chỉ static tìm ra)")
        self.assertIn("- `late` chỉ static tìm ra: HookPhuzz không thấy hook này lúc đầu, "
                      "chỉ thấy khi chạy config static.", text)
        self.assertEqual(self.row(text, "Kết quả", "save")[1], "OK")
        # Never registered: the static config did not work either, so it is not a hook HookPhuzz missed.
        self.assertEqual(self.row(text, "Kết quả", "pro")[1], "Chưa xong: plugin không bật hook này")
        self.assertEqual(text.count("chỉ static tìm ra"), 2)

    def test_both_ways_of_using_up_the_time_read_the_same(self):
        # Both hooks fuzzed for the whole window; which code is stored only depends on what the coordinator
        # was doing when the time ran out, so a different text would suggest a difference that is not there.
        self.hook("wp_ajax_a", config=config("a"), static={"a": True}, reason="BUDGET_EXPIRED")
        self.hook("wp_ajax_b", config=config("b"), static={"b": True}, reason="NO_NEW_PROGRESS")
        text = self.render()
        self.assertEqual([self.row(text, "Kết quả", hook)[1] for hook in ("a", "b")], ["OK", "OK"])

    def test_reasons_are_plain_words_and_an_unknown_one_keeps_its_code(self):
        # The page is read by people who do not know the codes. A code without a wording must still show:
        # hiding it would leave a failed hook with no reason at all.
        self.hook("wp_ajax_popup", status="PARTIAL", reason="GUARD_SATISFACTION_UNKNOWN", static={})
        self.hook("wp_ajax_pro", status="NOT_VERIFIED", reason="STATIC_HOOK_NOT_REGISTERED", static={})
        self.hook("wp_ajax_odd", status="NOT_VERIFIED", reason="WORKER_EXIT_CODE_137", static={})
        text = self.render()
        self.assertEqual(self.row(text, "Kết quả", "popup")[1], "Chưa xong: plugin không chấp nhận request thử")
        self.assertEqual(self.row(text, "Kết quả", "pro")[1], "Chưa xong: plugin không bật hook này")
        self.assertEqual(self.row(text, "Kết quả", "odd")[1], "Chưa xong: WORKER_EXIT_CODE_137")
        self.assertIn("- `popup` chưa chạy xong: plugin không chấp nhận request thử.", text)
        self.assertNotIn("GUARD_SATISFACTION_UNKNOWN", text)
        self.assertNotIn("STATIC_HOOK_NOT_REGISTERED", text)

    def test_unevaluated_run_without_static_report_does_not_claim_validity(self):
        # A run without static primary has no static-params.json (or schema 1): nothing to compare.
        self.batch_extra = {}
        self.hook("wp_ajax_save", config=config("a"))
        text = self.render(static_report=False)
        self.assertIn("Chưa đánh giá", text)
        self.assertNotIn("**Hợp lệ**", text)
        self.assertNotIn("| Hook | Cả hai", text)
        self.assertEqual(self.row(text, "Kết quả", "save")[1], "OK")


if __name__ == "__main__":
    unittest.main()
