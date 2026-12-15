# Benchmark Markdown diff + post-run param mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show where PHUZZ-old (experiment) configs and HookPhuzz final configs differ, as Markdown, for the whole set (`benchmark --markdown`) and for the run that just finished (post-run prompt, mode 2).

**Architecture:** `benchmark.py` gains per-pair `shared_params`/`classification_differences`, a pure `render_markdown(report)`, a single-run `build_run_report(run_dir, reference_dir)`, and `--markdown`. `online_linked.prompt_comparison` asks for a mode after `y`; mode 2 lazily imports benchmark (benchmark already imports online_linked).

**Tech Stack:** Python 3.12 stdlib, unittest.

**Spec:** `docs/superpowers/specs/2026-12-10-benchmark-markdown-diff-design.md`

## Global Constraints

- Existing JSON fields, metrics, `diff_baseline` and exit codes unchanged; new fields are additive.
- Labels in Markdown and console prompts in English: "PHUZZ old" = experiment/reference, "HookPhuzz" = final config (changed from Vietnamese on 2026-12-10 at the user's request). One entry per line: `<br>` in table cells, nested bullets in lists.
- Mode 2 writes `config-param-diff.json` and `config-param-diff.md` in the run dir, never edits `batch-state.json`.
- Default experiment root: `<repo>/experiment/02-0day-vulns/configs` = `Path(online_linked.__file__).resolve().parents[4] / "experiment" / "02-0day-vulns" / "configs"`.
- Prompt default stays `[y/N]`. Added later (2026-12-10, user request): `phuzz.env` `ONLINE_COMPARE_REFERENCES_DIR` -> `read-phuzz-env.ps1` (`OnlineCompareReferencesDir`, resolved like `PLUGIN_ZIP_DIR`) -> `run-wordpress-phuzz.ps1` -> `invoke-online-linked.ps1` -> `--references-root`; a configured root that does not exist exits 2.

## Review Focus

- Labels swapped (reference shown as HookPhuzz): pinned by Task 2 test that asserts the side of each param.
- Hook identical on both sides: one "giống nhau" line, no empty table (Task 2 test).
- Run whose plugin has two experiment dirs: AMBIGUOUS_REFERENCE printed, exit 2, nothing written (Task 3 test).
- `--markdown` equal to `--output`: exit 2, neither file written (Task 2 test).
- Markdown special characters in param names (`|`): escaped so the table does not break (Task 2 test).

---

### Task 1: Pair detail fields

**Files:** Modify `phuzz-main/code/fuzzer/config_comparison/benchmark.py` (`_score_pair`); Test `phuzz-main/code/fuzzer/tests/test_config_benchmark.py`.

**Produces:** pair dict keys `shared_params: list[str]` (sorted `section:name`), `classification_differences: list[{"param": str, "reference": str, "actual": str}]` (same order as `classification_mismatches`).

- [ ] Extend `test_missing_param_and_wrong_classification_lower_scores`: `pair["shared_params"] == ["body_params:option_id", "body_params:token", "query_params:action"]`, `pair["classification_differences"] == [{"param": "body_params:option_id", "reference": "fuzz", "actual": "fixed"}]`.
- [ ] Run `python -m pytest tests/test_config_benchmark.py -q` → FAIL (KeyError).
- [ ] Implement in `_score_pair`.
- [ ] Run → PASS.

### Task 2: `render_markdown`, `build_run_report`, `--markdown`

**Files:** Modify `benchmark.py`; Test `test_config_benchmark.py` (new class `MarkdownTests`).

**Consumes:** Task 1 fields. **Produces:**
- `render_markdown(report: dict) -> str` — sections: title, sources + convention line, `## Tổng` table (columns per spec, one row per SCORED plugin, bold total row), "Không so được" line grouped by status, then `## <slug> — run <run>` with hook-only lines, unexported count, errors, and per pair `### <hook>` table rows `Cả hai / Chỉ PHUZZ cũ / Chỉ HookPhuzz / Lệch fixed/fuzz / Nonce` + config paths; pair with no only/diff/nonce rows → single line `` `<hook>`: giống nhau (<n> param) ``. Empty cell → `—`. `|` in cells escaped as `\|`.
- `build_run_report(run_dir: Path, reference_dir: Path) -> dict` — same shape as `build_report` with one plugin (slug from `batch-state.json`), via shared `_aggregate(plugins)` extracted from `build_report`.
- CLI `--markdown PATH` (type Path, optional): rejected with exit 2 before scoring if it conflicts with `--runs`/`--references`/`--baseline` or equals `--output`; written atomically after the JSON.

- [ ] Tests: `test_markdown_puts_each_param_on_its_side` (reference has `other` fuzz + `token` fixed, actual has `token` fuzz + `extra`; assert row "Chỉ PHUZZ cũ" contains `body_params:other`, "Chỉ HookPhuzz" contains `body_params:extra`, "Lệch fixed/fuzz" contains `body_params:token (PHUZZ cũ: fixed, HookPhuzz: fuzz)`); `test_markdown_identical_hook_is_one_line`; `test_markdown_lists_only_side_hooks_and_unscored_plugins` (missing hook, unreferenced export, NO_RUN slug appear); `test_markdown_escapes_pipe`; `test_cli_writes_markdown_and_rejects_conflicts` (writes file; `--markdown` == `--output`, inside `--runs`, == `--baseline` → 2, no file written).
- [ ] Run → FAIL; implement; run → PASS.

### Task 3: Post-run prompt mode 2

**Files:** Modify `phuzz-main/code/fuzzer/config_comparison/online_linked.py`; Test `phuzz-main/code/fuzzer/tests/test_online_linked_config_comparison.py`.

**Consumes:** `benchmark.build_run_report`, `benchmark.render_markdown`, `benchmark.reference_slug`, `benchmark._print_summary`-style line.
**Produces:** `run_param_diff(batch_dir: Path, references_root: Path | None = None) -> int`; `_write_text_atomic(path, text)` (`_write_json_atomic` delegates to it).

Prompt flow after `y`: print modes `1) One final config with one experiment config`, `2) Param diff of this run against PHUZZ old (experiment) configs`; `Select comparison mode [1-2] (Enter to cancel): `. Enter → 0; invalid → exit 2; `1` → existing flow; `2` → `run_param_diff`.

`run_param_diff`: validate batch with `_validate_batch` (exit 2 on error); slug = `batch["plugin_slug"]`; find dirs in references_root whose `reference_slug` == slug: one → use; >1 → print `AMBIGUOUS_REFERENCE` + dirs, exit 2; 0 (or root missing) → `input("PHUZZ old config folder for <slug> (Enter to cancel): ")`, Enter → 0, non-dir → exit 2. Write `config-param-diff.json`/`.md`; print `PHUZZ old configs: <dir>`, one summary line, `Param diff report: <md>`; exit 0 when SCORED, 2 otherwise (report still written).

- [ ] Update existing prompt tests to insert mode answer `"1"`; add `["y", "x"]` → 2 and `["y", ""]` → 0 cases.
- [ ] New tests: mode 2 with fixture run + refs root (patch `references_root` via argument path `online_linked.DEFAULT_REFERENCES_ROOT`) writes both files and leaves `batch-state.json` bytes unchanged; missing experiment → asks path, Enter → 0, nothing written; two matching dirs → 2, nothing written.
- [ ] Run → FAIL; implement; run → PASS.

### Task 4: Verify + docs

- [ ] `python -m pytest tests/test_config_benchmark.py tests/test_online_linked_config_comparison.py tests/test_phuzz_wrapper_contract.py -q` → all pass.
- [ ] Real data: `python -m config_comparison.benchmark --runs output/online-linked --references ../../../experiment/02-0day-vulns/configs --output <scratch>/bench.json --markdown <scratch>/bench.md`; check cookie-notice `cn_api_request` lists the 12 PHUZZ-old-only params.
- [ ] Real data mode 2: `run_param_diff` on `output/online-linked/cookie-notice-20261204T161523Z` copied to scratch (do not write into the real run).
- [ ] Update `phuzz-main/code/scripts/README.md` prompt line and any guide that documents the benchmark CLI.
