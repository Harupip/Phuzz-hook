# PHUZZ old configs from the run's own ZIP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single-plugin run generates PHUZZ old configs from its ZIP and offers to diff against them when it ends.

**Architecture:** PHUZZ's script is vendored; `phuzz_generate.py` runs it in a temp dir and copies the configs flat. The PowerShell runner calls it before Docker and passes the folder to the existing post-run prompt.

**Tech Stack:** Python 3.12 stdlib, unittest, PowerShell 5.1/7.

**Spec:** `docs/superpowers/specs/2026-12-15-phuzz-old-configs-from-zip-design.md`

## Global Constraints

- No commit before the user has reviewed.
- Console text in English. No new `phuzz.env` key. `batch-state.json` and `experiment/` untouched.
- Generation never fails the run. Timeout 300 seconds.
- Output: `fuzzer/output/phuzz-old-configs/<run-id>/fuzzer-config.<hook>.json`.

## Review Focus

- ZIP on which the script crashes halfway: no partial folder is offered (Task 1).
- Hook name with Windows-illegal characters: config kept, `action` value unchanged (Task 1).
- One hook registered by two functions: both files kept (Task 1).
- Same ZIP twice: identical files (Task 1).
- Prompt answered `n`: the old question still works (Task 2).

### Task 1: Generator

**Files:** Create `fuzzer/config_comparison/vendor/01-analyze-plugin.py`, `fuzzer/config_comparison/phuzz_generate.py`, `fuzzer/tests/test_phuzz_generate.py` (all under `phuzz-main/code`).

**Produces:** `generate(zip_path: Path, output_dir: Path, timeout: int = 300) -> int` (config count; raises `GenerationError`; `output_dir` exists only on success); CLI `python -m fuzzer.config_comparison.phuzz_generate --zip Z --output DIR`, exit 0/1.

- [ ] Tests on ZIPs built in the test: config content for a Unicode plugin; illegal characters; two functions on one hook; repeat run identical; bad ZIP and timeout raise and leave no folder; ZIP without hooks returns 0 with an empty folder.
- [ ] Run, expect import failure; implement; run, expect PASS.

### Task 2: Prompt

**Files:** Modify `fuzzer/config_comparison/online_linked.py`, `fuzzer/tests/test_online_linked_config_comparison.py`.

**Produces:** `run_param_diff(batch_dir, references_root=None, reference_dir=None)`; `prompt_comparison(batch_dir, references_root=None, generated_dir=None)`; `--generated-configs DIR` (only with `--prompt-batch`).

- [ ] Tests: Enter writes the diff against the generated folder, not experiment; `n` then `y`,`2` uses experiment; missing and empty folder fall back to the old question.
- [ ] Run, expect FAIL; implement; run, expect PASS.

### Task 3: Runner

**Files:** Modify `scripts/wordpress/invoke-online-linked.ps1` (`New-PhuzzOldConfigs`, `-PhuzzOldConfigsDir`), `scripts/wordpress/run-wordpress-phuzz.ps1`, `fuzzer/tests/test_phuzz_wrapper_contract.py`.

- [ ] Tests: the folder reaches the prompt as `--generated-configs`; a failing generator does not throw.
- [ ] Run, expect FAIL; implement; run, expect PASS.

### Task 4: Docs and verification

- [ ] Update `config_comparison/README.md`, `docs/guides/run-wordpress-plugins.md`, `scripts/README.md`, `phuzz.env` comment.
- [ ] Run the generator on every local ZIP, the related test files, and one real short `phuzz.ps1` run.
