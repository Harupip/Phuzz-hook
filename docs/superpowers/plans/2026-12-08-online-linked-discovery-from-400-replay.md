# Online-linked: guard discovery from a 4xx/5xx child replay — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When an AJAX child replay reaches its callback with a verified identity but gets a non-2xx, non-verified-redirect response, still run replay guard discovery on its trace; hand off only a descendant whose replay fully passes.

**Architecture:** One branch change in `WorkerRunner.handoff_to_next_worker` (`online_linked/coordination/worker_runner.py:284-325`): the `replay_passed and non_success_response` case calls the existing `_discover_replay_guards` before deferring. One event-status fix in `GateRunner.discover_replay_guards` so a superseded 4xx child is not logged as `CHILD_REPLAY PASS`. Test fixture `_guard_chain_campaign` gains two options to produce a `callback_baseline_v1` chain that answers 400 at an unsent guard.

**Tech Stack:** Python 3.12, `unittest`, run from `phuzz-main/code/fuzzer`.

**Spec:** `docs/superpowers/specs/2026-12-08-online-linked-discovery-from-400-replay-design.md`

## Global Constraints

- A 4xx/5xx child is never PASS: `replay_result["passed"]` stays `False`, it gets no worker, the exporter (which reads `replay_result.passed`) never exports it.
- No change to `replay_verdict`, `replay_http_admitted`, `export.py`, or `GateRunner.gate_v0`.
- Inside a discovery round (`_replay_discovery_active` true) a 4xx descendant keeps today's behaviour (return `False`, no nested discovery). Chains of 4xx are approach B, out of scope.
- When discovery finds nothing, state and events are exactly today's: `terminal_status=PARTIAL`, `terminal_reason=GUARD_SATISFACTION_UNKNOWN`, `CHILD_REPLAY DEFERRED GUARD_SATISFACTION_UNKNOWN`, child `worker_status=not_started_guard_unverified`.
- Do not commit (user reviews first). Existing uncommitted changes in these files (Task 1, numeric retry) stay untouched.

## Review Focus

- 400 child where discovery itself sets `terminal_status` (`NOT_VERIFIED`, `VULN_FOUND`, parent exited): must not be overwritten by `PARTIAL` — Task 1 test `..._discovery_terminal_status_is_kept`.
- `worker_poll` (parameter_replay_v1) chains: status is already diagnostic there; behaviour must not change — covered by the existing `test_replay_guard_probe_error_status_is_diagnostic_when_trace_proves_nonce` staying green.
- v0 gate 400 on a `fuzzing_ready` config: unchanged — existing `test_v0_error_response_blocks_fuzz_ready_worker` stays green.
- Non-AJAX child with 400 (REST): no discovery, deferred as today — Task 1 test `..._non_ajax_400_child_still_defers`.

---

### Task 1: Probe from a 4xx child replay

**Files:**
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/worker_runner.py:284-325`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/gate_runner.py:335-340` (event status only)
- Test: `phuzz-main/code/fuzzer/tests/test_online_linked_coordinator.py` (`_guard_chain_campaign` and new tests next to `test_ajax_child_replay_probes_missing_guard_before_worker_handoff`)

**Interfaces:**
- Consumes: `WorkerHost._discover_replay_guards(child, evidence, *, deadline, running_parent) -> dict` (returns `child` itself when nothing was adopted).
- Produces: nothing new for other code.

- [ ] **Step 1: Extend the fixture**

`_guard_chain_campaign(..., evidence_origin=None, missing_status=None)`:
- `evidence_origin`: when set, added to the v0 `evidence` dict passed to `advance_online_version` (use `"v0_gate"` to get a `callback_baseline_v1` chain; children inherit it, see `coordinator.py:1183`).
- `missing_status`: when set and the PHP walk stopped at an absent guard (`passed` false), the request artifact's `response.status_code` is `missing_status` instead of the sender's status. The sender must return the artifact's final status in its `Response` (transport and artifact status must match, `redirect_gate.py`), and record it in `sends[-1]["status"]`.

- [ ] **Step 2: Write the failing tests**

```python
def test_callback_baseline_400_replay_still_probes_its_unsent_guard(self):
    # SiteOrigin shape: if (empty($_POST['widget'])) wp_die(..., 400). The callback ran with a verified
    # identity, so its trace is valid evidence of the next guard even though the response is 400.
    coordinator, log, sends = self._guard_chain_campaign(Path(tmp), evidence_origin="v0_gate", missing_status=400)
    versions = {v["version"]: v for v in coordinator.state["versions"]}
    v1_replay = [s for s in sends if s["run_id"].endswith("-v1-replay")]
    assert [s["status"] for s in v1_replay] == [400] and set(v1_replay[0]["body"]) == {"action", "cn_param"}
    probes = [s for s in sends if "-probe-" in s["run_id"]]
    assert set(probes[-1]["body"]) == {"action", "cn_param", "cn_nonce"}
    assert versions["v2"]["replay_result"]["passed"] is True and versions["v2"]["replay_result"]["response_status"] == 200
    assert coordinator._active_version == "v2" and log.count("worker_start") == 1
    # 400 is never PASS: v1 keeps passed=False (the exporter's gate), no worker, no CHILD_REPLAY PASS event.
    assert versions["v1"]["replay_result"]["passed"] is False
    assert versions["v1"]["status"] == "guard_unverified" and versions["v1"]["worker_status"] != "started"
    assert not [e for e in events if e["kind"] == "CHILD_REPLAY" and e["version"] == "v1" and e["status"] == "PASS"]
    assert coordinator.state["terminal_status"] is None

def test_callback_baseline_400_replay_without_new_guard_defers_as_before(self):
    # v1 replay stops at cn_nonce (400), but that guard belongs to another callback, so discovery
    # has nothing to probe (same reason as test_replay_guard_on_other_callback_does_not_probe).
    coordinator, log, sends = self._guard_chain_campaign(
        Path(tmp), evidence_origin="v0_gate", missing_status=400, nonce_callback="other_callback")
    assert [s for s in sends if "-probe-" in s["run_id"] and "cn_nonce" in s["body"]] == []
    assert terminal_status == "PARTIAL" and terminal_reason == "GUARD_SATISFACTION_UNKNOWN"
    assert v1 worker_status == "not_started_guard_unverified"; "worker_start" not in log
    assert one CHILD_REPLAY DEFERRED GUARD_SATISFACTION_UNKNOWN event for v1

def test_callback_baseline_400_replay_discovery_terminal_status_is_kept(self):
    # Discovery ends with NOT_VERIFIED (patch coordinator._discover_replay_guards to set
    # state terminal_status="NOT_VERIFIED", terminal_reason="X" and return the child).
    assert terminal_status == "NOT_VERIFIED" and terminal_reason == "X"

def test_non_ajax_400_child_still_defers(self):
    # entrypoint_type REST child, 400 replay: _discover_replay_guards is never called (patch it to fail).
    assert terminal_reason == "GUARD_SATISFACTION_UNKNOWN"
```

Write them as real `unittest` methods in the class that owns `_guard_chain_campaign`, using `tempfile.TemporaryDirectory()` like their neighbours.

- [ ] **Step 3: Run them and see them fail**

Run: `cd phuzz-main/code/fuzzer && timeout 300 python -m unittest tests.test_online_linked_coordinator -k 400 -v`
Expected: the first test FAILS (no probe after the 400 v1 replay; `terminal_reason == GUARD_SATISFACTION_UNKNOWN`). The others may already pass; that is fine, they pin today's behaviour.

- [ ] **Step 4: Implement**

In `handoff_to_next_worker`, case `replay_passed and non_success_response`:
1. Set `child["status"]="guard_unverified"`, `worker_status="not_started_guard_unverified"`, `terminal_reason="GUARD_SATISFACTION_UNKNOWN"` as today.
2. If not `_replay_discovery_active` and `_is_ajax(child)`: `target = self._host._discover_replay_guards(child, {**baseline, "evidence_origin": "child_replay"}, deadline=deadline, running_parent=parent)`; else `target = child`.
3. If `target is child`: set `PARTIAL / GUARD_SATISFACTION_UNKNOWN` only when not `_replay_discovery_active` **and** `state["terminal_status"]` is still empty; record `DEFERRED`; `_write_state()`; `return False`.
4. Otherwise continue into the existing post-discovery handoff code (parent-exit checks, deadline extension, `child, version_name = target, ...`, priority seed, worker start) exactly as for a 2xx child. Restructure the `if replay_passed:` block so this path shares that code instead of copying it.

In `GateRunner.discover_replay_guards`, the `CHILD_REPLAY` event for the superseded `current` uses `"status": "PASS"` only when `current["replay_result"]["passed"] is True`, else `"DEFERRED"` (reason stays `SUPERSEDED_BY_<v>`).

- [ ] **Step 5: Run the new tests**

Run: same command as Step 3. Expected: all PASS.

- [ ] **Step 6: Run the coordinator + export modules, then the full suite**

Run: `cd phuzz-main/code/fuzzer && timeout 900 python -m unittest tests.test_online_linked_coordinator tests.test_online_linked_export tests.test_redirect_gate`
Expected: OK.
Run the full suite with a 900 s timeout. Expected: 13 failures + 11 errors, the same baseline modules as before (timeline, response_handling, plugin_zip_directory, online_linked_long_paths, config_comparison); nothing new.

- [ ] **Step 7: Do not commit** — leave changes for the user's review.

### Task 2: Runtime check on SiteOrigin

Needs `phuzz-main/code/web/applications/wordpress/_plugins/so-widgets-bundle.zip` (user downloads it).

- [ ] **Step 1:** Read the plugin's `so_widgets_bundle_manage` and `so_widgets_image_search` handlers; record the guard lines and their HTTP status in the spec's evidence section. If the stop is in the v0 gate, not a child replay, stop and tell the user (spec's builder note).
- [ ] **Step 2:** Run the online-linked batch for `so-widgets-bundle` in a visible terminal tab with the usual per-candidate timeout; confirm for each callback: the 400 child, the probe adding `widget` / `q`, the descendant replay status, the handoff, and that the 400 version is absent from `final-configs/`.
- [ ] **Step 3:** Add/update the SiteOrigin row(s) in `plugin-test-checklist.md` per AGENTS.md (PARTIAL unless the exported config exists and its replay passed). Do not mark "Người dùng đã test".

### Task 3: Method probe from a 4xx trace (spec section "Mở rộng 2026-12-08")

**Files:** Modify `online_linked/coordination/gate_runner.py` (`discover_replay_guards`, probe selection). Test: `tests/test_online_linked_coordinator.py`, next to the `_guard_round` tests.

- [ ] **Step 1: Failing tests** (use `_guard_round`, override `coordinator.converge_fn` to return no `unsent_guard` rows and `pending_probes=[{"name": "", "source": "POST", "location": "form", "method_probe": True, ...}]`):
  - `test_guard_round_sends_method_probe_from_a_guard_unverified_child`: v0 `status="guard_unverified"` → `_run_pending_probe` called once with `probe["method_probe"] is True`; event `REPLAY_GUARD_DISCOVERY PENDING METHOD_TRANSITION`.
  - `test_guard_round_keeps_method_probe_to_worker_poll_for_a_passed_child`: v0 `status="replay_pass"` → no `_run_pending_probe` call has `method_probe`.
- [ ] **Step 2:** Run `python -m unittest -k method_probe tests.test_online_linked_coordinator`; expect the first to FAIL.
- [ ] **Step 3:** In `discover_replay_guards`, after `unsent_guard_probes(result)` comes back empty and `current.get("status") == "guard_unverified"`, take the first `result["pending_probes"]` row with `method_probe is True`, reason `"METHOD_TRANSITION"`; otherwise fall through to numeric retry unchanged.
- [ ] **Step 4:** Rerun Step 2 (PASS), then the three modules and the full suite (baseline 13 failures + 11 errors only).
- [ ] **Step 5:** Rerun SiteOrigin; expect `so_widgets_bundle_manage` to reach a 2xx descendant with `widget`; `so_widgets_preview` / `sow_get_javascript_variables` find `class` / `widget` and still defer. Update checklist rows. No commit.
