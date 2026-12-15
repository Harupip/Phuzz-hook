# Candidate timeline table — design (2026-11-27)

## Goal

After an online-linked run, show one simple table per candidate: what step ran,
how long it took, and whether it produced anything. A step that produced nothing
must say so and why. Read-only notes: it changes no verdict, budget or export.

## Output

- `<batch_dir>/timeline.jsonl` — one JSON line per finished step, appended as the
  run goes (survives crash/resume).
- `<batch_dir>/timeline.md` — rendered from the JSONL at the end of
  `run_online_linked` (also after resume). One table per candidate.

Example:

| # | Step | Start | Seconds | Result | Reason / note |
|---|------|-------|---------|--------|---------------|
| 1 | config v0 | 10:02:11 | 3.1 | useful | v0 written |
| 2 | gate v0 (callback baseline) | 10:02:14 | 12.4 | useful | callback reached |
| 3 | start worker | 10:02:27 | 8.0 | useful | |
| 4 | probe `item_id` | 10:03:01 | 30.0 | no_result | window_elapsed |
| 5 | replay handoff → v1 | 10:04:10 | 6.2 | useful | +2 params |
| 6 | fuzz (1 worker) | 10:02:35 | 240.0 | no_result | NO_NEW_PROGRESS, 0 findings |
| 7 | parallel (10 nodes) | ... | ... | ... | |
| 8 | collect findings + purge | ... | 2.0 | useful | 1 finding |

Footer per candidate: total seconds, seconds spent on `no_result` / `error` rows.

## Row fields

`candidate_index, run_id, step, started_at (wall clock), seconds (monotonic),
result, reason`

`result` is one of: `ok` (a step that is not a trial: config, start worker,
collect/purge), `useful`, `no_result`, `error`.
`reason` is **required** when result is `no_result` or `error`; reuse the existing
code (`terminal_reason`, probe `process_status`, discovery event `reason`).
A row with an empty reason for those results is rendered as `MISSING_REASON`
instead of being hidden.

## Steps recorded (per candidate)

| Step | Where it is measured | "useful" means |
|---|---|---|
| config v0 | `_run_candidate`, already has `config_generation_seconds` | v0 selected |
| gate v0 | around `_gate_v0` | gate passed |
| start worker | around `_start_worker` | worker started |
| probe (each attempt) | probe_runner, already computes `timing.total` | a parameter admitted |
| replay handoff (each) | around `_build_and_hand_off_child` (outer pause only; nested replays are inside its row) | a new version took over the worker |
| fuzz (1 worker) | worker start → stop | new version or finding |
| parallel | parallel record `started_at`/`ended_at` | finding |
| collect + purge | `campaign.py` after `coordinator.run()` | finished without error |

## Rendering rules (after the first real run, 2026-11-27)

- Rows are shown in start order (they are written when a step ends).
- Probe and replay rows run while the worker fuzzes: shown as `↳`, left out of
  `Total` and counted separately as `inside fuzz: no_result/error`.
- Workers keep fuzzing after a finding, so the verdict is rarely `VULN_FOUND`.
  The collect row stores findings split by worker (`findings_fuzz` = base
  worker, `findings_parallel` = `-n<index>` nodes); a fuzz/parallel row with
  findings is shown as `useful`. Findings carry no timestamp and the base
  worker is also parallel node 1, so its findings go to the fuzz row with that
  caveat in the note.

## Not in scope

- No dashboard, chart, or per-request timing.
- No change to budgets, verdicts, export, or the plugin checklist.
- No "Pass 2" row: current gates use `callback_baseline_v1` (v0) and
  `parameter_replay_v1` (worker handoff); Pass 2 only remains as a check on old
  saved gate records in `export.py`.

## Tests

- A candidate whose probe times out has a `no_result` row with reason
  `window_elapsed` (proves empty attempts are not silently dropped).
- A `no_result` row without a reason renders `MISSING_REASON`.
- Resume appends rows for the work it really redoes; it does not rewrite old rows.
- A timeline write error prints `TIMELINE_WRITE_FAILED` and never stops the run.
