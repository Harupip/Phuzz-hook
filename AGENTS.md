# Instructions for agents in this repository

## Keep the plugin config checklist current

After creating or fixing a plugin config and completing the checks required for that config, update `/plugin-test-checklist.md` in the **same task**, before reporting completion. Do this automatically; do not wait for the user to request a checklist update.

- Use one row per config path. Record the plugin, endpoint/hook, exact config path, completion date, what was completed, checks and evidence, and current verdict. Update the existing row when work continues on that config; preserve dated evidence in the row.
- Mark **Config xong** only when the config file exists and the scoped validation has passed. If work is incomplete, record `PARTIAL` or `BLOCKED` with the missing step; do not mark it complete.
- Mark **Người dùng đã test** only after the user explicitly reports a test result. Include the result and date; agent-run tests belong in the evidence column.
- Keep config generation, runtime evidence, replay/Pass 2, and fuzzing results distinct. A generated config, HTTP 200, or callback registration alone is not a runtime or fuzzing PASS.
- When a task completes no config, do not add a completion row. Do not alter unrelated checklist rows.

## Record DPD results after every plugin run

After running any plugin (online-linked, probe, replay, or fuzzing), update `/docs/reports/2026-12-29-dpd-callbacks.csv` in the **same task**, before reporting completion. Do this automatically; do not wait for the user to ask.

- Find the rows whose `Plugin` and `Hook` match what was run. For each one fill in only `Ngày test lại` (YYYY-MM-DD), `Kết quả` and `Ghi chú` (run ID and evidence path). Leave the other columns and all other rows alone. When a row already has a result, move the old date and result into `Ghi chú` instead of losing them.
- `Kết quả` is one of:
  - `ĐẠT`: the request reached the callback, and the runtime Zend/REST events of that request contain every parameter in `Tham số`, read in the way `Loại DPD` names. For a CmpLog type, the comparison event must be there.
  - `KHÔNG ĐẠT`: the code that reads the parameter ran, but the event is missing. Name the missing parameters in `Ghi chú`.
  - `CHƯA KẾT LUẬN`: the callback or that code was not reached, or the evidence is missing or partial. Say why in `Ghi chú`.
- In `Tham số`, `{$x}` is a key taken from a variable and `[*]` or `*` is any key: a real key of that shape in the events counts as found.
- A parameter found only by static analysis, an HTTP 200, or a generated config is not `ĐẠT`.
- **Always tell the user whether the file was updated.** The final message of every task that ran a plugin must contain one of these lines, even when nothing changed:
  - `Danh sách DPD: ĐÃ CẬP NHẬT <n> dòng của <plugin> (<a> ĐẠT, <b> KHÔNG ĐẠT, <c> CHƯA KẾT LUẬN)`, with a link to the CSV.
  - `Danh sách DPD: KHÔNG CẬP NHẬT, vì <lý do>`, for example the plugin or hook has no row in the file.
- This is separate from `/plugin-test-checklist.md`; when both rules apply, update both.
