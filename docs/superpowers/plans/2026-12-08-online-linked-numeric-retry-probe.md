# Online-linked numeric retry probe Implementation Plan

**Goal:** Khi child replay AJAX đã pass và vòng discovery không còn guard chưa gửi, thử lại từng param fuzz đã gửi với giá trị `"1"`; chỉ nhận khi trace lộ param chưa biết.

**Spec:** `docs/superpowers/specs/2026-12-08-online-linked-numeric-retry-probe-design.md`

**Ràng buộc:** không commit/push; không đụng thay đổi Task 1 chưa commit (`zend_discovery/engine.py`, `online_linked/export.py`, `tests/test_zend_discovery.py`, `tests/test_online_linked_export.py`); không đổi extension C/cmplog/CLI. Test chạy từ `phuzz-main/code/fuzzer` với timeout.

## Task 1: chọn numeric candidate (hàm thuần)

- Test trước (`tests/test_online_linked_coordinator.py`): `numeric_retry_candidates` chỉ trả param fuzz GET/POST đã gửi với giá trị không phải số; bỏ selector cố định, nonce/token/password/secret/auth, cookie, key chưa gửi, giá trị số, giá trị mảng; đọc được nested `wpforms[id]` từ body lồng nhau. Mỗi candidate mang `probe_value == "1"`.
- Code: `online_linked/coordination/gate_replay.py`.

## Task 2: materialize mang `probe_value`

- Test trước (`tests/test_online_linked_coordinator.py`, gọi `_materialize_ajax_runtime_probes`): candidate có `probe_value` → seed body mang `"1"`, probe row và `probe_request` mang `probe_value`; candidate không có `probe_value` vẫn là `"probe"`.
- Code: `hook_energy/seed_generation/zend_runtime/bridge_cli.py`.

## Task 3: discovery loop + probe runner

- Test trước (harness PHP giả, dựa trên `_guard_chain_campaign`, thêm tham số `numeric_gates`):
  - WPForms shape: v1 replay gửi `form_id` không phải số → một probe gửi `form_id=1`, các field khác như v1 replay → guard `post_id` lộ ra → descendant có `post_id`, replay config của nó có `form_id == "1"`, worker chạy descendant.
  - Không có gì sau guard: probe số bị từ chối `NUMERIC_PROBE_NO_NEW_PARAMETER`, không thêm version, v1 vẫn được handoff.
- Code: `gate_runner.discover_replay_guards`, `probe_runner.run_pending_probe_once`, helper thuần trong `probe_config.py` / `probe_results.py`.
- Test cũ đếm số probe trong `_guard_chain_campaign` có thể đổi vì giờ có thêm probe số: chỉ sửa kỳ vọng khi đó là hành vi mới có chủ ý, ghi rõ trong report.

## Task 4: kiểm chứng

- Chạy toàn bộ module test fuzzer (baseline: 1128 test, 13 failure + 11 error ở timeline, response_handling, plugin_zip_directory, online_linked_long_paths, online_linked_config_comparison).
- Runtime WPForms theo hướng dẫn task; cập nhật dòng WPForms trong `plugin-test-checklist.md` theo `AGENTS.md`.

## Task 5 (option 1, 2026-12-08): giữ `"1"` trong config publish

- Test trước:
  - Coordinator (harness WPForms): config publish của descendant có `form_id == "1"`, field fuzz khác vẫn `"fuzz"`, v1 vẫn `"fuzz"`; version record mang `numeric_retry_fields`.
  - Export: version mới có dấu phủ version cũ chỉ khác giá trị field đó (`superseded_versions == ["v1"]`); không có dấu thì vẫn export riêng như cũ.
- Code: `probe_runner.py` (dấu trên evidence), `request_matching._replace_fuzzable_values_with_placeholder` (tham số giữ), `coordinator._build_and_hand_off_child` (gom, kiểm, lưu dấu), `export._covers_version`.
- `export.py` đang có thay đổi Task 1 chưa commit: chỉ sửa `_covers_version`, không đụng phần Task 1.
