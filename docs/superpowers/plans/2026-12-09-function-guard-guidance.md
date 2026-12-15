# Function-guard guidance (Task 5–7) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bắt guard `strpos/strstr/...`, `in_array`, `preg_match` trong callback đích và sinh giá trị đảo guard, dùng ở cả pha fuzz (cmplog) lẫn discovery/replay (config publish mang giá trị).

**Architecture:** Extension C quan sát thêm hàm nội bộ (observer) và opcode `ZEND_IN_ARRAY`, ghi event `FUNCTION_GUARD` vào `comparison_events`. Python có một module thuần sinh ứng viên; cmplog biến ứng viên thành hint; discovery thử ứng viên như numeric retry và chỉ nhận khi callback đi xa hơn.

**Tech Stack:** C (Zend extension, PHP 8.2.10), Python 3 `unittest`, Docker `code-web-1`.

**Spec:** `docs/superpowers/specs/2026-12-09-function-guard-guidance-design.md`

## Global Constraints

- Hàm theo dõi: `strpos`, `stripos`, `strstr`, `stristr`, `str_contains`, `str_starts_with`, `str_ends_with`, `in_array`, `preg_match`, và opcode `ZEND_IN_ARRAY`.
- `allowed_values` tối đa 32 phần tử; `candidate_paths` tối đa 4; tối đa 3 ứng viên mỗi event; giá trị dài quá 256 ký tự bị bỏ.
- Discovery: tối đa 2 ứng viên mỗi guard, 6 probe function-guard mỗi vòng; mỗi `guard_key` đảo tối đa một lần trong chuỗi version.
- Field nhạy cảm (`nonce|password|secret|token|authorization|auth`) và field cố định (`action`) không bao giờ bị đổi.
- Không hard-code chuỗi của plugin nào trong code hoặc test của tool.
- Không đổi quy ước placeholder `"fuzz"`; giá trị publish qua đường `numeric_retry_fields` hiện có.
- Overhead: trung vị 50 request trang chủ không có callback đích tăng ≤ 5%.
- Kiểm runtime chỉ với OPcache bật (như `code-web-1`).
- **Không commit**: người dùng review trước (CLAUDE.md). Mỗi task kết thúc bằng bước "dừng, không commit".

## Review Focus

1. `in_array` không strict với allowlist số nguyên (`[1, 2]`) và needle `"fuzz"`: ứng viên là chuỗi `"1"`, `"2"` (owner: Task 1).
2. needle rỗng của `strpos` (PHP 8 luôn coi là chứa): không sinh ứng viên (owner: Task 1).
3. `stripos`/`stristr` khi giá trị chứa needle khác hoa thường: bỏ needle không phân biệt hoa thường (owner: Task 1).
4. Pattern có cờ khác `i` (`/u`, `/s`, `/x`) hoặc `\b`: `unsupported`, không hint (owner: Task 2).
5. Event liên kết với nonce hoặc `action`, hoặc `link: value_match_ambiguous` ở pha fuzz: không có hint (owner: Task 3).

---

### Task 1: Ứng viên contains và allowlist

**Files:**
- Create: `phuzz-main/code/fuzzer/fuzz_guidance/cmplog/function_guards.py`
- Test: `phuzz-main/code/fuzzer/tests/test_function_guards.py`

**Interfaces:**
- Produces: `function_guard_candidates(event: Mapping) -> list[dict]`; mỗi phần tử `{"value": str, "expected_result": bool | int, "reason": "function_guard:<function>"}`. Trả `[]` khi event không hợp lệ hoặc không hỗ trợ. Hằng `CONTAINS_FUNCTIONS: frozenset[str]`.
- Event đầu vào theo dạng `FUNCTION_GUARD` trong spec §1 (`function`, `runtime_value`, `comparison_value`, `allowed_values`, `strict`, `result`).

- [ ] **Step 1: Viết test thất bại** — các test (mỗi test kiểm cả `expected_result`):
  - `test_contains_false_prefixes_needle`: `strstr`, `runtime_value="fuzz"`, needle `"pre_"`, `result=False` → giá trị đầu `"pre_fuzz"`, `expected_result=True`.
  - `test_ends_with_false_appends_needle`: `str_ends_with`, needle `".log"` → có `"fuzz.log"`.
  - `test_contains_true_removes_needle_case_insensitive`: `stripos`, `runtime_value="aXYb"`, needle `"xy"`, `result=1` → `"ab"`, `expected_result=False`.
  - `test_contains_true_removing_everything_gives_x`: `strpos`, `runtime_value="xy"`, needle `"xy"`, `result=0` → `["x"]`, `expected_result=False`.
  - `test_empty_needle_gives_no_candidate` (Review Focus 2).
  - `test_in_array_false_offers_first_three_allowed_values`: `allowed_values=["a","b","c","d"]` → `["a","b","c"]`, `expected_result=True`.
  - `test_in_array_integer_allowlist_gives_strings` (Review Focus 1): `[1, 2]` → `["1","2"]`.
  - `test_in_array_true_offers_value_outside_list`: `runtime_value="a"`, `["a"]`, `result=True` → `["a_x"]`, `expected_result=False`.
  - `test_candidate_never_equals_runtime_value_or_exceeds_256`.
- [ ] **Step 2: Chạy, xác nhận FAIL** — `cd phuzz-main/code/fuzzer; python -B -m unittest tests.test_function_guards -v` → `ModuleNotFoundError`.
- [ ] **Step 3: Viết `function_guard_candidates`** theo spec §2 (chưa có nhánh `preg_match`: trả `[]`).
- [ ] **Step 4: Chạy lại** → PASS.
- [ ] **Step 5: Dừng, không commit.**

### Task 2: Regex tập con

**Files:**
- Modify: `phuzz-main/code/fuzzer/fuzz_guidance/cmplog/function_guards.py`
- Test: `phuzz-main/code/fuzzer/tests/test_function_guards.py`

**Interfaces:**
- Produces: `regex_candidates(pattern: str, runtime_value: str, want_match: bool) -> list[str] | None` (`None` = `unsupported`). `function_guard_candidates` gọi hàm này cho `preg_match`: `result == 0` → `want_match=True`, `expected_result=1`; `result == 1` → `want_match=False`, `expected_result=0`; `result is False` → `[]`.

- [ ] **Step 1: Test thất bại:**
  - `test_wpvivid_shape_pattern_generates_matching_name`: pattern `'/wpvivid-.*_.*_.*\.zip$/'` → mọi giá trị khớp `re.search(r'wpvivid-.*_.*_.*\.zip$', v)`. (Pattern là dữ liệu test, không phải logic của tool.)
  - `test_anchored_class_and_counted_quantifier`: `'/^[a-z]{3}\d+$/'` → giá trị khớp.
  - `test_case_insensitive_flag`: `'/^ABC$/i'` → giá trị khớp với `re.I`.
  - `test_alternation_takes_first_branch`: `'#^(foo|bar)-\w+$#'` → `"foo-a"`.
  - `test_not_match_direction`: `'/^safe/'`, `want_match=False` → giá trị không khớp.
  - `test_unsupported_constructs_return_none` (Review Focus 4): `'/a/u'`, `'/a/s'`, `'/(?=a)/'`, `'/(a)\1/'`, `'/\bword/'` → `None`.
  - `test_preg_match_error_result_gives_no_candidate`: `result=False` → `[]`.
- [ ] **Step 2: Chạy** → FAIL.
- [ ] **Step 3: Viết parser + sinh chuỗi** theo spec §3; mỗi ứng viên kiểm lại bằng `re` (pattern đã dịch) đúng chiều, sai chiều thì bỏ.
- [ ] **Step 4: Chạy** `python -B -m unittest tests.test_function_guards -v` → PASS.
- [ ] **Step 5: Dừng, không commit.**

### Task 3: Hint cmplog cho `FUNCTION_GUARD`

**Files:**
- Modify: `phuzz-main/code/fuzzer/fuzz_guidance/cmplog/hints.py` (`_SUPPORTED_OPCODES`, `normalize_comparison_events`)
- Modify: `phuzz-main/code/fuzzer/fuzz_guidance/cmplog/README.md` (thêm hàng cho `FUNCTION_GUARD`, sửa câu "does not add general function-transform inversion" cho đúng phạm vi mới)
- Test: `phuzz-main/code/fuzzer/tests/test_cmplog.py` (class mới `FunctionGuardHintTests`)

**Interfaces:**
- Consumes: `function_guard_candidates` (Task 1–2).
- Produces: hint có `opcode="FUNCTION_GUARD"`, `candidate_value=<value>`, `reason="function_guard:<function>"`, `mutation_source="cmplog"`; `apply_cmplog_hint` không đổi.

- [ ] **Step 1: Test thất bại:**
  - `test_function_guard_event_becomes_one_hint_per_candidate`: event `in_array` `allowed_values=["a","b"]`, param `mode="fuzz"` → 2 hint, `apply_cmplog_hint` đặt `mode="a"`, field khác giữ nguyên.
  - `test_function_guard_skips_sensitive_and_fixed` (Review Focus 5): path `["nonce"]` → 0 hint.
  - `test_ambiguous_value_match_gives_no_fuzz_hint` (Review Focus 5): `link="value_match_ambiguous"` → 0 hint.
  - `test_function_guard_requires_current_value_to_match_runtime_value`: param hiện là `"other"` → 0 hint.
- [ ] **Step 2: Chạy** `python -B -m unittest tests.test_cmplog -v` → các test mới FAIL.
- [ ] **Step 3: Mở rộng `normalize_comparison_events`**: `FUNCTION_GUARD` đi qua cùng bộ lọc placement/nhạy cảm/giá trị như opcode cũ, rồi mở rộng thành nhiều hint (dedupe key thêm `candidate_value`).
- [ ] **Step 4: Chạy** `python -B -m unittest tests.test_cmplog tests.test_function_guards` → PASS, test cũ không hỏng.
- [ ] **Step 5: Dừng, không commit.**

### Task 4: Extension C bắt hàm nội bộ và `ZEND_IN_ARRAY`

**Files:**
- Modify: `phuzz-main/code/fuzzer/zend_discovery/extension/hookphuzz_opcode.c` (`hookphuzz_observer_init`, handler mới, `hookphuzz_add_comparison_events`, đăng ký/huỷ `ZEND_IN_ARRAY`)
- Modify: `phuzz-main/code/fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h` (field event mới)
- Create: `phuzz-main/code/fuzzer/tests/fixtures/hookphuzz-function-guard-fixture.php` (hàm `hookphuzz_function_guard_fixture()`; gọi `strpos`/`in_array`/`preg_match` **một lần trước** khi vào callback để kiểm cache của observer)
- Test: `phuzz-main/code/fuzzer/tests/test_cmplog_extension.py` (contract + class `FunctionGuardRuntimeTests`, dùng lại `run_fixture` với `opcache=True`)

**Interfaces:**
- Produces: event `FUNCTION_GUARD` đúng spec §1: `function`, `source`, `path` hoặc `candidate_paths`, `runtime_value`, `comparison_value`, `allowed_values`, `allowed_values_truncated`, `strict`, `result`, `link` (`provenance` | `value_match` | `value_match_ambiguous`), `line`, `callback_context`.

- [ ] **Step 1: Test contract thất bại** (`CmpLogExtensionContractTests`): nguồn có `zend_set_user_opcode_handler(ZEND_IN_ARRAY, ...)` và lệnh huỷ tương ứng, có chuỗi `"FUNCTION_GUARD"`, `"allowed_values"`, `"value_match_ambiguous"`.
- [ ] **Step 2: Viết fixture PHP và test runtime thất bại** (`FunctionGuardRuntimeTests`, OPcache bật):
  - `test_contains_guard_reports_result_and_flips`: `$_GET['file']="fuzz"`, fixture `strpos($file, 'log_') === false` → event `function="strpos"`, `result=false`, `link="provenance"`; áp ứng viên đầu từ `function_guard_candidates` → output fixture có nhánh `contains_passed`.
  - `test_variable_allowlist_after_sanitize_uses_value_match`: `$_GET['mode']="fuzz"`, `in_array(trim((string) $_GET['mode']), $allowed)` (mảng biến) → `link="value_match"`; giá trị gợi ý làm fixture vào nhánh `allowlist_passed`.
  - `test_constant_allowlist_is_seen_via_in_array_opcode`: `in_array($mode, ['x', 'y'], true)` → event có `allowed_values=["x","y"]`, `strict=true`.
  - `test_regex_must_match_and_must_not_match`: hai guard `preg_match` hai chiều, mỗi chiều có event đúng `result`.
  - `test_two_inputs_with_same_value_are_ambiguous`: `a="fuzz"`, `b="fuzz"`, guard trên giá trị đã qua `trim` → `link="value_match_ambiguous"`, `candidate_paths` chứa cả hai.
  - `test_no_function_guard_outside_target_callback`: lời gọi trước callback không sinh event.
- [ ] **Step 3: Build extension riêng để test** (không đụng Apache):
  `docker cp phuzz-main/code/fuzzer/zend_discovery/extension code-web-1:/tmp/hp-ext` rồi `docker exec code-web-1 sh -c "cd /tmp/hp-ext && phpize && ./configure && make -j4"` → có `/tmp/hp-ext/modules/hookphuzz_opcode.so`.
- [ ] **Step 4: Chạy test, xác nhận FAIL** — `$env:HOOKPHUZZ_OPCODE_TEST_CONTAINER='code-web-1'; $env:HOOKPHUZZ_OPCODE_TEST_EXTENSION='/tmp/hp-ext/modules/hookphuzz_opcode.so'; python -B -m unittest tests.test_cmplog_extension -v`.
- [ ] **Step 5: Cài đặt C:**
  - `hookphuzz_observer_init`: hàm nội bộ có tên trong danh sách → luôn trả begin/end handler (không phụ thuộc context, vì kết quả init bị cache cả request). Handler kiểm `HOOKPHUZZ_G(context_count) == 0` đầu tiên và trả về ngay.
  - Liên kết đối số: provenance Zend trước; không có thì `value_match` với GET/POST của request (khớp 1 key / nhiều key → ambiguous, tối đa 4). Cơ chế chuyển provenance vào slot đối số do implementer chọn, phải đúng với lời gọi lồng nhau.
  - Ghi event ở end handler (có `retval`); handler `ZEND_IN_ARRAY` tự tính `result` bằng tra hashtable op2 rồi `ZEND_USER_OPCODE_DISPATCH`.
  - Dedupe theo (function, callback, path, line, runtime_value, comparison_value, result); dùng chung trần 1024.
- [ ] **Step 6: Build lại (Step 3) và chạy test** → PASS. Chạy cả `BoolNotRuntimeTests` với `opcache=True` để chắc không hỏng event cũ.
- [ ] **Step 7: Đo overhead**: 50 request `curl` trang chủ WordPress trên `code-web-1` trước và sau khi nạp extension mới (rebuild image bằng launcher). Ghi trung vị; tăng > 5% là FAIL task.
- [ ] **Step 8: Dừng, không commit.**

### Task 5: Discovery/replay dùng function guard

**Files:**
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/gate_replay.py` (hàm mới)
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/probe_results.py` (hàm mới)
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/gate_runner.py` (`discover_replay_guards`: bước 3 mới; numeric retry bỏ field đã có giá trị function-guard)
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/probe_runner.py` (nhánh nhận probe có `guard_key`; kế thừa `flipped_guard_keys`)
- Test: `phuzz-main/code/fuzzer/tests/test_online_linked_coordinator.py`

**Interfaces:**
- Consumes: `function_guard_candidates` (Task 1–2); event `FUNCTION_GUARD` (Task 4) trong `evidence["zend"]["comparison_events"]`.
- Produces:
  - `function_guard_retry_candidates(known_parameters, config: Mapping, evidence: Mapping, flipped_guard_keys: list) -> list[dict]` trong `gate_replay.py`: mỗi candidate = row param + `probe_value`, `guard_key: [function, callback, source, path, line]`, `expected_result`, `request_id`, `run_id`. Event ambiguous → một candidate cho mỗi key trong `candidate_paths`. Áp trần 2/guard, 6/vòng; bỏ `guard_key` đã có trong `flipped_guard_keys`.
  - `function_guard_progress(previous_zend: Mapping, probe_zend: Mapping, guard_key: list, expected_result) -> bool` trong `probe_results.py`: đúng khi (i) có event cùng `guard_key` với `result == expected_result`, (ii) mọi (source, path) đọc input attributed trong `previous_zend` vẫn có trong `probe_zend`, (iii) `probe_zend` có ít nhất một event attributed (events hoặc comparison_events) không có trong `previous_zend`.
  - Lý do mới: `REPLAY_GUARD_DISCOVERY PENDING reason=FUNCTION_GUARD`; từ chối `FUNCTION_GUARD_PROBE_NOT_FLIPPED`.
  - State version: `flipped_guard_keys: list` (version con = của cha + `guard_key` vừa đảo).

- [ ] **Step 1: Test thất bại** (hàm thuần trước):
  - `test_function_guard_candidates_skip_nonce_fixed_and_flipped_keys`.
  - `test_function_guard_candidates_expand_ambiguous_paths_and_respect_caps`: 1 guard ambiguous 3 key + 3 guard khác → tổng ≤ 6, mỗi guard ≤ 2.
  - `test_progress_requires_flip_no_lost_read_and_new_event`: ba ca, mỗi ca thiếu đúng một điều kiện → `False`; đủ cả ba → `True`.
  - `test_must_not_match_flip_that_stops_callback_is_rejected`: probe đảo guard nhưng mất lượt đọc cũ → `False`.
- [ ] **Step 2: Test coordinator thất bại** (dùng fake converge/zend như các test numeric retry hiện có):
  - `test_round_without_unsent_guard_tries_function_guard_before_numeric_retry`: thứ tự event `FUNCTION_GUARD` trước `NUMERIC_RETRY`.
  - `test_accepted_function_guard_probe_publishes_value_and_records_flipped_key`: version con có giá trị trong `numeric_retry_fields`, `flipped_guard_keys` chứa key; vòng sau không thử lại key đó.
  - `test_value_only_child_is_created_when_guard_flips`: probe không lộ param mới nhưng `function_guard_progress` đúng → có version con (nếu đường tạo version coi là trùng cha, sửa cho nó được nhận khi có `guard_key`).
  - `test_numeric_retry_does_not_overwrite_function_guard_value`.
- [ ] **Step 3: Chạy** `python -B -m unittest tests.test_online_linked_coordinator -v` → các test mới FAIL.
- [ ] **Step 4: Cài đặt** theo Interfaces; nhánh nhận trong `ProbeRunner` đặt cạnh kiểm `NUMERIC_PROBE_NO_NEW_PARAMETER` (`probe_runner.py:747`): probe có `guard_key` được nhận nếu `reveals_unknown_parameter(...)` hoặc `function_guard_progress(evidence["zend"], probe_zend, ...)`.
- [ ] **Step 5: Chạy** test coordinator + export + zend discovery → test mới PASS; số lỗi còn lại không vượt baseline (ghi baseline trước khi sửa: `python -B -m unittest discover -s tests` trên HEAD, lưu danh sách test hỏng).
- [ ] **Step 6: Dừng, không commit.**

### Task 6: Plugin fixture tổng quát và lần chạy online-linked

**Files:**
- Create: `phuzz-main/code/fuzzer/tests/fixtures/hookphuzz-function-guard-plugin/hookphuzz-function-guard-plugin.php` (plugin WordPress; mỗi `wp_ajax_hfg_*` một guard rồi đọc param `after_<case>`; các ca theo spec §6: `strpos === false`, `str_starts_with`, `stristr`, `in_array` mảng biến qua `sanitize_text_field(wp_unslash())`, `in_array` mảng hằng, `in_array(..., true)`, regex phải khớp, phải không khớp, pattern ngoài tập con)
- Create: `phuzz-main/code/web/applications/wordpress/_plugins/hookphuzz-function-guard-plugin.zip` (đóng gói bằng `python -c "import zipfile ..."`, layout `hookphuzz-function-guard-plugin/hookphuzz-function-guard-plugin.php`)
- Modify: `plugin-test-checklist.md` (một dòng mỗi config path)

- [ ] **Step 1: Viết plugin và đóng zip.**
- [ ] **Step 2: Chạy** (nền, có timeout): `.\phuzz.ps1 -Mode online-linked -PluginSlug hookphuzz-function-guard-plugin -OnlineTimeoutSeconds 120`.
- [ ] **Step 3: Kiểm từng callback** trong `output/online-linked/hookphuzz-function-guard-plugin-<ts>/`: event `REPLAY_GUARD_DISCOVERY FUNCTION_GUARD`; version con có `after_<case>`; final config mang giá trị gợi ý; ca "ngoài tập con" không có version mới; ca "phải không khớp" không bị đảo.
- [ ] **Step 4: Ghi checklist** (config generation / replay / fuzz tách riêng, `PARTIAL` nếu thiếu).
- [ ] **Step 5: Dừng, không commit.**

### Task 7: Nghiệm thu trên plugin thật

**Files:**
- Modify: `plugin-test-checklist.md`

- [ ] **Step 1: Chạy** Cookie Law Info, All-in-One WP Security, WPvivid (mỗi plugin một lần, nền, có timeout) bằng `.\phuzz.ps1 -Mode online-linked -PluginSlug <slug>`.
- [ ] **Step 2: Kiểm**: Cookie Law Info `cli_policy_generator_action` nhận giá trị trong allowlist và đọc thêm param của method được gọi; AIOS `subaction` vượt `in_array` (`wp-security-core.php:297/308`); WPvivid `file_name` khớp pattern tại `class-wpvivid-backup-uploader.php:195` (nonce kiểm riêng). Ghi rõ ca nào không đạt và trace dừng ở đâu.
- [ ] **Step 3: Ghi checklist** từng config path; không ghi dòng cho BackWPup (không có config), nêu `BLOCKED: is_readable trước strstr` trong báo cáo.
- [ ] **Step 4: Dừng, không commit.** Báo cáo cho người dùng: test đơn vị, runtime extension, overhead, fixture, plugin thật — mỗi tầng một kết luận.
