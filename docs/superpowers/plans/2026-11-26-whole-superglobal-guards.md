# Whole Superglobal Guards Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Nhận diện guard trên cả `$_POST` và các cách viết tương đương, rồi thử form POST không rỗng để khám phá field phía sau bằng chứng runtime.

**Architecture:** Tách root/container evidence khỏi field evidence. Extension thêm guard VAR/CV và root truthiness; Python tạo một probe có control fixed; coordinator xác minh trạng thái container và dùng admission/baseline hiện có cho field mới.

**Tech Stack:** PHP 8.2/Zend C extension, Python unittest, WordPress, Docker, PowerShell.

**Spec:** [Thiết kế đề xuất](../specs/2026-11-26-whole-superglobal-guards-design.md). Đây là plan dự thảo; task hiện tại chỉ lập plan và đánh giá, chưa thực thi các checkbox.

## Global Constraints

- Giữ schema 4 và bổ sung `container_guards` tùy chọn; artifact cũ thiếu field này tương đương `[]`.
- Root guard có `path=[]` không được trở thành `known_parameters`, field fuzz hay CmpLog parameter hint.
- Tự động thử chỉ trong AJAX và POST root `empty_array`; GET chỉ chuyển khi là bootstrap chưa chứng minh method. Giữ nguyên GET đã chứng minh.
- Probe form dùng fixed query/body `action` cùng giá trị, không ghi đè body action xung đột. JSON/raw body chỉ báo `form_transport_required`.
- Dùng cap/deadline/dedupe hiện có; root-only không kéo dài progress budget hoặc tạo final config giả.
- Giữ attribution, request/run/plugin/auth/method correlation, redaction, nonce policy và callback baseline.
- Không đổi config ngoài scope. Khi thật sự hoàn thành config, cập nhật đúng dòng `/plugin-test-checklist.md`; không tự đánh dấu người dùng đã test.
- Workspace đang có thay đổi khác; không reset, stage hoặc commit chúng cùng task. Không cần cài dependency mới.

## Review Focus

1. `isset($_POST)` đúng với mảng rỗng: test Task 1/2 phải chặn nonempty probe từ riêng sự kiện này.
2. OPcache đổi BOOL_NOT thành JMPNZ và đưa fetch result vào CV: test Task 1 phải có hai chế độ tối ưu.
3. Body action khác query, JSON body, GET đã chứng minh: Task 2 phải giữ nguyên request và trả lý do, không đổi routing/transport ngầm.
4. Chỉ có guard, không có field hoặc guard vẫn rỗng sau probe: Task 3 phải kết thúc có giới hạn, không giả thành parameter admission.
5. Trace sai callback/run, mất event, resume hoặc request ID đổi: Task 2/3 phải fail closed và không lặp probe vô hạn.

## Task 1: Ghi guard toàn biến và guard trên alias đúng nguồn

**Files:**
- Modify: `phuzz-main/code/fuzzer/zend_discovery/extension/hookphuzz_opcode.c`
- Modify: `phuzz-main/code/fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h`
- Create: `phuzz-main/code/fuzzer/tests/fixtures/hookphuzz-container-guard-fixture.php`
- Create: `phuzz-main/code/fuzzer/tests/test_container_guard_extension.py`
- Reference: `phuzz-main/code/fuzzer/tests/test_cmplog_extension.py` (harness container/env có sẵn).

**Interfaces:**
- Produce: artifact `container_guards` theo Spec; dùng `callback_context` giống event hiện có.
- Add: `hookphuzz_record_container_guard(execute_data, opline, source, operation, value)`; chỉ lưu state/result/attribution, không lưu raw value.
- Add: handler `hookphuzz_isempty_var_handler()` và `hookphuzz_isempty_cv_handler()`; khai báo theo signature user opcode hiện có.

- [ ] Viết runtime tests với bảng case: direct empty/isset, `!empty`, constant `$GLOBALS['_POST']`, local copy, helper, alias field CV, local không có provenance, reassignment. Root event nằm trong `container_guards`, không trong `unique_parameters`; field alias vẫn có path `['x']`.
- [ ] Viết test truthy/falsey root với `$_POST=[]` và `['action'=>'demo']`; opcode tối ưu có thể khác nhưng semantic event phải tương đương. Negative: provenance không được truyền sang boolean hoặc biến đã bị gán giá trị khác.
- [ ] Chạy tests trước sửa và lưu failure thực tế. Runtime skip vì thiếu container không phải bằng chứng RED hoặc PASS; phải dùng PHP container có extension build từ đúng source.
- [ ] Hook `ISSET_ISEMPTY_VAR` cho superglobal constant đúng global scope; CV dùng provenance hiện có. CV depth 0 ghi root; CV path không rỗng ghi field guard đúng depth, không append key giả. Chỉ hỗ trợ giá trị có nguồn request đã được theo dõi.
- [ ] Cho DIM guard nhận `IS_CV` có provenance. Với BOOL_NOT/JMPZ/JMPNZ, thêm nhánh root state trước logic CmpLog scalar hiện có, kể cả lúc root falsey; không đổi xử lý scalar đã có.
- [ ] Bổ sung state/result/opcode vào bounded event record, serialize root sang collection riêng và bỏ root khỏi parameter summaries. Thêm đầy đủ conflict check, register, unregister, phpinfo; trả dispatch, không sửa kết quả PHP.
- [ ] Build extension và chạy runtime fixture ở optimization `0` / `0x7FFEBFFF`. Kiểm tra event cap/drop, thiếu context, source không hỗ trợ và không có giá trị request nhạy cảm trong artifact. Chạy test CmpLog hiện có để bảo đảm field hints còn đúng.

## Task 2: Chuẩn hóa root evidence và dựng nonempty POST probe

**Files:**
- Create: `phuzz-main/code/fuzzer/zend_discovery/container_guards.py`
- Modify: `phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/bridge_cli.py`
- Modify: `phuzz-main/code/fuzzer/seed_generation/convergence/convergence.py`
- Create: `phuzz-main/code/fuzzer/tests/test_container_guards.py`
- Modify: `phuzz-main/code/fuzzer/tests/test_zend_discovery.py`
- Modify: `phuzz-main/code/fuzzer/tests/test_seed_to_config_exporter.py`

**Interfaces:**
- Add `normalize_container_guards(candidate, uopz_artifact, zend_artifact, registry) -> list[dict[str, Any]]` trong module mới. Tái dùng correlation của `zend_discovery.engine`; kiểm tra thêm root path/state/opcode/context và event loss. Không đổi return contract của `normalize_runtime_evidence()`.
- `converge_iteration()` thêm `observed_container_guards` và `container_guard_diagnostics`; đưa container proposals vào `pending_probes` hiện có.
- Probe row: `container_probe: true`, `probe_kind: 'post_nonempty'`, `source: 'POST'`, `location: 'form'`, `name: ''`, guard identity và evidence IDs; `method_probe: true` chỉ cho GET bootstrap → POST.
- Seed metadata `container_bootstrap`: control form `action`, giá trị bằng fixed route, `value_origin: 'generated_control'`. Nó không là `input_params`/`known_parameters`.

- [ ] Viết test artifact schema 4 có root POST empty, schema cũ không có collection, unset/null/other, isset-only, nguồn GET/REQUEST/COOKIE, event loss và sai request/run/method/plugin/callback/context. Chỉ root POST array-empty hợp lệ mới đề xuất probe.
- [ ] Viết test GET bootstrap → POST form có body `action=demo`, POST form rỗng → cùng-method probe; query/auth/nonce/cookies giữ nguyên. GET đã chứng minh, JSON, action conflict/missing fixed selector không đổi request và có diagnostic rõ.
- [ ] Viết test trace có cả named pending probe và root guard: nonempty control được gộp vào một request hợp lệ hoặc root probe chạy trước; không tạo thêm empty POST fallback song song. Replay trace có root guard cũng đi vào cùng logic.
- [ ] Chạy từng test mới để xác nhận thất bại; thêm normalizer module và nối vào convergence. Giữ field normalizer yêu cầu path hợp lệ như hiện tại; không nhập root evidence vào `advance_convergence_state()`.
- [ ] Mở rộng `_materialize_ajax_runtime_probes()` cho container row có tên rỗng riêng; gắn form Content-Type, query/body action cùng giá trị và fixed. Tái dùng method-transition metadata, không giả rằng GET trace chứng minh POST.
- [ ] Giữ `container_bootstrap` qua `materialize_convergence_seeds()` và seed → config export. Assert body action fixed, không có synthetic fuzz field/tên rỗng. Khi context không tương thích thì bỏ proposal kèm lý do, không thay policy các config khác.
- [ ] Chạy unit tests Task 2 và các test hiện có về GET/POST, JSON form rejection, batch parameter admission, selector fixed, nested rejection. Root control phải còn trong child replay khi cần nó để giữ body không rỗng.

## Task 3: Nối container probe vào coordinator, replay và resume

**Files:**
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/probe_runner.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/probe_results.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/probe_config.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/request_matching.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/gate_replay.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordination/gate_runner.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/coordinator.py` (chỉ các nhánh discovery/empty-fuzz liên quan).
- Modify: `phuzz-main/code/fuzzer/tests/test_online_linked_probe_results.py`
- Modify: `phuzz-main/code/fuzzer/tests/test_online_linked_gate_replay.py`
- Modify: `phuzz-main/code/fuzzer/tests/test_online_linked_coordinator.py`

**Interfaces:**
- Add `match_container_probe(probe, request_artifact, normalized_guards) -> bool` trong `probe_results.py`: request là POST form có body, đúng source/guard/context, guard mới là `nonempty_array` và đúng kết quả operation. Không dựa riêng vào status HTTP.
- Mở rộng `match_probe_parameters(..., *, ajax: bool, container_verified: bool = False)`: container row chỉ lấy các named parameter đã được admission trong cùng trace khi `container_verified` đúng. Named inputs có thể đến từ GET hoặc POST sau root guard; root evidence mới là phần chứng minh POST container. Giữ nguyên yêu cầu POST-field của method probe thông thường không có container proof.
- Runner phân biệt `container_probe` trước nhánh `PROBE_NO_CORRELATED_READ`. Ghi `CONTAINER_PROBE` với `VERIFIED` / `REJECTED` / `NO_NEW_PARAMETERS`; root guard không là trường `parameter` giả.
- `unsent_guard_probes()` trả cả container proposals hợp lệ; vẫn giữ filtering cho field probes như cũ.
- `probe_context_key()` thêm probe kind/guard identity/state đích vào request-context fingerprint; request ID/run ID mới không làm cùng probe được thử lại.

- [ ] Viết integration test mock chuỗi: GET rỗng có root guard → POST action fixed → guard chuyển nonempty + thấy `subaction` → nhận field thật → baseline child → export. Root control không được tính là param mới hoặc cấp progress extension.
- [ ] Viết test root state đổi nhưng không có param; guard vẫn rỗng do plugin ghi đè; chỉ HTTP 200/callback hit; sai method/content-type; callback khác; sender disconnect/status bất đồng. Không trường hợp nào được publish fuzz config từ riêng root guard.
- [ ] Viết test parent đã replay có root guard, root guard xuất hiện sau field probe và candidate chưa có field fuzz. Probe được xử lý trước kết luận `NO_FUZZABLE_INPUTS`; không phụ thuộc worker tự mutate khi chưa có input.
- [ ] Viết test checkpoint/resume, evidence request ID đổi, cùng seed khác auth/selector, cap/version/deadline hết giữa probe và child. Không lặp cùng root probe; giữ parent đã xác minh và không tiêu mất budget cho child đã có field thật.
- [ ] Chạy tests mới xác nhận RED; triển khai matching và runner branch. Xác minh container trước, rồi truyền `container_verified=True` vào named matching; không dùng tên rỗng làm target field. Chỉ chuyển method/context bằng artifact của request POST mới; giữ named parameter admission/baseline hiện có.
- [ ] Cho guard-only thành replay-only/`NO_FUZZABLE_INPUTS` với evidence rõ, không tạo child fuzz rỗng. Nếu có named input, đưa chúng qua `match_probe_parameters()`/admission bình thường; giữ bootstrap control khi dựng child.
- [ ] Chạy các suite Task 3; kiểm tra các test Cookie Notice replay guard và handoff hiện có vẫn pass. Không đổi cách phân loại POST action ngoài container variant.

## Task 4: Kiểm chứng PHP thật, runtime scoped và tài liệu

**Files:**
- Modify: `phuzz-main/code/fuzzer/tests/fixtures/hookphuzz-container-guard-fixture.php`
- Modify: `phuzz-main/code/fuzzer/tests/test_container_guard_extension.py`
- Modify: `phuzz-main/code/fuzzer/online_linked/README.md`
- Update: `docs/reports/2026-11-26-whole-superglobal-guards-assessment.md` bằng kết quả triển khai thực tế.
- Update: `plugin-test-checklist.md` chỉ khi có config thật được tạo/sửa và kiểm tra trong task triển khai.

- [ ] Thêm fixture compound guard giống `empty($_POST) || empty($_POST['subaction']) || !isset($_POST['nonce'])`, với auth/nonce fixture kiểm soát được. GET rỗng, POST rỗng, POST có action và POST đủ field phải có trace/nhánh khác nhau. Chạy cả tối ưu tắt/bật.
- [ ] Chạy targeted suites từ `phuzz-main/code/fuzzer` bằng Python subprocess có timeout 300 giây; ghi failures/skips riêng:

```powershell
python -B -c "import subprocess,sys; sys.exit(subprocess.run([sys.executable,'-B','-m','unittest','tests.test_container_guards','tests.test_container_guard_extension','tests.test_zend_discovery','tests.test_online_linked_probe_results','tests.test_online_linked_gate_replay','tests.test_online_linked_coordinator','tests.test_online_linked_export','tests.test_seed_to_config_exporter','tests.test_cmplog','tests.test_cmplog_extension'], timeout=300).returncode)"
```

- [ ] Với runtime extension tests, cấu hình `HOOKPHUZZ_OPCODE_TEST_CONTAINER` và `HOOKPHUZZ_OPCODE_TEST_EXTENSION` trỏ đến container/extension build từ source Task 1. Một suite xanh có runtime test skip chưa đủ nghiệm thu extension.
- [ ] Kiểm tra Docker/campaign đang hoạt động trước khi chạy scoped All-in-One. Không khởi động lại hoặc thay plugin của campaign khác. Dùng run mới, một plugin, timeout/candidate/version cap hiện có và chỉ nhắm `wp_ajax_tfa_frontend` nếu runner có filter; nếu không, dùng fixture/harness scoped thay vì chạy cả batch.
- [ ] Đối chiếu cặp request/Zend: trước probe POST root rỗng; probe gửi đúng fixed action và form; sau probe root nonempty và đọc guard `subaction`; các bước sau nonce/auth ghi riêng. Thiếu nonce/quyền hoặc budget phải ghi PARTIAL ở đúng mức, không hứa toàn callback/fuzz PASS.
- [ ] Nếu xuất config, xác minh file tồn tại, form body control fixed, field thật fuzz/fixed theo policy, baseline cùng config và byte/hash export. Chỉ ghi Pass 2 hoặc fuzzing nếu thực sự có evidence tương ứng; cập nhật đúng checklist row cùng task.
- [ ] Cập nhật README và báo cáo với opcode/source/transport đã hỗ trợ, case còn lại và artifact paths. Kiểm tra diff chỉ chứa thay đổi thuộc scope trước khi bàn giao.

## Đợt tiếp theo, chưa nằm trong plan triển khai này

1. Nested AJAX form paths và alias field qua object/property.
2. COUNT/cardinality, array equality và type guards như `is_array(settings)`.
3. Request-context guard `REQUEST_METHOD` / content type; tách khỏi fuzzable input.
4. REQUEST root transport, cookie controls, FILES và raw body workflows.

Không tự mở rộng giai đoạn 1 sang các mục này. Đánh giá chi tiết và bằng chứng hiện tại nằm trong [báo cáo các case](../../reports/2026-11-26-whole-superglobal-guards-assessment.md).
