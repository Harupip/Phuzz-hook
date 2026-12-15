# AJAX POST Probe Body Action Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Khi probe AJAX chuyển GET → POST, body form luôn mang `action` cùng giá trị selector cố định trong query, để callback kiểm tra `empty($_POST)` không dừng sớm.

**Architecture:** Chỉ sửa chỗ chuyển method trong `_materialize_ajax_runtime_probes()`. Không đổi extension C, schema Zend artifact hay coordinator. Bằng chứng thành công vẫn là lượt đọc field POST thật qua `match_probe_parameters()` như hiện tại.

**Tech Stack:** Python unittest, WordPress `admin-ajax.php`, Docker, PowerShell.

**Spec:** Không có file riêng. Quyết định và lý do nằm ở mục Bối cảnh dưới đây. Bản đánh giá cũ (opcode dump, scan 6 ZIP, plan/design hướng lớn) vẫn xem được trong commit `f1dd2214`.

## Bối cảnh

- `wp_ajax_tfa_frontend` (All-in-One WP Security, `includes/simba-tfa/includes/tfa_frontend.php:31`) chạy `empty($_POST) || empty($_POST['subaction']) || !isset($_POST['nonce']) ...` rồi `die()`.
- Lượt GET đầu không đọc được param nên `method_fallback` (`bridge_cli.py:413-431`) gửi một probe POST, nhưng body là `{}` (`test_zend_discovery.py:202` khẳng định điều này). `$_POST` vẫn rỗng, callback dừng ở guard đầu, discovery không thấy `subaction`/`nonce`.
- Commit `16cc63b7` chỉ thêm body `action` khi trace thấy chính callback đọc `$_POST['action']` (trường hợp Cookie Notice). `empty($_POST)` không tạo event nào nên điều kiện đó không bao giờ thỏa.
- WordPress chọn callback bằng `$_REQUEST['action']`. Body `action` **cùng giá trị** với query không đổi routing. Giá trị khác thì sẽ chạy sang callback khác, nên tuyệt đối không ghi đè.
- Đây là **ngoại lệ có chủ ý** với nguyên tắc "có bằng chứng mới đổi request": chỉ áp dụng cho request đã đang được chuyển GET → POST, vốn là request thử khi chưa có bằng chứng. Nhánh thêm `action` theo bằng chứng ở `bridge_cli.py:445-456` giữ nguyên cho seed vốn đã là POST.
- Ước tính thời gian: không thêm request nào (probe POST vốn đã được gửi). Candidate chỉ chạy lâu hơn khi probe tìm được param mới, khoảng 30 giây mỗi param theo progress budget, trong giới hạn 9 version / `MAX_PROBE_ATTEMPTS = 64` hiện có.

## Global Constraints

- Chỉ áp dụng khi seed chuyển GET → POST trong `_materialize_ajax_runtime_probes()` (seed `method_source == "bootstrap_probe"`). GET đã chứng minh (`runtime_observed`) không bị chuyển, giữ như hiện tại.
- Chỉ thêm khi `query_params` có `action` **và** `action` nằm trong `fixed_params`. Dùng `setdefault`; không bao giờ ghi đè body `action` đã có.
- `action` vẫn là selector cố định: không vào `probe_request.parameters`, `fuzzable_params`, `input_params`, `known_parameters` hay `observed_parameters`.
- **Quyết định 27/11:** người dùng chốt B: chỉ AJAX (`wp_ajax_*`/`wp_ajax_nopriv_*`) và admin-post (`admin_post_*`/`admin_post_nopriv_*`) giữ body `action` cố định; entrypoint khác giữ hành vi cũ (`fuzz_action` của commit `f266e784`). Áp dụng trong `config_exporter.py` (dùng lại `_endpoint_type()`) và `phuzz_config_writer.py` (cùng phép thử: tiền tố hook, hoặc path `admin-ajax.php`/`admin-post.php`). Lý do: image `code-web` có `request_order='GP'`, nên POST đè GET trong `$_REQUEST`; khi `action` bị đột biến, WordPress gọi `wp_ajax_<giá trị đột biến>` và callback đích không chạy (Cookie Notice từng có 0/439 request chạm callback). Không đụng phần retry `_write_json` trong `online_common.py`. Config đã export trên đĩa không tự đổi; quyết định chỉ có hiệu lực khi export lại.
- Không đổi extension C, schema artifact, coordinator, nhánh probe REST hay probe cookie.
- Theo CLAUDE.md: không commit/push cho đến khi người dùng review xong. Workspace đang có thay đổi khác; không stage chúng.
- Chạy test bằng subprocess có timeout; ghi riêng failure và skip. Cập nhật `plugin-test-checklist.md` chỉ khi Task 2 thật sự tạo/sửa và kiểm tra một config.

## Review Focus

1. Body đã có `action` khác giá trị: phải giữ nguyên giá trị cũ, không ghi đè (test Task 1).
2. Query không có `action`, hoặc `action` không nằm trong `fixed_params`: không tự đặt selector (test Task 1).
3. Probe POST vẫn không đọc được param: dừng sau đúng một probe, không lặp (giữ assertion `second["pending_probes"] == []` ở `test_ajax_empty_get_bootstrap_has_one_post_method_probe`).
4. Sau khi admission field thật, `action` không thành param fuzz trong seed hội tụ hoặc config export (test Task 1).
5. GET đã chứng minh không bị chuyển sang POST (`test_ajax_proven_get_method_is_not_switched_by_post_parameter_source` phải vẫn pass).

---

### Task 1: Body `action` khi chuyển GET → POST

**Files:**
- Modify: `phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/bridge_cli.py:664-674` (nhánh chuyển method trong `_materialize_ajax_runtime_probes`)
- Test: `phuzz-main/code/fuzzer/tests/test_zend_discovery.py`
- Test: `phuzz-main/code/fuzzer/tests/test_online_linked_coordinator.py` (`test_get_bootstrap_post_probe_baseline_before_new_worker`, cùng các test mà `f266e784` từng đổi sang khẳng định `action` được fuzz)
- Modify (quyết định 27/11): `phuzz-main/code/fuzzer/seed_generation/config/config_exporter.py` (`build_config_for_seed_item`: entrypoint AJAX/admin-post có body `action` cố định, không fuzz)
- Modify (quyết định 27/11): `phuzz-main/code/fuzzer/seed_generation/config/phuzz_config_writer.py` (`build_config_for_candidate`: tắt `fuzz_action` cho AJAX/admin-post)
- Test (quyết định 27/11): `tests/test_seed_to_config_exporter.py`, `tests/test_phuzz_config_writer.py`, `tests/test_entrypoint_pipeline.py`, `tests/test_config_comparison_experiment.py`: đổi kỳ vọng về `action` cố định cho config AJAX/admin-post, và thêm test cho thấy entrypoint khác vẫn fuzz `action`

**Interfaces:**
- Consumes: không có.
- Produces: seed probe POST chuyển từ GET có `body["action"] == query_params["action"]` khi điều kiện ở Global Constraints thỏa. Không đổi signature hàm nào.

- [ ] **Step 1: Chốt baseline trước khi sửa**

Từ `phuzz-main/code/fuzzer`, chạy:

```powershell
python -B -c "import subprocess,sys; sys.exit(subprocess.run([sys.executable,'-B','-m','unittest','tests.test_zend_discovery','tests.test_online_linked_coordinator','tests.test_seed_to_config_exporter','tests.test_online_linked_export'], timeout=600).returncode)"
```

Ghi lại số test, failure, error, skip có sẵn. Các failure cũ (ví dụ `test_online_linked_long_paths`) không thuộc task này.

- [ ] **Step 2: Viết test mới (phải fail)**

Thêm `test_ajax_get_to_post_transition_carries_fixed_action_in_body` vào `test_zend_discovery.py`. Gọi trực tiếp `_materialize_ajax_runtime_probes`, seed GET `bootstrap_probe`, `query_params={"action": "demo_fetch_items"}`, `fixed_params=["action"]`. Dùng subTest cho các trường hợp:

| Trường hợp | Pending | Body seed gốc | `fixed_params` | Body probe mong đợi |
| --- | --- | --- | --- | --- |
| method probe | `{"name": "", "source": "POST", "location": "form", "method_probe": True, "request_method": "GET"}` | `{}` | `["action"]` | `{"action": "demo_fetch_items"}` |
| named probe | `{"name": "term", "source": "POST", "location": "form", "request_method": "GET"}` | `{}` | `["action"]` | `{"action": "demo_fetch_items", "term": "probe"}` |
| không ghi đè | method probe | `{"action": "other"}` | `["action"]` | `{"action": "other"}` |
| selector không cố định | method probe | `{}` | `[]` | `{}` |
| seed vốn đã POST | method probe, seed `method="POST"` | `{}` | `["action"]` | `{}` (không qua nhánh chuyển method) |

Mỗi case cũng assert: seed gốc không bị đổi (so với `deepcopy`), `query_params` giữ nguyên, `"action" not in post["probe_request"]["parameters"]` (với `post = merged["suggested_seeds"][0]`), và `seed["fuzzable_params"] == []`.

- [ ] **Step 3: Chạy test mới, xác nhận fail đúng lý do**

```powershell
python -B -c "import subprocess,sys; sys.exit(subprocess.run([sys.executable,'-B','-m','unittest','tests.test_zend_discovery.ZendDiscoveryTests.test_ajax_get_to_post_transition_carries_fixed_action_in_body'], timeout=120).returncode)"
```

Mong đợi: FAIL ở case method probe và named probe (body thiếu `action`). Các case "không ghi đè", "selector không cố định", "seed vốn đã POST" phải đã pass.

- [ ] **Step 4: Sửa nhánh chuyển method**

Trong khối `if source == "POST" and str(seed.get("method") or "").upper() == "GET":` của `_materialize_ajax_runtime_probes`, sau `seed.update(...)`: nếu `seed["query_params"]` là mapping có `action` và `"action"` thuộc `seed["fixed_params"]`, thì `seed.setdefault("body", {}).setdefault("action", query["action"])`. Không đụng khối `bridge_cli.py:445-456`.

- [ ] **Step 5: Cập nhật test cũ đã đổi ý nghĩa**

- `test_ajax_empty_get_bootstrap_has_one_post_method_probe` dòng 202: đổi thành `{"action": "demo_fetch_items"}`. Ý định mới: chuyển GET → POST luôn mang selector cố định để `$_POST` không rỗng. Giữ assertion `second["pending_probes"] == []` (probe chỉ một lần).
- `test_ajax_get_bootstrap_post_probe_requires_fresh_method_evidence` dòng 120: đổi thành `{"action": "demo_fetch_items", "term": "probe"}`.
- Các subTest Cookie Notice (dòng 207-221): chạy lại, ghi đúng subTest nào đổi. Chỉ chấp nhận đổi kỳ vọng sang `{"action": "demo_fetch_items"}` khi `action_probe` là seed POST chuyển từ GET. Nếu một subTest đổi mà seed không phải chuyển GET → POST thì dừng lại báo người dùng, không sửa test cho xanh.
- `test_get_bootstrap_post_probe_baseline_before_new_worker`: thêm assertion request probe đã gửi có body `action == "fixture"`, và `action` không nằm trong param fuzz của child/config export.

- [ ] **Step 6: Thêm assertion admission không biến `action` thành param**

Trong `test_ajax_empty_get_bootstrap_has_one_post_method_probe`, thêm một lượt replay POST có `subaction` (source POST, path `["subaction"]`, helper_depth 0, attributed đúng callback). Assert: `subaction` xuất hiện trong `pending_probes` hoặc `observed_parameters`; `"action"` không nằm trong tên của `observed_parameters`; seed tiếp theo giữ body `action`.

- [ ] **Step 7: Chạy lại toàn bộ suite của Step 1**

Cùng lệnh Step 1. Mong đợi: không có failure/error mới so với baseline; mọi thay đổi đều nằm trong danh sách Step 5. `test_ajax_proven_get_method_is_not_switched_by_post_parameter_source` vẫn pass.

- [ ] **Step 8: Dừng, chưa commit**

Báo diff và kết quả test cho người dùng review.

### Task 2: Kiểm chứng runtime và đo thời gian

**Files:**
- Update: chính plan này (mục Kết quả ở cuối).
- Update: `plugin-test-checklist.md` chỉ khi có config thật được tạo/sửa và kiểm tra.

**Interfaces:**
- Consumes: code của Task 1.
- Produces: bằng chứng runtime và số liệu thời gian.

- [ ] **Step 1: Kiểm tra môi trường**

Kiểm tra container/campaign đang chạy. Không khởi động lại hay thay plugin của campaign khác. Nếu runner không lọc được riêng `wp_ajax_tfa_frontend` trên All-in-One thì dừng và hỏi người dùng, không chạy cả batch.

- [ ] **Step 2: Chạy riêng `wp_ajax_tfa_frontend`**

Dùng run mới, một plugin, các giới hạn timeout/candidate/version hiện có. So cặp request/Zend artifact:
- probe POST có body `action=tfa_frontend` và Content-Type form;
- trace POST có lượt đọc `subaction`, `nonce`;
- `action` không thành param fuzz.

Mong đợi: **PARTIAL**, vì callback vẫn dừng ở `is_user_logged_in()`/`wp_verify_nonce`. Không ghi fuzzing PASS hay vuln.

- [ ] **Step 3: Đo ảnh hưởng thời gian**

Từ state của run trước và sau sửa trên cùng plugin, ghi: số candidate AJAX đi qua `method_fallback`, số candidate trong đó tìm thêm được param, và thời gian của từng candidate đó. Ghi vào mục Kết quả.

- [ ] **Step 4: Cập nhật checklist nếu có config**

Theo AGENTS.md: một dòng cho mỗi config path, ghi rõ PARTIAL/BLOCKED và bước còn thiếu. Không đánh dấu "Người dùng đã test".

- [ ] **Step 5: Dừng, chưa commit**

## Ngoài phạm vi (đợt sau)

- **Probe tên param cho route REST PUT/PATCH/DELETE:** `_rest_get_param_probe_names` chỉ nhận GET/HEAD/POST (`bridge_cli.py:553`). Ví dụ thật: route PUT `optimize-javascript` của sg-cachepress đang `replay_only`, thiếu `fuzzable_params`.
- **Bug CV ở DIM guard:** `hookphuzz_isempty_dim_obj_handler` bỏ operand `IS_CV` (`hookphuzz_opcode.c:1215`), nên `$p = $_POST; empty($p['x'])` mất field guard.
- **Hook `ISSET_ISEMPTY_VAR` để chẩn đoán** callback kẹt ở `empty($_POST)`; chỉ làm nếu sau Task 2 vẫn còn plugin thật bị kẹt mà không giải thích được.
- **Seed AJAX vốn đã POST mà body rỗng:** chưa có ví dụ thật nên chưa làm.
- **Không xử lý:** PUT trong AJAX, `php://input`, body JSON (`form_transport_required`), kiểm tra `$_SERVER['REQUEST_METHOD']`, `empty($_COOKIE)`, `count($_POST)`, `is_array($_POST)`, nested form.

## Kết quả

### Task 1 (27/11, chưa commit)

- Baseline trước khi sửa:
  - 4 module của Step 1: 428 test, OK, 1 skip (`test_fresh_docker_fixture_records_direct_nested_and_local_reads`: image `hookphuzz-zend` chưa build).
  - 3 module bổ sung (`test_phuzz_config_writer`, `test_entrypoint_pipeline`, `test_config_comparison_experiment`), chạy trên bản copy HEAD (`git archive`): 16 test, OK, 1 skip (smoke CF7 opt-in).
- `bridge_cli.py`: khi chuyển GET → POST, body nhận `action` bằng `setdefault`, cùng giá trị với selector cố định trong query.
- `config_exporter.py` (quyết định chốt B): với entrypoint AJAX/admin-post (`_endpoint_type()` trả `ajax`/`admin_post`), body `action` luôn cố định. Cụ thể: tắt `fuzz_action`, và thêm `action` vào `fixed_params` của body để kể cả khi `action` nằm trong `fuzzable_params` thì vẫn không bị fuzz.
- `phuzz_config_writer.py` (quyết định chốt B): tắt `fuzz_action` cho AJAX/admin-post (tiền tố hook `wp_ajax_`/`admin_post_`, hoặc path `admin-ajax.php`/`admin-post.php`), ở cả section body lẫn placeholder.
- Test mới:
  - `test_ajax_get_to_post_transition_carries_fixed_action_in_body`: trước khi sửa thì fail 2/5 case, đúng như dự kiến.
  - `test_ajax_and_admin_post_body_action_stays_fixed_even_when_marked_fuzzable`: 8 subTest đều fail trên code HEAD.
  - `test_ajax_and_admin_post_body_action_stays_fixed_routing_selector` (writer): 4 subTest đều fail trên code HEAD.
  - `test_body_action_is_still_fuzzed_outside_action_routed_entrypoints` (exporter và writer): hook `init` vẫn fuzz `action`; test này pass cả trên HEAD (kiểm tra hành vi được giữ nguyên).
- Test đổi kỳ vọng:
  - Trong `test_zend_discovery`: 2 test được Step 5 chỉ đích danh, và 3 subTest Cookie Notice. Đã assert cả 3 subTest này đều là seed chuyển GET → POST.
  - Các test do `f266e784` đổi sang khẳng định `action` AJAX được fuzz, trong 4 file (`test_seed_to_config_exporter`, `test_phuzz_config_writer`, `test_entrypoint_pipeline`, `test_config_comparison_experiment`): đã đảo ngược bằng `git apply -R`.
  - 3 assertion trong `test_online_linked_coordinator` (dòng ~676, ~832, ~2134). `test_get_bootstrap_post_probe_baseline_before_new_worker` giờ assert `action` nằm trong `fixed`, không nằm trong fuzz, ở mọi subTest.
- Sau khi sửa: 7 module có 446 test, OK, 2 skip, không có failure hay error mới so với baseline.
- 7 module khác có nhắc tới `fuzz` (`test_generated_config_runner`, `test_online_plugin_fixture`, `test_seed_generation_live_export`, `test_seed_method_inference`, `test_config_comparison_comparator`, `test_online_linked_config_comparison`, `test_online_common`): 128 test, chỉ còn 1 failure đã có từ trước (`test_state_update_failure_keeps_old_state_after_report_write`, failure này có cả trên HEAD).

### Task 2 (27/11)

**Kết quả cho `wp_ajax_tfa_frontend`: BLOCKED.** Callback này không có trong 79 suggested seeds của run, nên không thành candidate. Nguyên nhân: `Simba_TFA::init()` (`includes/simba-tfa/simba-tfa.php:763`) chỉ nạp `Simba_TFA_Frontend`, và chỉ khi đó mới `add_action('wp_ajax_tfa_frontend')`, nếu lúc hook `init` chạy `is_user_logged_in()` đúng; bước discovery không ghi nhận được nó. Muốn kiểm chứng riêng callback này cần thêm cách đăng ký callback theo phiên đăng nhập (ngoài phạm vi plan).

**Thay thế:** run cả plugin theo lựa chọn của người dùng.
- Plugin: All-in-One 5.1.8 do người dùng cung cấp, đóng gói thành `_plugins/all-in-one-wp-security-and-firewall.zip`. Thư mục gốc người dùng đặt trong `wp-content/plugins` đã được chuyển ra scratchpad để wp-cli không báo trùng.
- DB `code-db-1` cũ (theme `astra` không tồn tại, gây HTTP 500) đã được reset theo đồng ý của người dùng.
- Run `all-in-one-wp-security-and-firewall-20261127T142121Z`: từ 07:21:20Z đến 07:45:41Z (24 phút 21 giây), dùng giới hạn trong `phuzz.env` (90 s/candidate, 9 version, parallel 10 node, 240 s).
- Kết quả: 8 candidate, trong đó 3 `BOUNDED_ONLINE_COMPLETE` và 5 `NOT_VERIFIED`. Trong 5 candidate `NOT_VERIFIED` có 3 admin-post `V0_PREREQUISITE_GATE_FAILED` (method `ambiguous`) và 2 AJAX `PARENT_INSPECT_TIMEOUT` (`docker inspect` trên worker bị quá thời gian, lỗi hạ tầng). 0 finding.

**Bằng chứng của bản sửa** (5 candidate AJAX đều là seed GET `bootstrap_probe` đi qua `method_fallback`):

| Callback | Probe POST body | Tham số tìm được | Version chọn | Body `fixed` / `fuzz` | Thời gian candidate |
| --- | --- | --- | --- | --- | --- |
| `wp_ajax_nopriv_simbatfa-init-otp` | `action=simbatfa-init-otp` | `user` (p1) | v1 | `action` / `user` | 102 s |
| `wp_ajax_aios_ajax` | `action=aios_ajax` | `subaction`, `nonce`, `data` (p1) | v1 | `action`, `nonce` / `data`, `subaction` | 380 s |
| `wp_ajax_aiowps_ajax` | `action=aiowps_ajax` | `subaction`, `nonce` (p1) | v1 | `action`, `nonce` / `subaction` | 372 s |
| `wp_ajax_simbatfa-init-otp` | `action=simbatfa-init-otp` | `user` (p1) | v1 | `action` / `user` | 373 s |
| `wp_ajax_simbatfa_shared_ajax` | `action=simbatfa_shared_ajax` | `subaction` (p1), `nonce` (p2) | v2 | `action`, `nonce` / `subaction` | 109 s |

- Mọi probe POST đều có Content-Type `application/x-www-form-urlencoded`, và `action` trong body bằng `action` trong query.
- `action` không bao giờ vào `fuzz`, ở cả body lẫn query.
- Replay `callback_baseline_v1` đều pass (HTTP 200), và 5 final config khớp từng byte với version được chọn.

**Thời gian:** cả 5 candidate AJAX đều đi qua `method_fallback`, và cả 5 đều tìm được param ngay ở probe đầu tiên. Không có số liệu "trước khi sửa" để so: run ngày 04/10 không còn state, và không chạy lại bằng code HEAD. Checklist ngày 04/10 ghi `aios_ajax` hội tụ ở v3, `aiowps_ajax` và `simbatfa_shared_ajax` ở v2; run này hội tụ ở v1, v1, v2. Tuy nhiên code giữa hai lần chạy đã khác nhiều, nên đây không phải so sánh có kiểm soát.

**Checklist:** đã thêm 5 dòng (PARTIAL) cho 5 final config của run này.

**Kiểm chứng thủ công `tfa_frontend` (27/11, theo yêu cầu người dùng):** gửi trực tiếp 3 request POST `admin-ajax.php?action=tfa_frontend` vào `code-web-1` (header `X-HookPhuzz-Auth-Context: authenticated`, nên harness giả lập `is_user_logged_in()` trả true và callback được đăng ký), rồi đọc event Zend trong `/shared-tmpfs/opcode-events/tfa-empty-post-check-20261127T083704Z-*.json`.

| Request | Body | Phản hồi | Event trong `Simba_TFA_Frontend::ajax` | Kết luận |
| --- | --- | --- | --- | --- |
| A | rỗng (probe trước khi sửa) | `Security check` | không có | dừng ở `empty($_POST)` |
| B | `action=tfa_frontend` (probe sau khi sửa) | `Security check` | `POST[subaction] empty` (dòng 31) | **qua được `empty($_POST)`**, dừng ở `empty($_POST['subaction'])` |
| C | `subaction=fuzz`, `nonce=fuzz` (config experiment) | rỗng | `POST[subaction] empty`, `POST[nonce] isset/read` (dòng 31), `POST[subaction] read` (dòng 33) | qua cả guard dòng 31 và chạy tới dòng 33 |

- Cả 3 artifact có `dropped_event_count=0`.
- Hạn chế: các event của callback đều có `callback_context.attributed=false` và `root_callback=null`, nên không vào `callback_summaries`. Lý do có thể là callback không nằm trong callback registry (bước discovery không ghi nhận `wp_ajax_tfa_frontend`). Vì vậy, kể cả khi `tfa_frontend` thành candidate, discovery vẫn sẽ không nhận `subaction` cho tới khi callback được đưa vào registry. Đây là blocker thứ hai, ngoài phạm vi plan.
- Ở request C, guard có `wp_verify_nonce` nhưng callback vẫn chạy tới dòng 33 với nonce giả `fuzz`. Chưa kiểm tra nguyên nhân.

