# Zend Request Sub-arrays Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Khi một phần của mảng request nằm ở chỗ khác (`$r = $_POST['rows']`), `isset`, `empty`, `array_key_exists`, đọc và tách mảng trên `$r` được Zend ghi như trên `$_POST['rows']`.

**Architecture:** Thêm một hàm C nhận giá trị đang được đọc và trả về đường dẫn của nó trong request. Hàm so **địa chỉ** của giá trị với mảng request đang sống: trước hết ở đúng đường dẫn mà dấu của biến đã nhớ, sau đó mới tìm trong các mảng con. Ba chỗ đang gọi `hookphuzz_request_array()` để tìm nguyên mảng sẽ gọi thêm hàm này. Không tin dấu cũ khi địa chỉ không khớp.

**Tech Stack:** C (PHP 8.2.10 extension, NTS), PHP fixture, Python `unittest`, Docker.

**Spec:** không có file riêng; yêu cầu nằm ở mục [Yêu cầu](#yêu-cầu).

Trạng thái: **đã thực hiện ngày 2026-12-28**. Đã sửa theo review của một subagent ngày 2026-12-28 (xem [cuối file](#đã-sửa-theo-review)). Làm trên nền extension 0.13.0. Chỗ làm khác plan: [Sửa khi thực hiện](#sửa-khi-thực-hiện). Đường dẫn code tính từ `phuzz-main/code/`.

## Yêu cầu

Đã chạy trên PHP 8.2.10, tắt và bật OPcache. "Bản nháp" là cách sửa trong plan này, thử ngoài repo; 57 test runtime hiện có vẫn xanh trên bản nháp.

| Code | 0.13.0 | Bản nháp |
| --- | --- | --- |
| `$r = $_POST['rows']; isset($r['x'])` (và `empty`, `array_key_exists`) | Sót | Có |
| `$q = $_POST['rows'] ?? []; isset($q['x'])` (và `isset(...) ? ... : []`, `(array)`) | Sót | Có |
| `$d = $r['deep']; isset($d['x'])` | Sót | Có |
| `foreach ($_POST['items'] as $item) { isset($item['id']); }` | Sót | Có |
| `helper($_POST['rows'])`, bên trong đọc hoặc `isset` | Sót | Có |
| `$this->p = $_POST['rows']; isset($this->p['x'])` | Sót | Có |
| `['x' => $v] = $this->rows()`, `array_key_exists('x', $this->rows())`, `$m = $this->rows(); isset($m['x'])` | Sót | Có |
| Request gửi `rows=fuzz` (chuỗi), `isset`/`empty` trên biến nhận từ gán thẳng, `??`, ternary hoặc hàm trả về | Sót | Có |

Dòng cuối quan trọng: fuzzer thường gửi `rows` là chuỗi trước, và chỉ khi có event `rows.x` thì request sau mới gửi `rows[x]`. Các dòng khác của bảng cần request gửi mảng thật.

**Ngoài phạm vi, vẫn sót sau plan này:**

- `$r = $_POST['rows']; $r['own'] = 1; isset($r['x'])`: PHP cấp địa chỉ mới khi ghi.
- `$q = $_POST['rows'] ?? []` khi `rows` không được gửi: `$q` là mảng rỗng của plugin. Bản thân `rows` vẫn được ghi, nên request sau gửi `rows` là bắt được.
- Khi request gửi `rows` là **chuỗi**, các dạng sau vẫn sót: `$r = wp_unslash($_POST['rows'])`, `$d = wp_unslash($_POST); $r = $d['rows']`, `helper($_POST['rows'])`, `$this->p = $_POST['rows']`, `foreach`, và code kiểm tra `is_array()` trước. Đã chạy: khi gửi mảng thì bắt được hết. `wp_unslash` là cách viết phổ biến của WordPress, nên muốn tìm được các key này thì fuzzer phải tự thử gửi mảng; đó là việc riêng ở phía Python, không nằm trong plan này.
- `$ids = $_POST['ids']; isset($ids[0])` khi `ids` là chuỗi: cố ý không ghi, vì không phân biệt được với kiểm tra ký tự đầu (`isset($phone[0])`).
- `foreach ($_POST['items'] as &$item)` khi không biến nào khác giữ mảng con: refcount là 1. WordPress thường không gặp vì `$_REQUEST` giữ chung mảng.
- Mảng con của mảng REST (`$json['rows']`): không có địa chỉ gốc để so.
- `['x' => &$v] = $_POST`: hiếm, cần hook thêm `ZEND_FETCH_LIST_W`.

## Global Constraints

- **Không commit, không push** cho tới khi người dùng review xong. Mỗi task kết thúc bằng checkpoint thay cho commit.
- Code chỉ sửa ở `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` và `php_hookphuzz_opcode.h`. Không sửa Python ngoài test.
- `PHP_HOOKPHUZZ_OPCODE_VERSION`: `"0.13.0"` → `"0.14.0"`. `schema_version` giữ nguyên.
- Mỗi lần tra tối đa `HOOKPHUZZ_SUBARRAY_BUDGET` = 256 phần tử, sâu tối đa `HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH` = 8.
- Mảng có refcount 1 không được tìm trong mảng con: trừ khi đi qua tham chiếu, nó không dùng chung với `$_POST`. Điều kiện này giữ tốc độ cho mảng thường.
- Chuỗi chỉ sinh event khi key **không phải số**. Nếu không, `isset($phone[0])` tạo param giả `phone[0]`, và `_nested_runtime_parent_identities()` trong `seed_generation/convergence/convergence.py` sẽ xóa param thật `phone`.
- Dấu có nguồn `REST` không đi qua hàm mới: đổi nhãn sang GET/POST sẽ làm bộ xuất REST bỏ param.
- Trang chủ WordPress chậm thêm quá 5% so với 0.13.0: dừng và hỏi người dùng.
- Mọi lệnh có timeout. Test chạy song song theo class. Không phân tích finding của các run.
- Giữ nguyên kiểu xuống dòng của từng file.

## Review Focus

Mỗi dòng có test ở Task 1.

- Biến từng giữ `$_POST['rows']` rồi nhận mảng hoặc chuỗi của plugin: không được ghi thành param.
- `$phone = $_POST['phone']; isset($phone[0])`: không được sinh `phone.0`.
- `$r = $_REQUEST['rows']`: phải ghi `REQUEST rows.x`, dù `$_POST` dùng chung mảng con đó. `helper($_REQUEST['rows'])` và `['x' => $v] = f()` với `f()` trả về `$_REQUEST['rows']` vẫn ra `POST`: giới hạn chấp nhận.
- `$d = wp_unslash($_POST); $r = $d['rows']; isset($r['x'])`: phải ghi `POST rows.x`. Đã chạy với các hàm chép nguyên văn từ WordPress.
- `$_POST` có hơn 256 phần tử đứng trước `rows`: không crash; `$r = $_POST['rows']` vẫn bắt được vì dấu chỉ thẳng đường dẫn, còn helper thì bỏ qua.
- Plugin tự gán mảng của mình vào `$_POST['cfg']` rồi `isset($cfg['x'])`: bị ghi nhầm `POST cfg.x`. Trộn giá trị mặc định (`$_POST = array_merge($this->defaults, $_POST)`) cũng vậy. Đây là **giới hạn chấp nhận**, có test ghi rõ.

## File Structure

| File | Việc |
| --- | --- |
| `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` | Ba hàm mới, gọi ở ba chỗ; `hookphuzz_locate_request_array` dùng chung phần tìm mảng con |
| `fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h` | Version |
| `fuzzer/tests/fixtures/hookphuzz-request-subarray-fixture.php` | Tạo mới |
| `fuzzer/tests/test_cmplog_extension.py` | Thêm class `RequestSubarrayRuntimeTests` |
| `fuzzer/tests/fixtures/hookphuzz-online-discovery-fixture/hookphuzz-online-discovery-fixture.php`, `fuzzer/tests/test_online_plugin_fixture.py` | Thêm một AJAX hook để chạy trọn luồng |
| `docs/guides/online-linked-flow.md`, `../../docs/reports/2026-12-23-static-first-demo.md` | Cập nhật mô tả |

## Chuẩn bị chung

Dùng các hàm `build <tên>` và `exttest <tên> [class]` ở [plan 2026-12-25](2026-12-25-zend-copied-request-arrays.md#chuẩn-bị-chung), với container tên `hp-ext-subarray`. Chạy `build old` **trước** khi sửa C.

---

### Task 1: Nhận ra một phần của mảng request

**Files:**
- Create: `fuzzer/tests/fixtures/hookphuzz-request-subarray-fixture.php`
- Modify: `fuzzer/zend_discovery/extension/hookphuzz_opcode.c`, `php_hookphuzz_opcode.h`
- Test: `fuzzer/tests/test_cmplog_extension.py`

**Interfaces:**
- Consumes (đã có): `hookphuzz_request_array()`, `hookphuzz_live_request_array()`, `hookphuzz_find_nested_array()`, `hookphuzz_find_operand_provenance()`, `hookphuzz_record_key_check()`.
- Produces:
  - `static zval *hookphuzz_value_at_mark(const hookphuzz_provenance *mark)`
  - `static zend_bool hookphuzz_find_part(HashTable *wanted, hookphuzz_provenance *found, hookphuzz_path_key *stack, uint32_t *budget)`; `found->path` trỏ vào `stack`.
  - `static zend_bool hookphuzz_request_part(zval *container, const hookphuzz_provenance *mark, hookphuzz_provenance *identity, hookphuzz_path_key *stack)`; `stack` có 8 phần tử, do bên gọi cấp; `identity->path` chỉ mượn, không giải phóng.
  - `hookphuzz_record_key_check()` nhận thêm `const hookphuzz_provenance *hint` ngay sau `provenance`.

- [x] **Step 1: Viết fixture.** Theo khung của `hookphuzz-key-exists-and-list-fixture.php` (nạp `get`/`post`/`cookie`, hàm `hookphuzz_identity_fixture($case)`), `$_REQUEST = array_merge($_GET, $_POST)`. Chép nguyên văn `map_deep`, `stripslashes_from_strings_only`, `stripslashes_deep`, `wp_unslash` từ `hookphuzz-copied-request-array-fixture.php`. Mọi kết quả `isset`/`empty` phải được **trả về**: OPcache xóa lệnh có kết quả không dùng. Các case:
  - `hs_guards`: mỗi dòng của bảng [Yêu cầu](#yêu-cầu) trừ dòng cuối, mỗi dạng một key riêng.
  - `hs_scalar`: lấy `$_POST['rows']` ra biến bằng gán thẳng (`isset` key `s_isset`, `empty` key `s_empty`), `?? []` (`s_default`) và ternary `isset(...) ? ... : []` (`s_ternary`), hàm trả về (`s_return`). Thêm `isset($r[0])` và `empty($r['1'])`, hai key không được xuất hiện. Không gọi `array_key_exists`: PHP 8 báo lỗi khi đối số là chuỗi.
  - `hs_sources`: `$_REQUEST['rows']` (`r_isset`) và `wp_unslash($_POST)['rows']` (`u_isset`) qua biến.
  - `hs_rest`: lớp `WP_REST_Request` tối giản có `set_body_params($p)` và `get_body_params()`; gọi `set_body_params($_POST)`, lấy `$r = $q->get_body_params()['rows']`, rồi `$r['q_read'] ?? null` và `isset($r['q_isset'])`.
  - `hs_large`: `$r = $_POST['rows']; isset($r['l_mark'])` và `helper($_POST['rows'])` đọc `l_helper`.
  - `hs_negative`: biến từng giữ `$_POST['rows']` nhận lần lượt mảng từ hàm người dùng, `json_decode`, mảng literal, `$this->option` dùng chung bởi hai biến, `unset` rồi gán lại, `str_repeat('fuz', 2)`; mỗi lần `isset` một key `no_*`. Phép gán đã xóa dấu, nên phải có thêm hai case ghi đè qua tham chiếu, khi đó dấu cũ còn nguyên: `$r = $_POST['rows']; parse_str('a=1', $r);` (cần `rows` là mảng) và `$r = $_POST['rows']; sscanf('abc', '%s', $r);` (cần `rows` là chuỗi).
  - `hs_stored`: `$cfg = json_decode('{"a":"1"}', true); $_POST['cfg'] = $cfg; return isset($cfg['x']);`

- [x] **Step 2: Viết test thất bại** trong `RequestSubarrayRuntimeTests`, dùng lại `run_fixture`, `reads`, `assert_reads` như các class bên cạnh (mỗi test chạy cả hai chế độ OPcache):

```python
ROWS = {"rows": {"o": "1", "deep": {"o": "1"}}, "items": [{"o": "1"}]}

def test_parts_of_a_request_array_keep_their_path(self):
    # Plugins copy one form section to a variable or helper; its keys are parameters all the same.
    reads = self.reads_of({"case": "hs_guards", "post": ROWS})
    self.assertEqual({r for r in reads if "." in r[1]}, {
        ("POST", "rows.v_isset", "isset"), ("POST", "rows.v_empty", "empty"), ("POST", "rows.v_exists", "isset"),
        ("POST", "rows.v_default", "isset"), ("POST", "rows.v_ternary", "isset"), ("POST", "rows.v_cast", "isset"),
        ("POST", "rows.deep", "read"), ("POST", "rows.deep.v_deep", "isset"),
        ("POST", "items.0.v_item", "isset"), ("POST", "items.0.v_item_exists", "isset"),
        ("POST", "rows.v_helper", "isset"), ("POST", "rows.v_helper_read", "read"), ("POST", "rows.v_prop", "isset"),
        ("POST", "rows.v_ret_list", "read"), ("POST", "rows.v_ret_exists", "isset"), ("POST", "rows.v_ret_var", "isset")})

def test_part_sent_as_a_string_still_names_its_keys(self):
    # The fuzzer first sends rows=fuzz; only this event makes it send rows[key] next.
    self.assert_reads({"case": "hs_scalar", "post": {"rows": "fuzz"}}, {
        ("POST", "rows", "read"), ("POST", "rows", "isset"), ("POST", "rows", "null_coalesce"),
        ("POST", "rows.s_isset", "isset"), ("POST", "rows.s_empty", "empty"),
        ("POST", "rows.s_default", "isset"), ("POST", "rows.s_ternary", "isset"),
        ("POST", "rows.s_return", "isset")})  # no rows.0 or rows.1: a character offset is not a parameter

def test_part_keeps_the_source_it_was_read_from(self):
    # hs_sources, chỉ xét path có dấu chấm: {("REQUEST", "rows.r_isset", "isset"), ("POST", "rows.u_isset", "isset")}

def test_part_of_a_rest_array_stays_rest(self):
    # The REST exporter drops GET and POST events, so a relabelled read would hide the parameter.
    # hs_rest, chỉ xét path có dấu chấm: {("REST", "POST.rows", "read"), ("REST", "POST.rows.q_read", "null_coalesce")}

def test_large_request_stays_bounded(self):
    # hs_large, 300 field phẳng trước rows, chỉ xét path có dấu chấm: có ("POST", "rows.l_mark", "isset"), không có rows.l_helper

def test_plugin_values_are_not_reported_as_parts(self):
    # hs_negative, chạy với rows là mảng và với rows="fuzz": không event nào có "no_" trong path

def test_known_limit_plugin_array_stored_in_post_is_reported(self):
    # hs_stored: {("POST", "cfg.x", "isset")}; thông báo lỗi ghi rõ đây là giới hạn, kết quả đúng là set()
```

`reads_of` chạy `run_identity_fixture` cho từng chế độ OPcache và kiểm hai tập bằng nhau.

- [x] **Step 3: Chạy trên bản cũ, xác nhận đỏ.** `exttest old RequestSubarrayRuntimeTests`. Expected: `test_parts_...`, `test_part_sent_...`, `test_part_keeps_...`, `test_large_...` và `known_limit` FAIL vì thiếu event. `test_part_of_a_rest_array_...` và `test_plugin_values_...` PASS; Step 8 chứng minh hai test này có tác dụng.

- [x] **Step 4: Viết `hookphuzz_value_at_mark`,** đặt ngay sau `hookphuzz_find_nested_array`. Bắt đầu từ superglobal có nguồn bằng `mark->source`, đi theo `mark->path`, bỏ qua reference ở mỗi cấp. Key chuỗi dùng `zend_symtable_find` (key `"0"` là số trong mảng PHP). Thiếu cấp nào thì trả `NULL`.

- [x] **Step 5: Viết `hookphuzz_request_part`.** Thứ tự là phần quyết định đúng sai, làm đúng như sau:
  1. `container` NULL hoặc `mark->source == HOOKPHUZZ_SOURCE_REST`: trả 0.
  2. Bỏ reference. Không phải chuỗi hay mảng: trả 0.
  3. `mark->depth > 0` và giá trị ở đường dẫn của dấu cùng kiểu, cùng `Z_PTR` với `container`: dùng nguồn và đường dẫn của dấu. Bước này giữ nhãn `REQUEST` và là bước duy nhất nhận chuỗi.
  4. Không phải mảng, mảng literal (`!Z_REFCOUNTED_P`), hoặc `GC_REFCOUNT < 2`: trả 0.
  5. Gọi `hookphuzz_find_part` với budget 256. Hàm này là hai vòng lặp cuối của `hookphuzz_locate_request_array` (bốn superglobal, rồi các bản chép có `deep`) tách ra nguyên trạng; `hookphuzz_locate_request_array` gọi lại nó với budget của mình rồi chép `found->path` bằng `hookphuzz_copy_path`.

- [x] **Step 6: Gọi hàm mới ở ba chỗ,** luôn sau khi `hookphuzz_request_array()` trả 0: `hookphuzz_fe_reset_r_handler`, `hookphuzz_fetch_dim_handler` (gồm đọc, `??`, tách mảng), `hookphuzz_record_key_check`. Với hàm thứ ba, `isset` và `array_key_exists` truyền dấu **thô** của toán hạng vào `hint`; dấu này chỉ dùng để tìm đường dẫn cần so, không tự sinh event. Cũng trong hàm này: nếu `hookphuzz_request_part` khớp một **chuỗi**, `provenance` là NULL và key là số nguyên hoặc chuỗi số (`ZEND_HANDLE_NUMERIC`) thì không ghi. Điều kiện `provenance` là NULL giữ nguyên hành vi cũ của `isset($_POST['ids'][0])`. Không đổi `hookphuzz_assign_dim_handler` và `hookphuzz_copy_end_handler`.

- [x] **Step 7: Tăng version, build, chạy toàn bộ test extension.** `build new`, rồi `exttest new <class>` song song cho mọi class. Expected: không warning; `RequestSubarrayRuntimeTests` xanh; 62 test cũ xanh, không sửa kỳ vọng nào.

- [x] **Step 8: Kiểm tra test có tác dụng.** Build bốn bản, mỗi bản bỏ một điều kiện: so `Z_PTR` ở mục 3, cả mục 3, điều kiện REST, điều kiện key số. **Cả bốn** phải làm ít nhất một test đỏ, ở cả hai chế độ OPcache.

- [x] **Step 9: Checkpoint.** Báo kết quả, chưa commit.

---

### Task 2: Đo tốc độ và chạy trọn luồng

**Files:**
- Modify: `hookphuzz-online-discovery-fixture.php`, `fuzzer/tests/test_online_plugin_fixture.py`, `docs/guides/online-linked-flow.md`, `../../docs/reports/2026-12-23-static-first-demo.md`

**Interfaces:**
- Consumes: extension 0.14.0 từ Task 1.
- Produces: AJAX action `hookphuzz_online_discovery_rows`.

- [x] **Step 1: Đo vòng lặp.** 200.000 lượt `isset`, 7 lần mỗi bản, chạy xen kẽ, `$_POST` có 5, 30 và 300 field. Số của bản nháp đầu (chưa có phần nhận chuỗi), tính bằng ms:

| Mảng | 0.13.0 | 5 field | 30 field | 300 field |
| --- | ---: | ---: | ---: | ---: |
| Mảng riêng của plugin (refcount 1) | 12 | 13 | 12 | 12 |
| Mảng dùng chung (refcount ≥ 2) | 12 | 23 | 37 | 101 |

Lệch xa các số này thì tìm nguyên nhân trước khi đi tiếp.

- [x] **Step 2: Đo trang chủ WordPress** theo lệnh ở [plan 2026-12-25](2026-12-25-zend-copied-request-arrays.md), 11 lần mỗi bản, so 0.13.0 với 0.14.0. Expected: chậm thêm không quá 5%; vượt thì **dừng và hỏi người dùng**.

- [x] **Step 3: Thêm AJAX hook vào fixture plugin.** Đăng ký cả `wp_ajax_` và `wp_ajax_nopriv_`:

```php
function hookphuzz_online_discovery_rows_ajax(): void
{
    $rows = $_POST['rows'] ?? [];
    wp_send_json(['found' => isset($rows['sub_key']) ? $rows['sub_key'] : '']);
}
```

Thêm kiểm tra tương ứng vào `test_online_plugin_fixture.py` theo kiểu các hook sẵn có.

- [x] **Step 4: Chạy trọn luồng** (chạy nền, giới hạn 30 phút):

```powershell
.\phuzz.ps1 -Mode online-linked -PluginSlug hookphuzz-online-discovery-fixture -OnlineTimeoutSeconds 60 -OnlineMaxVersions 3
```

Expected: config cuối của hook mới có `rows[sub_key]` trong `body_params` và **không còn** `rows`: Python bỏ param cha khi đã có param con. Theo code, phía Python đã hỗ trợ tên lồng nhau trên AJAX (`_direct_parameter_name` trong `zend_discovery/engine.py`, có test `test_nested_ajax_guard_becomes_bracket_parameter_php_rebuilds`), nhưng chưa chạy trọn luồng với hook này. Nếu Zend có event `rows.sub_key` mà config không có param, **dừng và báo**; không tự sửa Python.

- [x] **Step 5: So với run cũ.** Các hook sẵn có của fixture phải giữ đủ param, trừ param cha được thay bằng param con. Ghi số param và probe tăng thêm.

- [x] **Step 6: Cập nhật tài liệu.** Trong `online-linked-flow.md`: thêm mục 0.14.0, xóa hai giới hạn 0.13.0 đã hết ("mảng con lấy ra biến", "mảng con do hàm trả về"), sửa giới hạn "mảng con truyền thẳng qua helper" ở mục 0.10.0 và "mảng con lấy ra mà không chép" ở mục 0.11.0, thêm các giới hạn ở mục [Yêu cầu](#yêu-cầu). Trong báo cáo demo: dòng `helper($_POST['rows'])` và số đo mới. Không thêm dòng vào `plugin-test-checklist.md`, trừ khi run tạo config hoàn chỉnh theo `AGENTS.md`.

- [x] **Step 7: Checkpoint.** Báo kết quả, chờ người dùng review.

## Rủi ro

- **Nhiều param và probe hơn.** Plugin có form lồng nhau sẽ sinh thêm `rows[x]`, nên run dài hơn và không so trực tiếp số param với run cũ.
- **Ghi nhầm khi plugin tự gán vào `$_POST`** (xem Review Focus). Muốn loại bỏ thì phải chụp lại request lúc bắt đầu, phức tạp hơn nhiều so với lợi ích.
- **Quay lại bản cũ:** chỉ cần bỏ thay đổi ở hai file C và build lại; Python và cấu trúc trace không đổi.

## Đã sửa theo review

Một subagent độc lập review ngày 2026-12-28, kết luận "duyệt sau khi sửa", không có lỗi chặn. Mọi nhận xét về hành vi đã được chạy lại và đúng.

| Nhận xét | Sửa trong plan |
| --- | --- |
| `isset($phone[0])` sinh param giả và làm mất `phone` | Không ghi key số trên chuỗi; có test. Bản nháp có cách sửa này: 57 test runtime cũ xanh |
| Nhận chuỗi chỉ đúng với biến | Sửa dòng cuối của bảng, thêm giới hạn |
| Test âm không bắt được việc bỏ so địa chỉ | Thêm hai case ghi đè qua tham chiếu, chạy với cả mảng và chuỗi |
| Điều kiện REST không có test | Thêm `hs_rest` |
| Kỳ vọng của `hs_sources`, `hs_large` chưa rõ | Nói rõ chỉ xét path có dấu chấm |
| Lặp code tìm mảng con | Tách `hookphuzz_find_part`. Phần tách này chưa có trong bản nháp |
| Giới hạn về refcount, nhãn `REQUEST`, giá trị mặc định | Ghi thêm |

Chưa kiểm được trước khi làm: tốc độ trang chủ và trọn luồng trên WordPress thật (Task 2).

## Sửa khi thực hiện

- **Lệnh ở Task 2 Step 4 cần thêm `-OnlineStaticPrimary 0`.** `phuzz.env` đang đặt `ONLINE_STATIC_PRIMARY=1`, chế độ này xóa toàn bộ database WordPress và không backup.
- ZIP của fixture trong `_plugins` là bản tháng 8, thiếu nhiều hook. Khi chạy đã đặt tạm ZIP mới vào `_plugins/archive`, xong thì xóa.
- `hookphuzz_value_at_mark` thành `hookphuzz_is_at_mark(container, mark, source)`, thử thêm `$_REQUEST`: khi plugin xóa `$_POST['rows']` sau khi lấy ra, nhãn phải vẫn là `POST`.
- Trang chủ lúc đầu chậm hơn 5,9–7,8%, vượt ngưỡng 5%. Tên của bốn superglobal giờ được tính hash một lần lúc khởi động; đo lại −0,3%.
- Review cuối thêm test cho `foreach`, mảng rỗng dùng chung, `isset($_POST['rows'][2])` và trường hợp xóa khỏi `$_POST`. Tám điều kiện của code mới đều có test đỏ khi bỏ đi.
- Để lại: `isset` trên mảng con của `wp_unslash($_POST)` sót từ khoảng 80 field; `isset($r['01'])` trên chuỗi vẫn sinh param.
- **Chạy trên plugin thật** (Essential Addons for Elementor Lite 5.7.1, run `essential-addons-for-elementor-lite-20261228T225526Z`, bị cắt ở hook 35/35 sau 45 phút). Gửi cùng request vào 12 hook không đăng nhập bằng 0.13.0 và 0.14.0: không mất event nào, thêm `product_data.0.product_id`, `.variation_id`, `.quantity` và `orderReviewData.ea_woo_checkout_layout`. Bốn key này chỉ hiện khi request gửi mảng; fuzzer gửi chuỗi nên run chưa tự tìm ra.
