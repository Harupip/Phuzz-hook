# Zend Copied Request Arrays Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `$d = wp_unslash($_POST)` rồi đọc, `isset`, `empty` `$d['k']` được Zend ghi như trên `$_POST['k']`, kể cả qua helper và thuộc tính.

**Architecture:** Khi `stripslashes_deep`, `array_map`, `array_filter` hoặc `array_merge` kết thúc, extension tìm mảng đầu vào trong các mảng request bằng địa chỉ. Tìm thấy thì nhớ mảng kết quả cùng nguồn và đường dẫn, giữ một tham chiếu tới hết request. Ba handler đang so địa chỉ sẽ so thêm với các mảng đã nhớ.

**Tech Stack:** C (PHP 8.2.10 extension, NTS), PHP fixture, Python `unittest`, Docker.

**Spec:** [2026-12-25-zend-copied-request-arrays-design.md](../specs/2026-12-25-zend-copied-request-arrays-design.md)

Trạng thái: **đã thực hiện ngày 2026-12-25, chưa commit, chờ người dùng review**. Các điểm làm khác: [Quyết định khi thực hiện](#quyết-định-khi-thực-hiện); số đo: [bản thiết kế](../specs/2026-12-25-zend-copied-request-arrays-design.md#kết-quả). Đã sửa theo review độc lập ngày 2026-12-25 (xem [cuối file](#đã-sửa-theo-review)). Đường dẫn code tính từ `phuzz-main/code/`.

## Global Constraints

- **Không commit, không push** cho tới khi người dùng review xong. Mỗi task kết thúc bằng checkpoint thay cho commit.
- Code chỉ sửa ở `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` và `php_hookphuzz_opcode.h`. Không sửa Python ngoài test.
- `PHP_HOOKPHUZZ_OPCODE_VERSION`: `"0.10.0"` → `"0.11.0"`. `schema_version` giữ nguyên.
- Hàm được theo dõi, đúng 4 hàm: `stripslashes_deep`, `array_map`, `array_filter`, `array_merge`; chỉ hàm toàn cục, không phải method.
- Tối đa 64 bản chép mỗi request. Đầy thì không nhớ thêm.
- Tìm mảng request **chỉ bằng địa chỉ**, không dùng dấu cũ của ô nhớ. Độ sâu tối đa 8, tối đa 4096 phần tử cho mỗi lần hàm chép kết thúc (dùng lại `HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH`, `HOOKPHUZZ_VALUE_MATCH_BUDGET`).
- Mảng con chỉ được tìm trong mảng request đang sống và bản chép do `stripslashes_deep` tạo. Bản chép của ba hàm kia chỉ được so cả mảng, vì chúng có thể chứa mảng của chính plugin.
- **REST giữ nguyên như 0.10.0.** Không nhớ bản chép tạo ra khi `WP_REST_Server` gọi `wp_unslash()`.
- Trang chủ WordPress chậm thêm quá 5% so với bản cũ: dừng và hỏi người dùng.
- Mọi lệnh có timeout; run dài chạy nền. Không phân tích finding của các run.
- File trong repo dùng CRLF: giữ nguyên kiểu xuống dòng.

## Review Focus

Mỗi trường hợp có test ở Task 2.

- Plugin chép `$_POST` trong constructor, trước khi callback chạy: vẫn phải nhận ra.
- Bản chép đã bị giải phóng, PHP dùng lại địa chỉ cho mảng khác: không được ghi nhầm.
- Plugin sửa bản chép: giá trị plugin nhận được phải đúng như khi không có extension.
- Request GET có `$_POST` rỗng: `isset` trên `wp_unslash($_POST)` vẫn ghi, còn mảng giá trị mặc định thì không.
- Callback chép mảng hơn 64 lần: không crash, 64 bản đầu vẫn dùng được, bản sau bị bỏ qua.
- Route REST: `get_param()` vẫn ra đúng `rest_parameter_events`. WordPress nạp request REST bằng chính `wp_unslash($_GET)` và `wp_unslash($_POST)`.
- `array_map` trả về object: destructor vẫn chạy đúng lúc như khi không có extension.

## File Structure

| File | Việc |
| --- | --- |
| `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` | Tìm mảng request, nhớ bản chép, so ở ba handler |
| `fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h` | Kiểu dữ liệu bản chép, biến theo request, version |
| `fuzzer/tests/fixtures/hookphuzz-copied-request-array-fixture.php` | Tạo mới |
| `fuzzer/tests/test_cmplog_extension.py` | Thêm class `CopiedRequestArrayRuntimeTests` |
| `docs/guides/online-linked-flow.md`, `../../docs/reports/2026-12-23-static-first-demo.md` | Cập nhật mô tả |

## Chuẩn bị chung

Lưu vào `$S/env.sh` (`$S` là scratchpad của phiên) và `source` ở mỗi lệnh; `docker run` chỉ chạy một lần. Hai biến đầu ngăn Git Bash đổi `/tmp/x.so` thành đường dẫn Windows.

```bash
export MSYS_NO_PATHCONV=1 MSYS2_ENV_CONV_EXCL='*'
docker run -d --name hp-ext-test --network none -v "$(cygpath -m "$PWD")/fuzzer/zend_discovery/extension:/src:ro" php:8.2.10-apache sleep 7200
docker exec hp-ext-test mkdir -p /shared/opcode-events

# build <tên>: tạo /tmp/<tên>.so từ source hiện tại
build() { timeout 100 docker exec hp-ext-test sh -c "cd \$(mktemp -d) && cp /src/* . && phpize >/dev/null && ./configure --enable-hookphuzz_opcode >/dev/null && make -j4 2>&1 | grep -iE 'warning|error'; cp modules/hookphuzz_opcode.so /tmp/$1.so"; }

# exttest <tên .so> [class]: chạy từ thư mục fuzzer
exttest() { HOOKPHUZZ_OPCODE_TEST_CONTAINER=hp-ext-test HOOKPHUZZ_OPCODE_TEST_EXTENSION=/tmp/$1.so timeout 110 python -B -m unittest tests.test_cmplog_extension${2:+.$2}; }
```

---

### Task 1: Lấy mốc bản cũ

Phải làm trước khi sửa C, vì launcher build lại image `web` từ source ở mỗi run.

**Files:** không sửa file nào.

**Interfaces:**
- Produces: `/tmp/old.so` trong container `hp-ext-test`; run ID "cũ" cho Task 3.

- [ ] **Step 1: Build bản cũ và chạy test có sẵn**

Kiểm `git diff --stat -- fuzzer/zend_discovery/extension` không in gì, rồi `build old` và `exttest old`. Expected: không warning; mọi test PASS, không test nào bị bỏ qua. Ghi lại số test.

- [ ] **Step 2: Chạy Email Subscribers bản cũ**

Chạy nền, timeout 15 phút. `-OnlineStaticPrimary 0` để **không xóa DB WordPress test**. `-OnlineKeepRuntimeArtifacts 1` để launcher không xóa trace của hook đã chạy xong. Hook này có thể thêm subscriber vào DB test; image `web` không có `sendmail` nên không gửi mail ra ngoài.

```powershell
$env:HOOKPHUZZ_ONLY_HOOK = "wp_ajax_nopriv_es_add_subscriber"; .\phuzz.ps1 -PluginSlug email-subscribers -OnlineStaticPrimary 0 -OnlineKeepRuntimeArtifacts 1 -NoFollowLogs
```

Expected: có `evaluation.json` với hook đã chạy. **Chép ngay** `/shared/opcode-events` từ container `web` về `$S/events-old`, vì run sau xóa thư mục này. Ghi run ID, `observed_params`, và số event trong `process_request` cùng `validate_data`. Nếu không event nào vào `process_request`, hook chưa qua được `esfpx_es-subscribe`: dừng và báo người dùng để chọn hook khác.

- [ ] **Step 3: Checkpoint** — số test, run ID, `observed_params`.

---

### Task 2: Nhớ bản chép trong extension

**Files:**
- Create: `fuzzer/tests/fixtures/hookphuzz-copied-request-array-fixture.php`
- Modify: `fuzzer/zend_discovery/extension/hookphuzz_opcode.c`
- Modify: `fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h`
- Test: `fuzzer/tests/test_cmplog_extension.py`

**Interfaces:**
- Consumes: `build`, `exttest`, `/tmp/old.so`.
- Produces: `/tmp/new.so` và các khai báo ở Step 4.

- [ ] **Step 1: Tạo fixture**

Bốn hàm đầu chép nguyên văn từ WordPress trong repo (`wp-includes/formatting.php`, `functions.php`): `map_deep`, `stripslashes_deep`, `wp_unslash`, `wp_parse_args`; thêm `stripslashes_from_strings_only`. Phần còn lại:

```php
$hpInput = $_GET;
$_GET = $hpInput['get'] ?? [];
$_POST = $hpInput['post'] ?? [];
$_COOKIE = $hpInput['cookie'] ?? [];

function hp_clean($v) { return is_array($v) ? array_map('hp_clean', $v) : trim($v); } // like wc_clean()
function hp_read($d, $key) { return $d[$key]; }
function hp_coalesce($d, $key) { return $d[$key] ?? null; }
function hp_isset($d, $key) { return isset($d[$key]); }
function hp_empty($d, $key) { return empty($d[$key]); }
function hp_rows($d) { foreach ($d as $row) { if (is_array($row)) { $x = $row['leaf']; } } }

class HpDtor
{
    public function __construct(private $id) {}
    public function __destruct() { $GLOBALS['hpLog'][] = 'd' . $this->id; }
}

// The parts of WordPress' REST classes that carry request input.
class WP_REST_Request
{
    public $params = [];
    public function set($type, $values) { $this->params[$type] = $values; }
    public function get_param($key)
    {
        foreach (['POST', 'GET'] as $type) {
            if (isset($this->params[$type][$key])) { return $this->params[$type][$key]; }
        }
        return null;
    }
}
class WP_REST_Server
{
    public function serve_request()
    {
        $request = new WP_REST_Request();
        $request->set('GET', wp_unslash($_GET));
        $request->set('POST', wp_unslash($_POST));
        return $request;
    }
}

class HpHolder
{
    private $data;
    public function run() { $this->data = wp_unslash($_POST); return isset($this->data['u_prop']); }
}

function hp_positive()
{
    $d = wp_unslash($_POST);
    $out = [$d['u_read'], isset($d['u_isset']), $d['u_coalesce'] ?? '', empty($d['u_empty'])];
    hp_isset(wp_unslash($_POST), 'u_unsent');
    hp_read(wp_unslash($_POST), 'u_helper');
    hp_rows(wp_unslash($_POST));
    (new HpHolder())->run();
    hp_isset(array_map('hp_clean', $_POST), 'm_isset');
    hp_isset(array_filter((array) $_POST, function ($v) { return true; }), 'f_isset');
    hp_isset(wp_parse_args($_POST, ['a_default' => '0']), 'a_default');
    hp_isset(hp_clean(wp_unslash($_POST)), 'c_chain');
    hp_isset(wp_unslash($_POST['rows']), 's_isset');
    hp_isset(hp_clean(wp_unslash($_POST['rows'])), 's_chain');
    hp_isset(wp_unslash($_COOKIE), 'k_isset');
    hp_isset(array_merge($_GET, $_POST), 'r_isset');
    hp_isset($GLOBALS['hpEarly'], 'e_isset');
    return $out;
}

function hp_negative()
{
    $plain = json_decode('{"no_plain":"1"}', true);
    hp_isset(wp_unslash($plain), 'no_plain');
    hp_isset(array_map('hp_clean', $plain), 'no_plain');
    hp_isset(array_merge($_POST, ['no_own' => '1']), 'no_own');
    hp_isset(array_merge($_POST, $plain), 'no_plain');
    hp_isset(array_map(function ($a, $b) { return $a; }, $_POST, $plain), 'no_zip');
    $copy = wp_unslash($_POST);
    $copy['no_extra'] = '1';
    hp_isset($copy, 'no_modified');
    for ($i = 0; $i < 20; $i++) {
        $freed = wp_unslash($_POST);
        unset($freed);
        $other = json_decode('{"no_reuse":"1"}', true);
        hp_isset($other, 'no_reuse');
    }
    // Arrays of the plugin that end up inside a remembered result are still not input.
    $styles = json_decode('{"no_shared":"1"}', true);
    $options = wp_parse_args(wp_unslash($_POST), ['styles' => $styles]);
    hp_isset(array_map('trim', $styles), 'no_shared');
    $catalog = json_decode('[{"no_catalog":"1"}]', true);
    $picked = array_map(function ($v) use ($catalog) { return $catalog[0]; }, $_POST);
    hp_isset(array_filter($catalog[0]), 'no_catalog');
    $_POST['opts'] = []; // every literal [] is one shared array
    hp_isset(array_merge($plain, ['b' => '1'], []), 'no_plain');
    return [$options, $picked];
}

function hp_nested() { hp_rows(wp_unslash($_POST['list'])); }

function hp_rest()
{
    return [$GLOBALS['hpRequest']->get_param('id'), $GLOBALS['hpRequest']->get_param('body')];
}

function hp_destructor()
{
    $GLOBALS['hpLog'] = [];
    (function () { $objects = array_map(function ($v) { return new HpDtor($v); }, $_POST); })();
    $GLOBALS['hpLog'][] = 'after';
    return $GLOBALS['hpLog'];
}

function hp_runtime_empty() { $d = ['drop' => 1]; unset($d['drop']); return $d; }

// As on a GET request: $_POST is an empty array of its own, not the shared literal [].
function hp_empty_post()
{
    $_POST = hp_runtime_empty();
    $defaults = json_decode('{"no_default":"1"}', true);
    array_merge($defaults, $_POST);
    hp_isset($defaults, 'no_default');
    hp_isset(wp_unslash($_POST), 'u_blank');
}

function hp_write()
{
    $d = wp_unslash($_POST);
    $same = $d;
    $d['x'] = '2';
    foreach ($d as &$v) { $v .= '!'; }
    unset($v);
    return [$d, $same];
}

function hp_many()
{
    $kept = [];
    for ($i = 0; $i < 100; $i++) { $kept[] = wp_unslash($_POST); }
    hp_isset($kept[0], 'n_first');
    hp_isset($kept[99], 'n_last');
}

function hookphuzz_identity_fixture($case) { return $case(); }

// First calls happen outside the callback, as in WordPress: PHP decides here whether a function is observed.
wp_unslash(['warm' => 1]);
hp_clean(['warm' => 1]);
$hpEarly = wp_unslash($_POST);
$hpRequest = (new WP_REST_Server())->serve_request();
echo json_encode(hookphuzz_identity_fixture($hpInput['case']));
```

- [ ] **Step 2: Viết test**

Hằng `COPIED_REQUEST_ARRAY_FIXTURE` đặt cạnh `SUPERGLOBAL_IDENTITY_FIXTURE`. Class mới có cùng `skipUnless`; dùng lại `run_fixture`, `reads` và `assert_reads` bằng cách gán như class hiện có, và có `run_identity_fixture` riêng trỏ tới fixture mới. Mỗi test chạy cả khi tắt và bật OPcache.

```python
COPY_INPUT = {
    "case": "hp_positive", "get": {"g": "1"}, "cookie": {"k_isset": "1"},
    "post": {"u_read": "1", "u_isset": "1", "u_coalesce": "1", "u_empty": "1", "u_helper": "1", "u_prop": "1",
             "m_isset": "1", "f_isset": "1", "c_chain": "1", "r_isset": "1", "e_isset": "1",
             "rows": {"leaf": "1", "s_isset": "1", "s_chain": "1"}},
}

def test_copies_made_by_known_functions_are_still_request_input(self):
    # wp_unslash($_POST) is how WordPress plugins read input; losing it hides real parameters.
    self.assert_reads(COPY_INPUT, {
        ("POST", "u_read", "read"), ("POST", "u_isset", "isset"), ("POST", "u_coalesce", "null_coalesce"),
        ("POST", "u_empty", "empty"), ("POST", "u_unsent", "isset"), ("POST", "u_helper", "read"),
        ("POST", "rows.leaf", "read"), ("POST", "u_prop", "isset"), ("POST", "m_isset", "isset"),
        ("POST", "f_isset", "isset"), ("POST", "a_default", "isset"), ("POST", "c_chain", "isset"),
        ("POST", "rows", "read"), ("POST", "rows.s_isset", "isset"), ("POST", "rows.s_chain", "isset"),
        ("COOKIE", "k_isset", "isset"), ("REQUEST", "r_isset", "isset"), ("POST", "e_isset", "isset"),
    })

def test_other_arrays_are_not_reported_as_copies(self):
    # A false parameter costs probes and versions.
    self.assert_reads({"case": "hp_negative", "post": {"real": "1"}}, set())

def test_empty_post_copy_is_followed_but_defaults_are_not(self):
    # array_merge($defaults, []) returns $defaults itself.
    self.assert_reads({"case": "hp_empty_post"}, {("POST", "u_blank", "isset")})

def test_plugin_changes_to_a_copy_keep_php_semantics(self):
    # The extension holds a reference to the copy; the plugin must not notice.
    for opcache in (False, True):
        with self.subTest(opcache=opcache):
            output, _ = self.run_fixture({"case": "hp_write", "post": {"x": "1", "k": "1"}}, opcache,
                                         COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
            self.assertEqual(output, [{"x": "2!", "k": "1!"}, {"x": "1", "k": "1"}])

def test_objects_in_a_result_are_destroyed_on_time(self):
    # Plugins release locks and files in destructors.
    for opcache in (False, True):
        with self.subTest(opcache=opcache):
            output, _ = self.run_fixture({"case": "hp_destructor", "post": {"a": "1", "b": "2"}}, opcache,
                                         COPIED_REQUEST_ARRAY_FIXTURE, IDENTITY_CALLBACK)
            self.assertEqual(output, ["d1", "d2", "after"])

def test_rows_of_a_copied_nested_array_keep_their_path(self):
    self.assert_reads({"case": "hp_nested", "post": {"list": [{"leaf": "1"}]}},
                      {("POST", "list", "read"), ("POST", "list.0.leaf", "read")})

def test_rest_parameters_are_still_reported_as_rest(self):
    # The REST exporter reads only REST events; relabelling them as GET/POST would hide every parameter.
    params = {"case": "hp_rest", "get": {"id": "1"}, "post": {"body": "2"}}
    for opcache in (False, True):
        with self.subTest(opcache=opcache):
            artifact = self.run_identity_fixture(params, opcache)
            self.assertEqual({(e["bucket"], e["parameter"]) for e in artifact["rest_parameter_events"]},
                             {("GET", "id"), ("POST", "body")})
            self.assertEqual({source for source, _, _ in self.reads(artifact)}, {"REST"})

def test_many_copies_stay_bounded(self):
    # n_last is read from the 100th copy: past the limit nothing is remembered.
    self.assert_reads({"case": "hp_many", "post": {"n_first": "1", "n_last": "1"}}, {("POST", "n_first", "isset")})
```

- [ ] **Step 3: Chạy trên bản cũ**

`exttest old CopiedRequestArrayRuntimeTests`. Expected: `test_copies_made…`, `test_many_copies…` và `test_rows_of…` FAIL vì thiếu event. Năm test kia PASS: chúng giữ cho bản mới không làm hỏng gì.

- [ ] **Step 4: Viết phần tìm và nhớ mảng**

Trong file `.h`: kiểu mới, `HOOKPHUZZ_MAX_REQUEST_COPIES 64`, biến theo request `request_copy_count` và mảng `request_copies[HOOKPHUZZ_MAX_REQUEST_COPIES]`, version mới.

```c
typedef struct _hookphuzz_request_copy {
    zend_array *array;            /* one reference is held until request shutdown */
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
    zend_bool deep;               /* made by stripslashes_deep: nested arrays are request input too */
} hookphuzz_request_copy;
```

Trong file `.c`:

```c
/* Whole-array match: live superglobals first (existing rules), then remembered copies.
 * identity->path is borrowed. */
static zend_bool hookphuzz_request_array(zval *container, const hookphuzz_provenance *mark, hookphuzz_provenance *identity);

/* Same, then nested arrays by address, inside live superglobals and copies marked deep only.
 * Nested search is skipped for a non-refcounted array. found->path is owned by the caller. */
static zend_bool hookphuzz_locate_request_array(zval *value, hookphuzz_provenance *found);

static void hookphuzz_remember_request_copy(zval *result, const hookphuzz_provenance *origin, zend_bool deep);
static void hookphuzz_copy_end_handler(zend_execute_data *call, zval *retval);
```

Quy tắc của `hookphuzz_copy_end_handler`:

| Hàm | Mảng đầu vào |
| --- | --- |
| `stripslashes_deep`, `array_filter` | Đối số 1 |
| `array_map` | Đối số 2, chỉ khi có đúng 2 đối số |
| `array_merge` | Đối số cuối. Nếu nó là cả mảng (depth 0) và một đối số trước cũng là cả mảng từ nguồn khác, với các nguồn đều thuộc GET, POST, REQUEST, thì nguồn là `REQUEST` |

Không nhớ khi: `artifact_enabled` tắt; `retval` là `NULL` hoặc không phải mảng; mảng kết quả không đếm tham chiếu (mảng viết sẵn, mảng rỗng dùng chung); kết quả trùng địa chỉ với bất kỳ đối số nào; có object ở các phần tử cấp ngoài cùng; `stripslashes_deep` được `wp_unslash` gọi từ method của class `WP_REST_Server` (xét frame gọi trực tiếp và frame ngay trên nó); mảng này đã được nhớ; đã đủ 64. **Không** đòi đang ở trong callback, vì plugin có thể chép trong constructor.

- [ ] **Step 5: Nối vào chỗ đang có**

| Chỗ | Việc |
| --- | --- |
| `hookphuzz_observer_init`, hàm nội bộ | `array_map`, `array_filter`, `array_merge` nhận `end = hookphuzz_copy_end_handler` |
| `hookphuzz_observer_init`, hàm PHP | `stripslashes_deep` luôn có `end`, kể cả lần gọi đầu nằm ngoài callback. `end` này gọi `hookphuzz_copy_end_handler` rồi `hookphuzz_frame_end_handler`. `begin` vẫn chỉ gắn khi `observe` đúng |
| Ba handler gọi `hookphuzz_superglobal_identity` | Đổi sang `hookphuzz_request_array`. `hookphuzz_fe_reset_r_handler` phải chép cả đường dẫn của bản chép |
| `RINIT` | `request_copy_count = 0` |
| `RSHUTDOWN` | Trả tham chiếu mảng (`zend_array_release`) và giải phóng đường dẫn |

- [ ] **Step 6: Build bản mới và chạy test**

`build new`, `exttest new CopiedRequestArrayRuntimeTests`. Expected: không warning, 8 test PASS.

- [ ] **Step 7: Chứng minh từng quy tắc có test giữ**

Làm từng bản hỏng, `build mutant`, chạy class mới, rồi khôi phục:

| Bản hỏng | Test phải FAIL |
| --- | --- |
| Không giữ tham chiếu (bỏ cả giữ và trả) | `test_other_arrays…`: thừa `no_reuse` |
| `array_merge` chấp nhận mảng request ở mọi vị trí | `test_other_arrays…`: thừa `no_own` |
| Bỏ điều kiện kết quả trùng đối số | `test_empty_post…`: thừa `no_default` |
| Chỉ nhớ khi đang ở trong callback | `test_copies_made…`: thiếu `e_isset` |
| Tìm mảng con trong mọi bản chép | `test_other_arrays…`: thừa `no_shared`, `no_catalog` |
| Tìm mảng con cả với mảng viết sẵn | `test_other_arrays…`: thừa `opts.no_plain` |
| Nhớ cả kết quả chứa object | `test_objects_in…`: destructor chạy muộn |
| Bỏ quy tắc `WP_REST_Server` | `test_rest_parameters…`: `rest_parameter_events` rỗng |
| `foreach` không chép đường dẫn | `test_rows_of…`: `0.leaf` thay cho `list.0.leaf` |
| Không kiểm giới hạn 64 | `test_many_copies…`: thừa `n_last` hoặc crash |

Cả 10 bản hỏng đã được dựng thử ngày 2026-12-25 và fail đúng như bảng. Bản nào không fail thì sửa fixture trước khi đi tiếp. Cuối cùng `build new` lại và chạy lại class: PASS.

- [ ] **Step 8: Chạy lại test liên quan**

Song song: `exttest new` (cả file) và `timeout 110 python -B -m unittest tests.test_zend_discovery`. Expected: số test cũ ở Task 1 cộng 8, đều PASS; `test_zend_discovery` không có lỗi mới.

- [ ] **Step 9: Checkpoint** — diff, kết quả test, test bị bỏ qua. Không commit.

---

### Task 3: Không mất event, tốc độ, plugin thật, tài liệu

**Files:**
- Modify: `docs/guides/online-linked-flow.md` (dòng nói về 0.10.0, khoảng 142)
- Modify: `../../docs/reports/2026-12-23-static-first-demo.md` (bảng "Chỗ bị sót")
- Script đo đặt trong scratchpad, không đưa vào repo.

**Interfaces:**
- Consumes: `/tmp/old.so`, `/tmp/new.so`, run ID cũ của Task 1.

- [ ] **Step 1: So event trên các fixture có sẵn**

Chạy mọi fixture `tests/fixtures/hookphuzz-*-fixture.php` mà `test_cmplog_extension.py` dùng, bằng hai bản, tắt và bật OPcache, cùng input. So `(source, path, operation, file, line, root_callback)` của `events` và `(opcode, source, path, comparison_value, line)` của `comparison_events`. Expected: không mất event đúng nào; giải thích được từng event thêm. Một thay đổi đã biết: `$d = wp_unslash($_REQUEST['rows']); $d['s']` khi bật OPcache đổi từ `REQUEST rows.s` sang `POST rows.s`, vì hai mảng dùng chung mảng con.

- [ ] **Step 2: Đo tốc độ**

Đo xen kẽ hai bản, lấy trung vị. Khoảng một phút mỗi mục.

- Vòng lặp 300.000 lượt đọc `$plain['k']`, khi đang nhớ 0 và 64 bản chép. Chỉ báo số, không có ngưỡng.
- 3.000 lần `array_filter($plain)` khi `$_POST` có 100 và 4.000 phần tử. Chỉ báo số: phép đo trang chủ có request rỗng nên không thấy chi phí này.
- Trang chủ WordPress, 11 lần mỗi bản, trong container `web`: chép hai file `.so` vào `/tmp`, rồi ở `/var/www/html`:

```bash
HTTP_X_FUZZER_COVID=bench-new-$i HTTP_HOST=localhost REQUEST_METHOD=GET REQUEST_URI=/ php -n -d extension=mysqli -d extension=/tmp/new.so index.php >/dev/null
```

Bản cũ dùng `bench-old-$i`. Trước khi đo, kiểm lệnh in ra HTML trang chủ, không phải trang cài đặt hay lỗi DB. Expected: chậm thêm không quá 5%; vượt thì **dừng và hỏi người dùng**. Xong thì xóa hai file `.so` và các artifact `bench-*`.

- [ ] **Step 3: Chạy lại Email Subscribers** bằng đúng lệnh ở Task 1 Step 2

Kiểm `php -r 'echo phpversion("hookphuzz_opcode");'` trong `web` in `0.11.0`. Chép trace về `$S/events-new` như ở Task 1. Expected: mọi `observed_params` cũ vẫn còn, và có event `isset`/`empty` cho ít nhất một key `esfpx_*` đọc từ `$form_data` mà bản cũ không có. Đối chiếu mỗi param mới với đúng dòng trong source plugin. Không thêm gì thì báo **chưa đạt**; thiếu param cũ thì chạy lại một lần trước khi kết luận là mất.

- [ ] **Step 4: Cập nhật tài liệu**

- `online-linked-flow.md`: từ 0.11.0 nhận ra cả bản chép; nêu 4 hàm và các giới hạn trong spec.
- Bảng demo: thêm cột 0.11.0; sửa dòng `wp_unslash($_POST)` thành "Có"; thêm dòng mảng con chép qua hàm.
- Spec và kế hoạch: ghi trạng thái cùng mọi điểm làm khác.
- `plugin-test-checklist.md`: chỉ cập nhật nếu run tạo config cuối và đã kiểm xong, theo `AGENTS.md`.

- [ ] **Step 5: Chạy toàn bộ test**, chia phần chạy song song. Expected: chỉ còn 9 lỗi có từ trước (3 `test_response_handling` thiếu `bleach`, 6 `test_online_linked_long_paths`).

- [ ] **Step 6: Dọn và báo cáo**

Xóa container `hp-ext-test`. Báo diff, kết quả test, test bị bỏ qua, số đo, so sánh plugin. Không commit; chờ người dùng review.

---

## Đã sửa theo review

Một subagent độc lập đọc kế hoạch và dựng thử ngày 2026-12-25. Tôi dựng lại các lỗi chính để xác nhận trước khi sửa.

| Mức | Lỗi trong bản đầu | Đã sửa |
| --- | --- | --- |
| Chặn | Mất toàn bộ `rest_parameter_events`, vì WordPress nạp request REST bằng `wp_unslash()` | Không nhớ bản chép của `WP_REST_Server`; thêm test REST |
| Quan trọng | Mảng của plugin nằm trong kết quả `array_merge`/`array_map` bị ghi là input | Chỉ tìm mảng con trong mảng request và bản chép của `stripslashes_deep` |
| Quan trọng | Launcher xóa trace mà Task 3 cần | Giữ trace và chép ra ngay sau run |
| Quan trọng | Giữ mảng chứa object làm destructor chạy muộn | Không nhớ kết quả có object |
| Quan trọng | Mảng rỗng viết sẵn có thể khớp nhầm | Không tìm mảng con với mảng không đếm tham chiếu |
| Nhỏ | Giới hạn 64 và đường dẫn của `foreach` không có test giữ | Thêm test và bản hỏng |
| Nhỏ | Vài giới hạn chưa ghi; phép đo tốc độ không thấy chi phí tìm mảng | Ghi vào spec; thêm một phép đo |

Reviewer đề xuất sửa lỗi REST bằng cách giữ dấu `REST` cũ. Cách đó vẫn để lại event thừa, ví dụ `POST id` khi `id` nằm trong query, nên dùng quy tắc `WP_REST_Server`.

Sau khi sửa, bản dựng thử đạt cả 8 test trong kế hoạch và 23 test có sẵn trong `test_cmplog_extension`. Bản dựng thử nằm ngoài repo và không dùng làm code chính thức.

## Quyết định khi thực hiện

Bốn quy tắc này thay cho phần tương ứng ở Task 2:

- Các bản chép được nhớ chiếm tối đa 8 MiB mỗi request, tính cả chuỗi và bộ nhớ của mảng.
- `hookphuzz_assign_dim_handler` cũng được sửa, để `$d['id'] = $_GET['id']` trên bản chép vẫn ghi `GET id` như 0.10.0.
- Không nhớ kết quả có object, resource hoặc tham chiếu ở bất kỳ cấp nào, thay vì chỉ object ở cấp ngoài cùng.
- `deep` chỉ đúng khi đầu vào của `stripslashes_deep` là mảng request, bản chép `deep`, hoặc mảng con của chúng.

Các điểm khác so với kế hoạch:

- Class test mới có 25 test thay vì 8. Các test thêm giữ những quy tắc trên và các lỗi ở mục [Sửa sau review](../specs/2026-12-25-zend-copied-request-arrays-design.md#sửa-sau-review) của bản thiết kế.
- Launcher chỉ ghi `evaluation.json` khi bật static primary, còn lệnh ở Task 1 tắt nó. `observed_params` của cả hai run vì vậy được tính từ trace bằng `evaluation.reached_inputs`.
- Task 3 đo thêm một `$_POST` có 200 dòng, mỗi dòng 5 trường.
- Container `hp-ext-test` chạy `sleep 28800` thay vì 7200, để đủ thời gian cho cả ba task.
