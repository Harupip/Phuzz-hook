# Zend Superglobal Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Zend ghi nhận lần đọc `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` khi cả mảng đã được truyền qua tham số, thuộc tính hoặc biến khác.

**Architecture:** Thêm một hàm so địa chỉ `HashTable*` của mảng đang đọc với 4 mảng request đang sống. Hàm được gọi ở ba handler có sẵn (đọc, `isset`/`empty`, `foreach`); địa chỉ trùng được tin hơn dấu cũ. Dấu của một lần gọi hàm được xóa ngay khi hàm `return`. Định dạng trace không đổi, phía Python không sửa.

**Tech Stack:** C (PHP 8.2.10 extension, NTS), PHP fixture, Python `unittest`, Docker.

**Spec:** [2026-12-24-zend-superglobal-identity-design.md](../specs/2026-12-24-zend-superglobal-identity-design.md)

Trạng thái: **đã thực hiện ngày 2026-12-24, chưa commit, chờ người dùng review**. Các điểm làm khác kế hoạch: xem mục "Sửa khi thực hiện" trong [bản thiết kế](../specs/2026-12-24-zend-superglobal-identity-design.md#sửa-khi-thực-hiện). Đã sửa theo review độc lập ngày 2026-12-24 (xem [cuối file](#đã-sửa-theo-review)). Đường dẫn code tính từ `phuzz-main/code/`.

## Global Constraints

- **Không commit, không push** cho tới khi người dùng review xong. Mỗi task kết thúc bằng một checkpoint thay cho commit.
- Chỉ sửa code ở `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` và `php_hookphuzz_opcode.h`. Không sửa Python ngoài test.
- `PHP_HOOKPHUZZ_OPCODE_VERSION`: `"0.9.0"` → `"0.10.0"`. `schema_version` giữ `4`.
- `isset`/`empty` trên biến thường (`IS_CV`) **chỉ so địa chỉ**, không dùng dấu cũ.
- Ở mọi handler, **địa chỉ trùng được ưu tiên hơn dấu cũ**. Ngoại lệ duy nhất: dấu cũ có depth 0 và mảng đang sống của chính nguồn đó cũng là mảng này thì giữ nguồn của dấu. Nhờ vậy đọc thẳng `$_REQUEST['x']` vẫn là `REQUEST`.
- Địa chỉ không trùng thì dùng dấu cũ như hiện tại (trừ `isset`/`empty` trên `IS_CV`).
- `hookphuzz_return_handler` xóa dấu của frame sau khi đã chuyển dấu của giá trị trả về.
- Thứ tự so: `_GET`, `_POST`, `_COOKIE`, `_REQUEST`. Mảng rỗng: không khớp.
- Trang chủ WordPress chậm thêm quá 5% so với bản cũ: dừng và hỏi người dùng.
- Mọi lệnh có timeout; run dài chạy nền.
- Không phân tích finding của các run.

## Review Focus

Sáu trường hợp dễ gặp mà spec chỉ nói lướt; mỗi trường hợp có test ở Task 2.

- Helper kiểm field **chưa được gửi** (`isset($d['p_unsent'])`): phải ghi nhận, vì đây là cách tool phát hiện param mới.
- Plugin ghi thêm vào `$_POST` rồi mới truyền đi (Pretty Links làm vậy): vẫn phải nhận ra.
- Helper nhận tham số theo tham chiếu (`array &$d`): vẫn phải nhận ra, không crash.
- Helper đã được gọi một lần trước khi callback chạy: lần đọc vẫn thuộc đúng callback.
- OPcache dùng lại ô nhớ cũ: `isset` trên mảng không liên quan không được ghi nhầm.
- Hai helper gọi liên tiếp dùng lại cùng vùng nhớ frame: helper sau không được thừa kế dấu của helper trước.

## File Structure

| File | Việc |
| --- | --- |
| `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` | Hàm so địa chỉ, ba chỗ gọi, xóa dấu khi `return` |
| `fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h` | Version |
| `fuzzer/tests/fixtures/hookphuzz-superglobal-identity-fixture.php` | Tạo mới: các kiểu truyền mảng |
| `fuzzer/tests/test_cmplog_extension.py` | Thêm class `SuperglobalIdentityRuntimeTests` |
| `docs/guides/online-linked-flow.md`, `../../docs/reports/2026-12-23-static-first-demo.md` | Cập nhật mô tả |

## Chuẩn bị chung

Container build tạm, dùng ở Task 2 và 3. Biến và hàm dưới đây mất khi mở shell mới, nên lưu thành `$S/env.sh` và `source` lại ở mỗi lệnh; `docker run` chỉ chạy một lần. `$S` là thư mục scratchpad của phiên. Trong Git Bash phải đặt hai biến đầu; nếu không, `/tmp/x.so` bị đổi thành đường dẫn Windows, extension không nạp và test báo thiếu artifact.

```bash
export MSYS_NO_PATHCONV=1 MSYS2_ENV_CONV_EXCL='*'
docker run -d --name hp-ext-test --network none -v "$(cygpath -m "$PWD")/fuzzer/zend_discovery/extension:/src:ro" php:8.2.10-apache sleep 7200
docker exec hp-ext-test mkdir -p /shared/opcode-events

# build <tên>: tạo /tmp/<tên>.so từ source hiện tại, khoảng 4 giây
build() { timeout 100 docker exec hp-ext-test sh -c "rm -rf /tmp/b && mkdir /tmp/b && cp /src/* /tmp/b && cd /tmp/b && phpize >/dev/null && ./configure --enable-hookphuzz_opcode >/dev/null && make -j4 2>&1 | grep -iE 'warning|error'; cp modules/hookphuzz_opcode.so /tmp/$1.so"; }
```

Mốc đã đo ngày 2026-12-24 trên bản cũ: 17 test trong `test_cmplog_extension` đạt; 122 test trong `test_zend_discovery` đạt, 1 bị bỏ qua vì không có image `hookphuzz-zend`.

---

### Task 1: Chạy bản cũ làm mốc trên plugin thật

Phải chạy trước khi sửa C, vì launcher build lại image `web` từ source ở mỗi run.

**Repo đang có thay đổi chưa commit của việc khác** (`online_linked/`, `config_comparison/`, launcher). Nếu các file đó đổi giữa run cũ và run mới thì so sánh không còn sạch.

**Files:** không sửa file nào.

**Interfaces:**
- Produces: hai run ID "cũ", ghi vào ledger; Task 4 dùng lại. Số liệu so sánh là `candidates[].observed_params` trong `evaluation.json`.

- [ ] **Step 0: Chụp trạng thái source**

Hỏi người dùng việc kia đã xong chưa, rồi lưu hash của mọi file không thuộc kế hoạch này. Task 4 so lại bằng cùng lệnh.

```bash
git ls-files -co --exclude-standard -- fuzzer scripts web/instrumentation web/Dockerfile.zend phuzz.ps1 phuzz.env | grep -v -e zend_discovery/extension -e tests/ | sort | xargs -d '\n' sha256sum > "$S/source-before.txt"
```

- [ ] **Step 1: Chạy Email Subscribers, ba hook đọc input qua helper**

Ba hook này được chọn vì đọc `ig_es_get_request_data()` và không gửi mail.

> Cả bốn run trong kế hoạch dùng `ONLINE_STATIC_PRIMARY=1` theo `phuzz.env`, nên **xóa DB WordPress của môi trường test**.

```powershell
$env:HOOKPHUZZ_ONLY_HOOK = "wp_ajax_get_template_content,wp_ajax_ig_es_preview_email_report,wp_ajax_ig_es_get_template_preview"
.\phuzz.ps1 -PluginSlug email-subscribers -NoFollowLogs
```

- [ ] **Step 2: Bỏ biến lọc rồi chạy Cookie Notice đủ hook**

```powershell
Remove-Item Env:HOOKPHUZZ_ONLY_HOOK
.\phuzz.ps1 -PluginSlug cookie-notice -NoFollowLogs
```

- [ ] **Step 3: Kiểm tra mốc dùng được**

Expected: cả hai run có `evaluation.json` với ít nhất một candidate đã chạy. Nếu không hook nào của Email Subscribers chạy được, dừng và báo người dùng để chọn plugin khác.

- [ ] **Step 4: Checkpoint** — ghi hai run ID, commit, danh sách hook đã chạy (`candidates[].executed`) và `observed_params` của từng hook.

---

### Task 2: So địa chỉ mảng trong extension

**Files:**
- Create: `fuzzer/tests/fixtures/hookphuzz-superglobal-identity-fixture.php`
- Modify: `fuzzer/zend_discovery/extension/hookphuzz_opcode.c` (ba handler ở khoảng dòng 1563, 1627, 1687, và `hookphuzz_return_handler` ở 1706)
- Modify: `fuzzer/zend_discovery/extension/php_hookphuzz_opcode.h:7`
- Test: `fuzzer/tests/test_cmplog_extension.py`

**Interfaces:**
- Consumes: `build`, container `hp-ext-test`.
- Produces: `static zend_bool hookphuzz_superglobal_identity(zval *container, const hookphuzz_provenance *mark, hookphuzz_source *source)`; `/tmp/old.so` và `/tmp/new.so` trong `hp-ext-test`.

- [ ] **Step 1: Build bản cũ** — chạy `build old` trước khi sửa C. Expected: không có dòng warning hay error.

- [ ] **Step 2: Tạo fixture**

Harness có sẵn chỉ truyền dữ liệu qua `$_GET`, nên fixture tự tách ra từng mảng. `hp_local` và `hp_other` được gọi một lần ở ngoài callback vì PHP quyết định có theo dõi một hàm hay không ngay ở lần gọi đầu.

```php
<?php

$hpInput = $_GET;
$_GET = $hpInput['get'] ?? [];
$_POST = $hpInput['post'] ?? [];
$_COOKIE = $hpInput['cookie'] ?? [];
$_REQUEST = array_merge($_GET, $_POST); // as wp_magic_quotes() does

function hp_read($d, $key) { return $d[$key]; }
function hp_coalesce($d, $key) { return $d[$key] ?? null; }
function hp_isset($d, $key) { return isset($d[$key]); }
function hp_empty($d) { return empty($d['p_empty']); }
function hp_compare($d) { return $d['p_compare'] === 'pay'; }
function hp_rows($d) { foreach ($d as $row) { if (is_array($row)) { $x = $row['leaf']; } } }
function hp_ref(array &$d) { return $d['p_ref']; }
function hp_local($d, $key) { $value = $d[$key]; return $value; }
function hp_other($a, $b, $plain) { return $plain['no_leaked_frame'] ?? null; }

class HpHolder
{
    private $data;
    public function run()
    {
        $this->data = $_POST;
        return [$this->data['p_prop'], isset($this->data['p_prop_isset'])];
    }
    public function coalesceThenIsset() { $this->data = $_POST; $a = $this->data['p_same'] ?? ''; return isset($this->data['p_same_isset']); }
    public function getThenIsset() { $this->data = $_POST; $a = $_GET['g_direct']; return isset($this->data['p_after_get']); }
}

function hp_positive()
{
    hp_read($_POST, 'p_read');
    hp_coalesce($_POST, 'p_coalesce');
    hp_isset($_POST, 'p_unsent');
    hp_empty($_POST);
    hp_compare($_POST);
    hp_rows($_POST);
    hp_read($_GET, 'g_read');
    hp_read($_COOKIE, 'c_read');
    $holder = new HpHolder();
    $holder->run();
    $holder->coalesceThenIsset();
    $holder->getThenIsset();
    $alias = $_POST;
    $a = isset($alias['p_alias_isset']);
    $_POST['p_added'] = '1';
    hp_read($_POST, 'p_after_write');
    hp_ref($_POST);
}

function hp_negative()
{
    $plain = json_decode('{"no_plain":"1"}', true);
    hp_read($plain, 'no_plain');
    hp_isset($plain, 'no_plain');
    $copy = $_POST;
    $copy['no_extra'] = '1';
    hp_coalesce($copy, 'no_modified_copy');
    hp_coalesce([], 'no_empty_literal');
    hp_isset($_GET, 'no_empty_get');
    hp_local($_POST, 'real');
    hp_other(0, 0, $plain); // same frame address and slot as $value above
    $real = $_POST['real'];
    $decoded = json_decode('{"q":"1"}', true);
    $a = isset($decoded['no_stale_isset']);
}

function hp_request()
{
    hp_read($_REQUEST, 'r_helper');
    $a = $_REQUEST['r_direct'];
}

function hookphuzz_identity_fixture($case) { $case(); }

// First calls outside the callback: PHP decides here whether a function is observed.
hp_local(['warm' => 1], 'warm');
hp_other(0, 0, ['warm' => 1]);
hookphuzz_identity_fixture($hpInput['case']);
echo '[]';
```

- [ ] **Step 3: Viết test (fail trước)**

Thêm hằng `SUPERGLOBAL_IDENTITY_FIXTURE` cạnh `FUNCTION_GUARD_FIXTURE`. Class mới có cùng `skipUnless` như `FunctionGuardRuntimeTests` và dùng lại `run_fixture = BoolNotRuntimeTests.run_fixture`. Mỗi test chạy cả khi tắt và bật OPcache bằng `subTest`.

```python
IDENTITY_CALLBACK = "hookphuzz_identity_fixture"
POSITIVE_INPUT = {
    "case": "hp_positive", "get": {"g_read": "1", "g_direct": "1"}, "cookie": {"c_read": "1"},
    "post": {"p_read": "1", "p_coalesce": "1", "p_empty": "1", "p_compare": "x", "rows": {"leaf": "1"},
             "p_prop": "1", "p_prop_isset": "1", "p_same": "1", "p_same_isset": "1", "p_after_get": "1",
             "p_alias_isset": "1", "p_after_write": "1", "p_ref": "1"},
}

def reads(self, artifact):
    # Set of (source, dotted path, operation) attributed to the target callback.
    return {(e["source"], ".".join(map(str, e["path"])), e["operation"]) for e in artifact["events"]
            if e["callback_context"]["root_callback"] == IDENTITY_CALLBACK}

def test_whole_array_is_followed_through_arguments_properties_and_aliases(self):
    # A plugin that reads input through a helper must expose the same parameters as a direct read.
    self.assertEqual(self.reads(artifact), {
        ("POST", "p_read", "read"), ("POST", "p_coalesce", "null_coalesce"),
        ("POST", "p_unsent", "isset"), ("POST", "p_empty", "empty"),
        ("POST", "p_compare", "read"), ("POST", "rows.leaf", "read"),
        ("GET", "g_read", "read"), ("GET", "g_direct", "read"), ("COOKIE", "c_read", "read"),
        ("POST", "p_prop", "read"), ("POST", "p_prop_isset", "isset"),
        ("POST", "p_same", "null_coalesce"), ("POST", "p_same_isset", "isset"), ("POST", "p_after_get", "isset"),
        ("POST", "p_alias_isset", "isset"), ("POST", "p_after_write", "read"), ("POST", "p_ref", "read"),
    })

def test_comparison_inside_helper_is_recorded(self):
    # Branch hints need the value the helper compares against. Uses POSITIVE_INPUT.
    self.assertIn(("POST", ["p_compare"], "pay"),
                  [(e["source"], e["path"], e["comparison_value"]) for e in artifact.get("comparison_events", [])])

def test_unrelated_arrays_are_not_reported_as_input(self):
    # input {"case": "hp_negative", "post": {"real": "1"}}: a false parameter costs probes and versions.
    self.assertEqual(self.reads(artifact), {("POST", "real", "read")})

def test_request_sharing_the_post_array_is_reported_as_post(self):
    # input {"case": "hp_request", "post": {"r_helper": "1", "r_direct": "1"}}: $_GET is empty.
    self.assertEqual(self.reads(artifact), {("POST", "r_helper", "read"), ("REQUEST", "r_direct", "read")})

def test_request_with_its_own_array_is_reported_as_request(self):
    # same post, plus "get": {"action": "a"}
    self.assertEqual(self.reads(artifact), {("REQUEST", "r_helper", "read"), ("REQUEST", "r_direct", "read")})
```

- [ ] **Step 4: Chạy trên bản cũ để thấy fail**

```bash
cd fuzzer
HOOKPHUZZ_OPCODE_TEST_CONTAINER=hp-ext-test HOOKPHUZZ_OPCODE_TEST_EXTENSION=/tmp/old.so timeout 60 python -B -m unittest tests.test_cmplog_extension.SuperglobalIdentityRuntimeTests
```

Expected: 4 test FAIL. `test_unrelated_arrays_are_not_reported_as_input` PASS, vì đây là test giữ cho bản mới không ghi nhầm. Một bản fixture trước đó đã chạy trên bản cũ: nó chỉ thấy các lần đọc thẳng, cộng `p_prop` khi bật OPcache.

- [ ] **Step 5: Viết `hookphuzz_superglobal_identity`** trong `hookphuzz_opcode.c`, đặt trước `hookphuzz_fe_reset_r_handler`

`mark` là dấu cũ, có thể `NULL`. Bỏ tham chiếu ở `container`; không phải mảng hoặc mảng rỗng thì trả 0. Tra từng tên trong `&EG(symbol_table)` như `hookphuzz_value_match` đang làm (`zend_hash_str_find_ind`, rồi `ZVAL_DEREF`), so `Z_ARRVAL_P`. Nếu `mark` có depth 0 và nguồn của nó nằm trong các mảng trùng thì trả nguồn đó; nếu không thì trả nguồn trùng đầu tiên theo thứ tự ở Global Constraints. Không lưu con trỏ nào giữa các lần gọi.

- [ ] **Step 6: Gọi hàm ở ba handler và xóa dấu khi `return`**

Tìm dấu cũ như hiện tại, rồi luôn gọi hàm so địa chỉ. Khi khớp, bỏ dấu cũ, dựng `hookphuzz_provenance` cục bộ với `source` tìm được, `depth = 0`, `path = NULL`, rồi đi tiếp đúng nhánh ghi event đang có.

| Handler | Lưu ý |
| --- | --- |
| `hookphuzz_fetch_dim_handler` | Đặt sau nhánh `element_provenance`, trước khi xóa dấu của kết quả |
| `hookphuzz_isempty_dim_obj_handler` | Nhận thêm `IS_CV`; với `IS_CV` truyền `mark = NULL` và không dùng dấu cũ khi không khớp |
| `hookphuzz_fe_reset_r_handler` | Khớp thì đặt dấu depth 0 cho `opline->result.var` |
| `hookphuzz_return_handler` | Khi `artifact_enabled`, gọi `hookphuzz_remove_frame_provenance(execute_data)` sau `hookphuzz_propagate_return_provenance` |

Đổi version thành `"0.10.0"`.

- [ ] **Step 7: Build bản mới và chạy test**

Chạy `build new`, rồi lệnh ở Step 4 với `/tmp/new.so`. Expected: không warning, 5 test PASS.

- [ ] **Step 8: Chứng minh từng quy tắc có test giữ**

Làm từng bản sửa hỏng, `build mutant`, chạy cả class, rồi khôi phục:

| Bản hỏng | Test phải FAIL |
| --- | --- |
| `isset`/`empty` trên `IS_CV` dùng lại dấu cũ | `test_unrelated_arrays…`: thừa `no_stale_isset` khi bật OPcache |
| Dấu cũ được ưu tiên hơn địa chỉ | `test_whole_array…`: `p_same.p_same_isset` thay cho `p_same_isset` khi bật OPcache |
| Không xóa dấu khi `return` | `test_unrelated_arrays…`: thừa `real.no_leaked_frame` |

Hai bản hỏng cuối đã được dựng thử ngày 2026-12-24 và fail đúng như trên. Bản nào không fail thì sửa fixture trước khi đi tiếp. Cuối cùng `build new` lại, cả class PASS.

- [ ] **Step 9: Chạy lại toàn bộ test liên quan với bản mới**

Chạy song song ba class cũ của `test_cmplog_extension` (biến môi trường như Step 4, `/tmp/new.so`) và `tests.test_zend_discovery`. Expected: 17 test cũ PASS; 122 test PASS, 1 skipped như mốc.

- [ ] **Step 10: Checkpoint** — báo diff, kết quả test, test bị bỏ qua. Không commit.

---

### Task 3: So bản cũ và bản mới: không mất event, tốc độ

**Files:** script đặt trong scratchpad, không đưa vào repo.

**Interfaces:**
- Consumes: `/tmp/old.so`, `/tmp/new.so`.
- Produces: bảng số đo cho Task 4.

- [ ] **Step 1: So event trên fixture có sẵn**

Chạy `hookphuzz-cmplog-fixture.php`, `hookphuzz-null-check-fixture.php`, `hookphuzz-function-guard-fixture.php`, `hookphuzz-function-guard-namespaced-fixture.php` và `hookphuzz-direct-argument-fixture.php` bằng cả hai bản, tắt và bật OPcache, cùng input với test hiện có. So multiset `(source, path, operation, file, line, root_callback)` của `events` và `(opcode, source, path, comparison_value, line)` của `comparison_events`.

Expected: event nào của bản cũ mất đi thì phải chứng minh từng cái là **ghi sai** (ví dụ `POST p_same.p_same_isset`); mất một event đúng là không đạt. Event thêm cũng phải giải thích từng cái.

- [ ] **Step 2: Đo vòng lặp, xen kẽ hai bản, 5 lần mỗi ô, lấy trung vị**

300.000 lượt, có `HTTP_X_FUZZER_COVID`, `php -n`: (a) đọc `$plain['k']` trên mảng không liên quan, là trường hợp phải so đủ 4 địa chỉ; (b) `isset($plain['k'])`; (c) `$_POST['k']`. Báo số ms và % chênh. Mục này không có ngưỡng dừng.

- [ ] **Step 3: Đo trang chủ WordPress**

Dùng `web` và `db` còn lại sau Task 1 (`docker compose start db web` nếu đã tắt; không dùng `up`, vì thiếu file override của launcher thì `web` có thể bị tạo lại cho plugin mặc định). Chép hai file `.so` vào `/tmp` của container `web`. Trong `/var/www/html`, chạy xen kẽ 11 lần mỗi bản và lấy trung vị:

```bash
HTTP_X_FUZZER_COVID=bench-new-$i HTTP_HOST=localhost REQUEST_METHOD=GET REQUEST_URI=/ php -n -d extension=mysqli -d extension=/tmp/new.so index.php >/dev/null
```

Bản cũ dùng `bench-old-$i` và `/tmp/old.so`; trùng ID thì file trace không ghi được và hai bên làm việc khác nhau. Trước khi đo, kiểm tra lệnh in ra HTML của trang chủ, không phải trang cài đặt hay lỗi DB. Expected: bản mới chậm hơn bản cũ không quá 5%. Vượt thì **dừng và hỏi người dùng**. Xong thì xóa hai file `.so` và các artifact `bench-*`.

- [ ] **Step 4: Checkpoint** — bảng số đo và danh sách event thêm.

---

### Task 4: Kiểm chứng trên plugin thật và cập nhật tài liệu

**Files:**
- Modify: `docs/guides/online-linked-flow.md`
- Modify: `../../docs/reports/2026-12-23-static-first-demo.md` (bảng "Chỗ bị sót")

**Interfaces:**
- Consumes: hai run ID cũ của Task 1.

- [ ] **Step 1: Kiểm source rồi chạy lại hai lệnh của Task 1**, không đổi tùy chọn nào. Trước đó chạy lại lệnh hash ở Task 1 Step 0; nếu khác `source-before.txt` thì dừng và báo người dùng, vì mốc cũ có thể phải chạy lại. Launcher tự build lại image `web`.

- [ ] **Step 2: Xác nhận run dùng đúng bản mới**

```bash
timeout 20 docker compose exec -T web php -r 'echo phpversion("hookphuzz_opcode");'
```

Expected: `0.10.0`.

- [ ] **Step 3: So `observed_params` từng hook, cũ và mới**

Chỉ so hook đã chạy ở cả hai bên: hai run Cookie Notice cùng commit trước đây chạy 6 và 4 hook. `observed_params` chỉ giữ tên gốc, nên phải xem thêm path đầy đủ trong trace để phát hiện path sai.

- Cookie Notice: mọi param cũ còn trong bản mới. Thiếu param nào thì mở trace của hook đó để phân biệt do extension hay do fuzzer chưa tới nhánh (`stop_reason`, ngân sách); rồi chạy lại hook đó một lần bằng `HOOKPHUZZ_ONLY_HOOK` trước khi kết luận là mất.
- Email Subscribers: kỳ vọng có thêm `template_id`, `campaign_id`, `campaign_type` hoặc `data`. Không thêm param nào thì báo là **chưa đạt**.
- Với mỗi param mới, đối chiếu một event trong trace với đúng file và dòng trong source plugin, để chắc không phải ghi nhầm.
- Ghi thêm số version, số probe và thời gian của hai bên.

- [ ] **Step 4: Cập nhật tài liệu**

`online-linked-flow.md`: một đoạn ngắn nói Zend nhận ra cả mảng request qua tham số, thuộc tính và biến; nêu bốn giới hạn: mảng con, `wp_unslash()`, `$_REQUEST` trùng `$_POST`, và `??` chưa thành param. Hai file này đang có thay đổi chưa commit của việc khác, nên chỉ thêm đúng đoạn cần, không ghi đè. Bảng "Chỗ bị sót" trong doc demo: ghi rõ dòng nào đã bắt được từ 0.10.0, giữ nguyên hai dòng `helper` tự đọc và `wp_unslash`.

- [ ] **Step 5: Dọn dẹp** — `docker rm -f hp-ext-test`. Không xóa run hay volume nào khác.

- [ ] **Step 6: Checkpoint cuối** — bảng trước/sau, test đã chạy và bị bỏ qua, phần chưa đạt. Chờ người dùng review rồi mới commit.

`plugin-test-checklist.md` không cần sửa: kế hoạch này không tạo hay sửa config plugin nào.

## Đã sửa theo review

Một agent độc lập review bản 1 ngày 2026-12-24 và kết luận chưa sẵn sàng. Hai lỗi nặng đã được dựng lại riêng để xác nhận.

| Góp ý | Xử lý |
| --- | --- |
| Ưu tiên dấu cũ làm sai tên param khi đọc qua thuộc tính | Đúng. Đổi thành ưu tiên địa chỉ trùng |
| Helper gọi lần đầu trước callback để lại dấu cho hàm sau | Đúng. Xóa dấu khi `return` |
| `$_POST['x'] ?? ''` có trong trace nhưng không thành param | Đúng, và đọc thẳng cũng vậy. Ghi thành giới hạn, ngoài phạm vi |
| "Không mất event nào" mâu thuẫn với việc bỏ event sai | Đúng. Cho phép mất event đã chứng minh là sai |
| Một run mỗi bên là so sánh yếu | Đúng. Chỉ so hook chung, chạy lại trước khi kết luận mất param |
| ID đo trùng nhau, `compose up`, biến mất khi đổi shell | Đúng. Đã sửa |

Bản thử có đủ hai cách sửa đạt mọi ca của fixture khi tắt và bật OPcache, và 17 test cũ vẫn đạt. Chưa đo trang chủ WordPress. Bản thử không nằm trong repo.
