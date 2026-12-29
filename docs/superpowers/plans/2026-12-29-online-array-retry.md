# Online Array Retry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fuzzer tự gửi thử một request dạng mảng (`rows[0][0]=1`) cho mỗi param plugin đọc, để tìm ra key con như `rows[0][product_id]`.

**Architecture:** Thêm bước thử `ARRAY_RETRY` vào cuối chuỗi bước thử có sẵn trong `discover_replay_guards` (`FUNCTION_GUARD` → `NUMERIC_RETRY` → `STATIC_BRANCH` → `ARRAY_RETRY`). Bước mới chọn param bằng đúng hàm của `NUMERIC_RETRY`, chỉ khác là đổi cả **tên** field. Probe vẫn chỉ được nhận khi Zend thấy param mới, và key con mới vẫn được probe riêng rồi vào config. Ba chỗ có sẵn phải sửa thêm để nhận đúng kết quả dạng mảng: chỗ kiểm config trước khi giao cho worker, chỗ dừng vòng probe khi có deadline, và chỗ đọc param của probe.

**Tech Stack:** Python 3.12, `unittest`, extension `hookphuzz_opcode` 0.14.0 (không sửa), Docker, PowerShell wrapper.

**Spec:** không có file riêng; yêu cầu nằm ở mục [Yêu cầu](#yêu-cầu).

Trạng thái: **đã thực hiện (2026-12-29)**. Kết quả và chỗ làm khác plan: [Kết quả thực hiện](#kết-quả-thực-hiện). Đường dẫn tính từ `phuzz-main/code/fuzzer/`.

## Yêu cầu

Plugin duyệt mảng nhưng fuzzer gửi chuỗi, nên code bên trong không chạy và key con không lộ ra. Đã chạy trên extension 0.14.0, với hàm PHP nhỏ cho từng dạng:

| Code plugin | Gửi `rows=fuzz` | Gửi `rows[0][0]=1` |
| --- | --- | --- |
| `foreach ($_POST['rows'] as $i) isset($i['x'])` | `rows` | `rows[0][x]` |
| `if (is_array($_POST['rows'])) isset($_POST['rows']['x'])` (qua biến) | `rows` | `rows[x]` |
| `$r = wp_unslash($_POST['rows']); isset($r['x'])` | `rows` | `rows[x]` |
| `helper($_POST['rows'])`, bên trong `isset($d['x'])` | `rows` | `rows[x]` |

Một request đủ cho cả bốn dạng. Dùng `[0][0]` chứ không phải `[0]`, vì `$item['x']` trên chuỗi làm PHP 8 báo lỗi.

Kết quả mong đợi:

1. Config cuối có key con thật, **không** có key giả `[0][0]`. Code duyệt mảng theo khóa (`$a[$k]`) thì `rows` được thay bằng phần tử `rows[0]`; đó là phần tử dùng được, không phải key giả.
2. Plugin lỗi khi nhận mảng (`trim()` trên mảng, trả về 500) hoặc không lộ param mới: config giữ nguyên, không thêm version.
3. Param đã thử dạng mảng mà không lộ gì mới thì không thử lại trong hook đó. Probe hỏng vì lý do khác (ví dụ callback không chạy tới) được thử lại ở version sau.
4. Hai param mảng trong cùng hook phải nằm chung một config, kể cả khi có deadline, và worker chỉ khởi động một lần.

### Bản nháp đã chạy

Đã dựng bản nháp ngoài repo và chạy bằng campaign giả của `tests/test_online_linked_coordinator.py`:

| Dạng | Kết quả |
| --- | --- |
| `foreach`, hai key | `rows[0][pid]`, `rows[0][vid]` vào config, `rows` bị thay, không có `[0][0]` |
| `is_array` rồi `isset` key con | `rows[x]` vào config |
| `trim()` lỗi 500 khi nhận mảng | Probe bị loại, config giữ `rows` |
| Param không phải mảng | Probe bị loại, không thêm version |
| Hai param đều là mảng | Tìm được key con của cả hai |

Bản nháp thứ hai, có các sửa đổi sau review, chạy thêm các dạng dưới đây với deadline như run thật:

| Dạng | Bản nháp đầu | Bản nháp sau review |
| --- | --- | --- |
| `$rows[$i]['pid']` (đọc phần tử theo khóa) | Worker không chạy, hook **mất cả config đang có** | `rows[0][pid]` |
| Duyệt mảng lồng theo khóa (`$a[$k][$j]`) | Worker không chạy; với bằng chứng `v0_gate` thì config lấy key giả `rows[0][0]` | `rows[0]` |
| Hai param mảng | Key con chia ra hai config, worker khởi động 4 lần | Một config đủ key, 1 lần |

Những điều hai bản nháp làm lộ ra, plan đã tính tới:

- `probe_context_key()` không phân biệt `rows=1` với `rows[0][0]=1`. Không sửa thì probe mảng bị bỏ qua với lý do `PROBE_ALREADY_ATTEMPTED`.
- `numeric_retry_fields()` sẽ ghi nhầm `rows=1` là giá trị cần giữ trong config.
- `field_covers()` chỉ nhận key gốc (`rows`), không nhận key giữa (`rows[0]`). Khi plugin đọc cả `rows[0]` lẫn `rows[0][pid]`, worker bị chặn với lý do `VERIFIED_FIELD_NOT_IN_CONFIG`.
- Khi có deadline, vòng probe dừng ngay sau probe đầu tiên được nhận. Probe mảng chỉ mở đường chứ chưa cho key nào, nên không được dừng ở đó.

Có deadline thì mỗi key con mới tốn một version (hai key → `v3`). Hook có nhiều key con có thể chạm `ONLINE_MAX_VERSIONS`.

### Ngoài phạm vi

- **REST và admin-post:** `discover_replay_guards` chỉ chạy cho AJAX.
- **Param thường nằm sau `is_array()`/`foreach`** (`if (is_array($_POST['rows'])) { $_POST['mode'] }`): vẫn sót, vì request tiếp theo gửi lại `rows` dạng chuỗi. Quét ZIP plugin trong repo ra 4 chỗ như vậy, thuộc 2 plugin (`booking`, `cimy-user-extra-fields`).
- **Param đã có dấu ngoặc** (`a[b]`): không thử thêm `a[b][0][0]`, để số request không tăng theo từng key con.
- **Param chỉ bị `isset`/`empty`, không đọc giá trị**, param JSON (`json_decode`), và code đòi key có giá trị cụ thể (`$_POST['rows']['type'] === 'abc'`).
- **Hook không sinh version con:** các bước thử chỉ chạy trên version con, nên khi static primary đã có sẵn mọi param từ v0 thì bước này không chạy. `NUMERIC_RETRY` hiện cũng vậy.
- **Danh sách phẳng** (`foreach ($_POST['ids'] as $id)` dùng thẳng `$id`): Zend không ghi nhận phần tử nào, nên probe bị loại và `ids=fuzz` giữ nguyên.
- **Dạng chuỗi của param đã nhận dạng mảng:** từ version đó trở đi chỉ fuzz dạng mảng. Code kiểu `is_array($x) ? $x : explode(',', $x)` không còn được fuzz nhánh chuỗi.

## Global Constraints

- **Không commit, không push** cho tới khi người dùng review xong. Mỗi task kết thúc bằng checkpoint thay cho commit.
- Không sửa extension C, `schema_version` hay code trong `seed_generation/` và `hook_energy/`.
- Tên stage trong event: `ARRAY_RETRY`. Tên field thử: `<name>[0][0]`, giá trị `"1"`. Probe mảng bị loại vẫn dùng lý do có sẵn `NUMERIC_PROBE_NO_NEW_PARAMETER`; phân biệt bằng `probe_name` trong `candidate`.
- Khóa mới trong probe: `probe_name` (chuỗi). Probe không có khóa này phải chạy y như trước, trừ `field_covers()` là hàm dùng chung.
- Bước mới chỉ thử field mà replay gửi dạng chuỗi, đọc giá trị, và chưa bước thử nào chứng minh giá trị của nó.
- Param bảo mật (`nonce`, `password`, `passwd`, `secret`, `token`, `auth`) và field `fixed` không bao giờ bị thử; `numeric_retry_candidates` đã lọc sẵn.
- Run thật luôn kèm `-OnlineStaticPrimary 0`: `phuzz.env` đang bật static primary, chế độ đó **xóa database WordPress mà không sao lưu**.
- Mọi lệnh có timeout; bộ test coordinator chạy chia phần song song.
- Không phân tích finding của các run. Giữ nguyên kiểu xuống dòng của từng file.

## Review Focus

Mỗi dòng có test ở Task 1.

- `rows=1` vừa bị loại thì `rows[0][0]=1` vẫn phải được gửi, không bị coi là trùng.
- Request thử không được chứa cả `rows` lẫn `rows[0][0]`: PHP lấy field đứng sau.
- Plugin trả 500 khi nhận mảng: version đang chạy và config không đổi.
- Plugin đọc phần tử theo khóa (`$rows[$i]['pid']`): hook không được mất config đang có.
- Plugin duyệt mảng lồng theo khóa: config không được chứa `rows[0][0]`.
- Hai param mảng khi có deadline: chung một config, worker khởi động một lần.
- Param đã bị loại ở dạng mảng: vòng sau không thử lại.

## File Structure

| File | Việc |
| --- | --- |
| `online_linked/coordination/gate_runner.py` | Thêm stage và `array_retry_probes()` |
| `online_linked/coordination/probe_config.py` | `apply_probe_value()` đổi tên field; `numeric_retry_fields()` bỏ qua probe mảng |
| `online_linked/coordination/request_matching.py` | `probe_context_key()` tính cả `probe_name` |
| `online_linked/coordination/priority_descriptor.py` | `field_covers()` nhận mọi key cha, không chỉ key gốc |
| `online_linked/coordination/probe_runner.py` | Bỏ key giả khỏi kết quả probe; không dừng vòng sau probe mảng |
| `tests/test_online_linked_coordinator.py` | Campaign giả hiểu mảng; test mới |
| `tests/test_online_linked_probe_config.py`, `tests/test_online_linked_priority_descriptor.py` | Test đổi tên field; test key cha nhiều tầng |
| `tests/fixtures/hookphuzz-online-discovery-fixture/…php`, `tests/test_online_plugin_fixture.py` | Hook thử thật |
| `../docs/guides/online-linked-flow.md` | Mô tả bước mới |

---

### Task 1: Bước thử `ARRAY_RETRY`

**Files:**
- Modify: `online_linked/coordination/gate_runner.py` (`discover_replay_guards`, cạnh `numeric_retry_probes`)
- Modify: `online_linked/coordination/probe_config.py` (`apply_probe_value`, `numeric_retry_fields`)
- Modify: `online_linked/coordination/request_matching.py` (`probe_context_key`)
- Modify: `online_linked/coordination/priority_descriptor.py` (`field_covers`)
- Modify: `online_linked/coordination/probe_runner.py` (`run_pending_probe`, `run_pending_probe_once`)
- Test: `tests/test_online_linked_coordinator.py`, `tests/test_online_linked_probe_config.py`, `tests/test_online_linked_priority_descriptor.py`

**Interfaces:**
- Consumes: `numeric_retry_candidates(known_parameters, observed_parameters, config, evidence)`, `_materialize_ajax_runtime_probes(report, candidates)`.
- Produces: `GateRunner.array_retry_probes(current, evidence, raw_report, replay_result) -> tuple[dict | None, list[dict]]`; mỗi probe có `probe_value == "1"` và `probe_name == "<name>[0][0]"`.

- [x] **Step 1: Cho campaign giả hiểu mảng**

Trong `_guard_chain_campaign`, thêm tham số `array_gates=None`: `{field: (kind, names)}`, chạy sau chuỗi `guards`. `request_params.body_params` của artifact phải là body đã tách ngoặc như PHP (`rows[0][0]=1` → `{"rows": [["1"]]}`; field đứng sau thắng), và `path` trong event Zend phải tách theo ngoặc (`rows[0][pid]` → `["rows", 0, "pid"]`). Chỉ tách ngoặc khi có `array_gates`, để các test cũ không đổi.

| `kind` | Khi `field` là mảng | Khi là chuỗi |
| --- | --- | --- |
| `foreach` | `isset` từng `field[<khóa>][name]` | không đọc gì |
| `map` | `isset` từng `field[name]` | không đọc gì |
| `trim` | trả 500, không đọc `names` | `isset` từng `name` |
| `index` | `read` từng `field[<khóa>]`, rồi `read` `field[<khóa>][name]` | không đọc gì |
| `dyn` | `read` từng `field[<khóa>]` và mọi `field[<khóa>][<khóa con>]` có trong request | không đọc gì |
| `flat` | `read` từng `field[<khóa>]` | không đọc gì |

Ba dạng cuối phải phát `read`, không phát `isset`: Zend ghi `$a[$k]` là đọc giá trị, và chỉ `read` mới tái hiện được lỗi worker bị chặn.

- [x] **Step 2: Viết test coordinator (phải đỏ)**

```python
def test_array_retry_finds_keys_behind_a_foreach(self):
    # foreach ($_POST['rows'] as $item) runs no round on "fuzz": only an array shows the keys of an item.
    with tempfile.TemporaryDirectory() as tmp:
        coordinator, log, sends = self._guard_chain_campaign(
            Path(tmp), guards=("rows",), array_gates={"rows": ("foreach", ("pid", "vid"))},
        )
        probes = [send["body"] for send in sends if "-probe-" in send["run_id"]]
        # The "1" retry of the same field comes first and must not make this one look like a duplicate.
        self.assertEqual(probes[0]["rows"], "1")
        self.assertEqual(probes[1], {"action": "fixture", "rows[0][0]": "1"})
        body, config = self._published_body(coordinator._version(coordinator._active_version))
        self.assertEqual(body, {"action": "fixture", "rows[0][pid]": "fuzz", "rows[0][vid]": "fuzz"})
        self.assertNotIn("numeric_retry_fields", coordinator._version(coordinator._active_version))
        self.assertIn("ARRAY_RETRY", self._discovery_reasons(coordinator, "v1"))

def test_array_retry_finds_keys_behind_is_array(self):
    # is_array($_POST['rows']) is false for "fuzz".
    # array_gates={"rows": ("map", ("x",))} -> published body == {"action": "fixture", "rows[x]": "fuzz"}

def test_array_retry_that_breaks_the_callback_changes_nothing(self):
    # trim($_POST['rows']) is a TypeError on an array: the working text config must survive.
    # array_gates={"rows": ("trim", ("later",))}
    # -> the rows[0][0] probe got status 500 and ended NUMERIC_PROBE_NO_NEW_PARAMETER
    # -> published body == {"action": "fixture", "rows": "fuzz", "later": "fuzz"}, terminal_status is None

def test_array_retry_tries_each_field_once(self):
    # guards=("rows", "list"), version_cap=10,
    # array_gates={"rows": ("foreach", ("pid",)), "list": ("map", ("k",))}
    # -> published body has exactly action, rows[0][pid], list[k]
    # -> "rows[0][0]" and "list[0][0]" each appear in exactly one probe body

ARRAY_SHAPES = {
    "foreach": ({"rows": ("foreach", ("pid", "vid"))}, ["rows[0][pid]", "rows[0][vid]"]),
    "index": ({"rows": ("index", ("pid",))}, ["rows[0][pid]"]),
    "dyn": ({"rows": ("dyn", ())}, ["rows[0]"]),
    "flat": ({"rows": ("flat", ())}, ["rows[0]"]),
    "two": ({"rows": ("foreach", ("pid", "vid")), "list": ("map", ("k",))},
            ["list[k]", "rows[0][pid]", "rows[0][vid]"]),
}

def _array_shape(self, shape, origin=None):
    # Real runs always have a deadline; the published config is what the worker fuzzes.
    gates, names = self.ARRAY_SHAPES[shape]
    with tempfile.TemporaryDirectory() as tmp:
        coordinator, log, sends = self._guard_chain_campaign(
            Path(tmp), guards=(tuple(gates),) if len(gates) > 1 else tuple(gates), array_gates=gates,
            evidence_origin=origin, version_cap=10, deadline=1000.0, send_cost=1.0)
        active = coordinator._version(coordinator._active_version)
        self.assertEqual(self._published_body(active)[0], {"action": "fixture", **{name: "fuzz" for name in names}})
        self.assertEqual(log.count("worker_start"), 1)
        self.assertEqual(coordinator.state["pending_probe_queue"], [])

# One test per shape, each calling _array_shape:
# test_array_retry_with_a_deadline_foreach
# test_array_retry_with_a_deadline_row_read_by_key                    "index"
# test_array_retry_with_a_deadline_never_publishes_the_made_up_key    "dyn", then "dyn" with origin="v0_gate"
# test_array_retry_with_a_deadline_flat_list_read_by_key              "flat"
# test_array_retry_with_a_deadline_two_arrays_share_one_config        "two"
```

Ba test giữa viết đầy đủ theo kiểu của test đầu; các dòng ghi chú là tham số và điều phải kiểm.

- [x] **Step 3: Viết test `probe_config` và `priority_descriptor` (phải đỏ)**

```python
def test_array_probe_replaces_the_text_field(self):
    # PHP keeps the last of rows[0][0]=1 and rows=fuzz, so the text field must be gone.
    config = {"body_params": {"data": [{"name": "rows", "value": "fuzz"}, {"name": "id", "value": "7"}]}}
    probe = {"name": "rows", "source": "POST", "location": "form", "probe_value": "1", "probe_name": "rows[0][0]"}
    apply_probe_value(config, probe)
    self.assertEqual(config["body_params"]["data"],
                     [{"name": "rows[0][0]", "value": "1"}, {"name": "id", "value": "7"}])
    # The array only opens the callback: "rows=1" must not be pinned in the published config.
    self.assertEqual(numeric_retry_fields({}, probe), [])
```

```python
def test_field_covers_a_row_through_its_nested_key(self):
    # A callback that reads $rows[0] and then $rows[0]['pid'] proves both; the config holds only the inner one.
    self.assertTrue(field_covers(("body_params", "a[0][b]"), ("body_params", "a[0]")))
    self.assertFalse(field_covers(("body_params", "a[01][b]"), ("body_params", "a[0]")))
```

- [x] **Step 4: Chạy, xác nhận đỏ đúng lý do**

Run: `timeout 110 python -m unittest -k array_retry -k array_probe -k field_covers_a_row tests.test_online_linked_coordinator tests.test_online_linked_probe_config tests.test_online_linked_priority_descriptor`
Expected: 11 test, đỏ cả 11. Các test campaign đỏ vì không có probe `rows[0][0]` nào được gửi.

- [x] **Step 5: Sửa `probe_config.py`, `request_matching.py`, `priority_descriptor.py`**

- `apply_probe_value`: sau khi đặt giá trị, nếu có `probe["probe_name"]` thì gán nó vào `row["name"]`.
- `numeric_retry_fields`: bỏ qua `probe` khi có `probe_name`.
- `probe_context_key`: thêm `str(probe["probe_name"])` vào cuối danh sách khi có. Probe cũ giữ nguyên khóa, nên state đã lưu vẫn resume được.
- `field_covers`: thay `field[1].split("[", 1)[0] == proven[1]` bằng `field[1].startswith(proven[1] + "[")`.

- [x] **Step 6: Sửa `gate_runner.py`**

- Thêm `"ARRAY_RETRY"` vào cuối `stages` và vào tập stage đọc probe.
- Tách phần chọn param của `numeric_retry_probes` thành `_text_field_candidates(current, evidence, replay_result) -> list[dict]`, giữ nguyên điều kiện, kể cả phần bỏ field đã có trong `numeric_retry_fields`. Nhờ vậy field đã chứng minh là chuỗi (`mode=alpha` mở được guard) không bị thử dạng mảng.
- `array_retry_probes`: lấy danh sách từ `_text_field_candidates(...)`; bỏ tên có `[`; bỏ cặp (source, name) đã có trong `state["probe_attempts"]` với `probe_name` và `reason == "NUMERIC_PROBE_NO_NEW_PARAMETER"`; đưa qua `_materialize_ajax_runtime_probes`; gắn `probe_name = f"{name}[0][0]"` vào từng dòng trả về. Rỗng thì trả `(None, [])`.
- Sửa docstring của `discover_replay_guards` và comment phía trên `stages` cho khớp.

- [x] **Step 7: Sửa `probe_runner.py`, rồi chạy lại Step 4**

- `run_pending_probe_once`: khi `probe` có `probe_name`, bỏ dòng có `name == probe["probe_name"]` khỏi `new_parameters` và `observed_parameters`, trước khi tính `all_probe_parameters`.
- `run_pending_probe`: ở điều kiện `if deadline is not None and (status is None or 200 <= status < 300)`, thêm `not candidate.get("probe_name")`. Kiểm `probe_deadline` ở các chỗ khác giữ nguyên, nên vòng probe vẫn dừng khi hết giờ.

Expected: 11 test OK.

- [x] **Step 8: Cập nhật test cũ đếm số request, rồi chạy cả bộ**

Ba test cũ đếm đúng số request nên phải thêm request mới; không test nào khác được đổi:

| Test | Đổi |
| --- | --- |
| `test_numeric_retry_without_new_read_adds_no_version` | Probe là `form_id=1` rồi `form_id[0][0]=1` |
| `test_round_without_unsent_guard_tries_function_guard_before_numeric_retry` | Thêm `ARRAY_RETRY` vào cuối danh sách lý do; giá trị `mode` là `["alpha", "beta", "1", None]`; thêm một `NUMERIC_PROBE_NO_NEW_PARAMETER` vào danh sách bị loại |
| `test_get_bootstrap_post_probe_baseline_before_new_worker` | `body_key` có hai lần `NUMERIC_PROBE_NO_NEW_PARAMETER` |

Bộ coordinator chạy tuần tự rất lâu: chia ít nhất 12 phần chạy song song, mỗi phần có timeout 500 giây, không chạy việc nặng khác cùng lúc, và kiểm tổng số test đã chạy. Test nào trượt thì chạy riêng lại và ghi cả hai kết quả. Chạy thêm `test_online_linked_gate_replay`, `_probe_config`, `_probe_results`, `_export`, `_pending_candidates`, `_runtime_discovery`, `_static_params`, `_static_primary`, `_priority_handoff`, `_priority_descriptor` và `test_zend_discovery`.

Expected: coordinator 325 test OK (316 cũ, 9 mới), các bộ còn lại OK. Code hiện tại đạt 316/316. Bản nháp sau review đạt 324/325 khi chạy 15 tiến trình cùng lúc. Test trượt là `test_parallel_resume_cleans_node_recorded_before_compose_returns` (`'resume_gate' not found`), không gửi probe mảng; chạy riêng thì đạt 3/3, và cả 45 test chế độ song song đạt khi máy ít tải.

- [x] **Step 9: Checkpoint.** Ghi số test, test cũ nào phải đổi và vì sao. Không commit.

### Task 2: Chạy thật

**Files:**
- Modify: `tests/fixtures/hookphuzz-online-discovery-fixture/hookphuzz-online-discovery-fixture.php`
- Modify: `tests/test_online_plugin_fixture.py`
- Modify: `../docs/guides/online-linked-flow.md`

- [x] **Step 1: Thêm hook vào plugin fixture, test hợp đồng trước (phải đỏ)**

Hook AJAX `hookphuzz_online_discovery_items` (cả `nopriv`), callback `hookphuzz_online_discovery_items_ajax`, theo kiểu của `hookphuzz_online_discovery_rows_ajax`: `foreach` trên `$_POST['items'] ?? []` sau khi kiểm `is_array`, trong vòng lặp `isset($item['sku'])`. Thêm `wp_ajax_nopriv_hookphuzz_online_discovery_items` và `isset($item['sku'])` vào danh sách chuỗi ở `tests/test_online_plugin_fixture.py:61`, cạnh các dòng của hook `rows`.

Run: `timeout 60 python -m unittest tests.test_online_plugin_fixture`
Expected: đỏ trước khi thêm hook, xanh sau khi thêm.

- [x] **Step 2: Đóng ZIP fixture mới**

Runner cài plugin từ ZIP, không từ thư mục `tests/fixtures/`. ZIP trong `_plugins` là bản tháng 8, thiếu nhiều hook. Đóng ZIP mới từ fixture, đặt tạm vào `web/applications/wordpress/_plugins/archive/` (thư mục `PLUGIN_ZIP_DIR` ưu tiên), xóa đúng file đó sau Step 3. Từ `phuzz-main/code`:

```bash
n=hookphuzz-online-discovery-fixture; z=web/applications/wordpress/_plugins/archive/$n.zip
test ! -e "$z" && timeout 30 python -c "import sys,zipfile; n,z=sys.argv[1:]; a=zipfile.ZipFile(z,'w',zipfile.ZIP_DEFLATED); a.write(f'fuzzer/tests/fixtures/{n}/{n}.php',f'{n}/{n}.php'); a.close()" "$n" "$z"
timeout 30 unzip -p "$z" | grep -c hookphuzz_online_discovery_items
```

Expected: số lớn hơn 0. Nếu `$z` đã có sẵn thì dừng và hỏi, không ghi đè.

- [x] **Step 3: Chạy fixture thật, ở nền**

Từ `phuzz-main/code`, trong Git Bash. Các tham số giống run `…20261228T213218Z` để so được:

```bash
timeout 2700 powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File phuzz.ps1 -Mode online-linked -PluginSlug hookphuzz-online-discovery-fixture -OnlineTimeoutSeconds 60 -OnlineMaxVersions 3 -OnlineCampaignTimeoutSeconds 1500 -OnlineStaticPrimary 0 < /dev/null
```

Expected: hook `…_items` có config cuối chứa `items[0][sku]`, không chứa `items[0][0]`; hook `…_rows` vẫn ra `rows[sub_key]`. Các hook khác giữ đủ param của run `…20261228T213218Z`.

- [x] **Step 4: Chạy Essential Addons for Elementor Lite 5.7.1, ở nền, rồi đo chi phí**

```bash
timeout 3600 powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File phuzz.ps1 -Mode online-linked -PluginSlug essential-addons-for-elementor-lite -DependsOn elementor.3.12.1 -OnlineTimeoutSeconds 60 -OnlineMaxVersions 9 -OnlineCampaignTimeoutSeconds 2400 -OnlineStaticPrimary 0 < /dev/null
```

Run trước (`…20261228T225526Z`) dừng ở `cart_item_data`, `product_data` cho cả hai hook `eael_product_add_to_cart`, và bị cắt ở hook cuối nên không có `final-config-summary.json`. Nếu run mới cũng bị cắt thì đọc `campaigns/*/state.json` của từng hook.

Expected:

- `product_data[0][product_id]`, `product_data[0][variation_id]`, `product_data[0][quantity]` nằm trong config của hai hook đó. Chưa chạy tới hai hook này thì ghi **chưa kiểm**. Thiếu key vì chạm 9 version thì ghi rõ lý do đó.
- Mỗi hook khác giữ đủ param của run trước. Database giữ lại giữa các run, nên mảng plugin lưu lại có thể làm hook sau chạy khác; hook nào thiếu param thì tìm nguyên nhân trước khi kết luận.
- Chi phí: đếm probe `ARRAY_RETRY`, số được nhận, và thời gian **từng hook** (không so tổng, vì run trước bị cắt). Run trước có 92 probe `"1"`, trung vị 1,7 giây, nên ước tính thêm khoảng 2–3 phút cộng thời gian probe key con. Tổng thời gian của các hook có ở cả hai run tăng quá 10% thì dừng và hỏi người dùng.

- [x] **Step 5: Viết tài liệu**

Trong `online-linked-flow.md`, cạnh phần `STATIC_BRANCH`: bước này gửi gì, khi nào được nhận, và các giới hạn ở mục [Ngoài phạm vi](#ngoài-phạm-vi). Chỉ ghi số đo từ run thật.

- [x] **Step 6: Checkpoint.** `git diff --stat` chỉ gồm các file trong File Structure và file plan này. Chỉ thêm dòng vào `plugin-test-checklist.md` nếu run Essential Addons xuất config hoàn chỉnh. Không commit.

## Kết quả thực hiện

### Làm khác plan

Review code sau khi làm xong, cùng với run Essential Addons thật, cho thấy ba lỗi mà plan không lường tới. Đã sửa cả ba trong `probe_runner.py`:

| Lỗi | Bằng chứng từ run thật | Sửa |
| --- | --- | --- |
| Probe mảng thứ hai bị bỏ qua (`ADMITTED_FROM_TRACE`), vì trace của mảng thứ nhất cũng đọc param đó | `product_data[0][0]` bị bỏ sau `cart_item_data[0][0]` ở v1 | Probe có `probe_name` không bị bỏ ở bước này |
| Probe mảng được nhận nhờ một param mới không liên quan | `security` được nhận ở nhiều hook | Chỉ tính param có tên bắt đầu bằng `<name>[` |
| Param thường mở ra nhờ mảng vào config, nhưng config gửi lại chuỗi nên worker không chạm tới | `eael_select2_get_title`: `id[0][0]=1` lộ `post_type` | Cùng cách sửa trên; param này bị sót như mục Ngoài phạm vi đã ghi |

Thêm ba test cho ba lỗi này, và mỗi dạng ở `ARRAY_SHAPES` kiểm thêm là mảng nào cũng được gửi từ `v1`. Tổng cộng 14 test mới: 12 ở coordinator, 2 ở hai file còn lại. Gỡ từng chốt chặn ra thì có ít nhất một test đỏ.

### Test

- Coordinator 328/328 (316 cũ, 12 mới).
- Các module khác không có lỗi mới. Lỗi có sẵn trên code cũ: `test_response_handling` 3 lỗi (thiếu `bleach`), `test_online_linked_long_paths` 5 fail và 1 error. 72 test bị bỏ qua, phần lớn vì cần container Zend.

### Fixture thật

Run `hookphuzz-online-discovery-fixture-20261229T163252Z`: hai hook `…_items` ra `items[0][sku]`, hai hook `…_rows` vẫn ra `rows[sub_key]`. Không hook nào có tên ở cả hai run mất param so với `…20261228T213218Z`, không có key giả `[0][0]`. Hai hook `…_online_discovery` kết thúc `PARTIAL`; run cũ là một `PARTIAL`, một `NOT_VERIFIED`.

### Essential Addons for Elementor Lite 5.7.1 thật

Run `essential-addons-for-elementor-lite-20261229T153848Z` (exit 0, 35 hook), so với `…20261228T225526Z`:

- 30 hook có ở cả hai run, không hook nào mất param, không có `[0][0]`.
- Hai hook `eael_product_add_to_cart` ra đủ ba key `product_data[0][…]` và `cart_item_data[0][name]`. Hai hook `woo_checkout_update_order_review` ra `orderReviewData[ea_woo_checkout_layout]`. `post_type` không còn ở `eael_select2_get_title`.
- **Chưa kiểm:** 5 hook có trong `callback-registry.json` của run cũ nhưng không còn được đăng ký ở run này (`eael_eb_optin_notice_dismiss`, `eael_gb_eb_popup_dismiss`, `save_eael_elements_data`, `save_setup_wizard_data`, `templately_promo_status`). Có thể do trạng thái plugin trong database, chưa xác nhận.
- Run trước đó cùng ngày (`…20261229T143007Z`, code chưa sửa ba lỗi trên) có `facebook_feed_load_more` hết giờ ở baseline và `eael_select2_search_post` không start được worker, lúc máy đang chạy test song song. Cả hai chạy bình thường ở run này.

Chi phí, trên 29 hook chạy trọn ở cả hai run (bỏ `wpdeveloper_activate_plugin` vì run cũ bị cắt ở đó):

| | Run cũ | Run mới |
| --- | --- | --- |
| Số probe | 192 | 292 |
| Thời gian mỗi probe | 1,7 giây | 2,3 giây |
| Tổng thời gian probe | 331 giây | 681 giây |

Tổng thời gian các hook tăng khoảng 12%, vượt ngưỡng 10% nên đã hỏi người dùng; người dùng chấp nhận. Phần do bước này ước tính khoảng 8%, phần còn lại do mỗi probe chậm hơn; chưa chạy lại code cũ cùng ngày để xác nhận.
