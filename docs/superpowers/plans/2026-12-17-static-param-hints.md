# Ghép quét param tĩnh vào online-linked: kế hoạch triển khai

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Với mỗi callback AJAX, dùng quét tĩnh để biết param nào Zend chưa chạm tới và cần thử giá trị allowlist nào, rồi chỉ nhận param khi Zend thấy callback đọc nó.

**Architecture:** Module mới `online_linked/static_params.py` đọc thân callback từ plugin ZIP và so với các trace Zend đã lưu. `GateRunner.discover_replay_guards` có thêm stage cuối `STATIC_BRANCH`, gửi giá trị nhánh qua đường `probe_value` sẵn có. Version được nhận sẽ publish mọi giá trị nhánh đã chứng minh dưới dạng `seeds`.

**Tech Stack:** Python 3.12 (`unittest`, chỉ thư viện chuẩn), PowerShell 7.

**Spec:** [2026-12-17-static-param-hints-design.md](../specs/2026-12-17-static-param-hints-design.md), gồm cả mục "Điều chỉnh khi lập kế hoạch".

## Global Constraints

- **Không commit, không push** tới khi người dùng review xong. Mỗi task kết thúc bằng checkpoint, không phải commit.
- Nhánh `feature/static-param-hints` đang có khoảng 1.148 file thay đổi từ trước, không thuộc tính năng này. Không stage, sửa hay hoàn tác chúng, **trừ hai file** dưới đây, vốn có thay đổi từ trước nhưng kế hoạch buộc phải sửa:
  - `phuzz-main/code/scripts/wordpress/run-wordpress-phuzz.ps1` (Task 4): chỉ thêm dòng cho tùy chọn mới.
  - `plugin-test-checklist.md` (Task 5): chỉ thêm hoặc cập nhật dòng của config do task này tạo.

  Với hai file này: lưu `git diff -- <file>` trước khi sửa; sau khi sửa, mọi dòng thay đổi có từ trước vẫn phải còn nguyên trong diff. Không định dạng lại, không đổi kiểu xuống dòng, không stage.
- File do chính tính năng này tạo ra đang ở trạng thái untracked và **được sửa bình thường**, không thuộc hạn chế trên: bản thiết kế, kế hoạch này, `docs/reports/2026-12-17-static-param-gap.md` và `docs/reports/2026-12-17-static-param-gap.py` (từ gốc repo), cùng các file mới mà các task tạo.
- Tên param tĩnh không bao giờ vào `known_parameters` hoặc config khi chưa có bằng chứng Zend.
- Không truyền `--static-params-zip` thì số request, số version, nội dung config và context resume y như cũ.
- Tối đa 6 probe `STATIC_BRANCH` mỗi vòng. Mỗi giá trị chỉ thử một lần trong một candidate. Vẫn tính vào `MAX_PROBE_ATTEMPTS` (64), trần version (20) và deadline.
- Chỉ xử lý AJAX. Không AST, không hàm con, không sửa `config_comparison/vendor/01-analyze-plugin.py`.
- **Gốc đường dẫn:** mục **Files** của mỗi task ghi rõ gốc trong ngoặc. Đường dẫn bắt đầu bằng `online_linked/` hoặc `tests/` ở mọi chỗ khác tính từ `phuzz-main/code/fuzzer/`; lệnh test cũng chạy tại đó.
- Bộ test coordinator mất khoảng 4 phút: luôn đặt timeout 600 giây.

## Review Focus

1. **Giá trị allowlist trùng tên param** (`$_POST['plan']` khi `plan` cũng là một giá trị): tên trong `$_POST[...]` không được tính là nhánh. → Task 1
2. **Param được đọc ở nhiều nhánh, nhánh đầu đã thử** (`pass` ở `register` và `login`): vẫn phải đề xuất nhánh còn lại. → Task 1, 3
3. **ZIP không có file callback** (callback của theme, core hoặc plugin khác, thư mục gốc khác slug): không gửi probe, báo cáo ghi `SOURCE_NOT_FOUND`, run vẫn tiếp tục. → Task 1, 4
4. **Resume run tạo trước tính năng này:** tắt thì resume được; bật giữa chừng hoặc đổi ZIP thì bị từ chối. → Task 4
5. **Chuỗi version từ `worker_poll`:** không gửi probe `STATIC_BRANCH`, không tốn version. → Task 3

## File Structure

| File | Trách nhiệm |
| --- | --- |
| `online_linked/static_params.py` (mới) | Đọc thân callback từ ZIP, liệt kê chỗ đọc param, ba trạng thái, chọn giá trị nhánh, ghi `static-params.json` |
| `online_linked/coordination/probe_config.py` | Lưu và publish các giá trị nhánh đã chứng minh |
| `online_linked/coordination/gate_replay.py` | Dựng candidate `STATIC_BRANCH` từ guard của trace |
| `online_linked/coordination/gate_runner.py` | Stage `STATIC_BRANCH` |
| `online_linked/coordination/probe_runner.py` | Quy tắc chấp nhận probe nhánh |
| `online_linked/coordinator.py`, `online_linked/export.py` | Publish `seeds`; version mới hơn bao trùm version cũ |
| `online_linked/coordination/campaign.py` | CLI, resume, gọi báo cáo |
| `phuzz.ps1`, `phuzz.env`, `scripts/wordpress/*.ps1` (từ `phuzz-main/code/`) | Bật/tắt |

---

### Task 1: Quét tĩnh, ba trạng thái và chọn giá trị nhánh

**Files:**
- Create (từ `phuzz-main/code/fuzzer/`): `online_linked/static_params.py`
- Test (từ `phuzz-main/code/fuzzer/`): `tests/test_online_linked_static_params.py`

**Interfaces:**
- Consumes: `InputSignatureExtractor` (`SUPERGLOBAL_PATTERN`, `DEFAULT_WINDOW_LINES`, `_infer_function_end_line`, `_extract_from_lines`), `_SECURITY_NAME_PARTS`, `_canonical_callback_name`, `config_fields(path, fuzzable_only=False)` (trong `online_linked/export.py`).
- Produces:
  - `@dataclass(frozen=True) CallbackSource(file: str, start_line: int, lines: tuple[str, ...])`; `file` là đường dẫn trong plugin, `lines` là cả file.
  - `load_callback_source(plugin_zip: Path, plugin_slug: str, metadata: Mapping) -> CallbackSource | None`
  - `static_read_sites(source: CallbackSource) -> list[dict]`: các dòng `{"name", "source", "line"}`. **Muốn dùng AST sau này thì thay hàm này.**
  - `touched_inputs(trace_root: Path, callback: str) -> set[tuple[str, str]]`: `(SOURCE, tên gốc)`
  - `classify_sites(sites, config_path: Path, touched) -> dict[str, list[dict]]`: khóa `confirmed`, `touched`, `untouched`; mỗi dòng `{"name", "source", "lines": [int]}`, theo thứ tự xuất hiện.
  - `branch_values(source: CallbackSource, read_lines: Sequence[int], allowed: Sequence[str]) -> list[str]`

- [ ] **Step 1: Viết test lỗi**

Fixture `DEMO_PHP` (số dòng có ý nghĩa, giữ nguyên), nằm trong ZIP tại `demo/inc/demo.php`:

```php
<?php
class Demo {
    public function run() {
        $mode = sanitize_key( $_POST['mode'] );
        if ( ! in_array( $mode, [ 'alpha', 'beta', 'plan' ], true ) )
            log_it( $_POST['early'] );
        if ( $mode === 'alpha' ) {
            $terms = $_POST['terms'];
        } elseif ( $mode === 'beta' ) {
            if ( isset( $_POST['plan'], $_GET['page'] ) )
                save( $_POST['opt']['id'], $_REQUEST['any'] );
        }
        check( $_POST['demo_nonce'], $_POST['action'] );
        if ( $mode === 'alpha' ) again( $_POST['plan'] );
    }
}
class Other {
    public function run() { echo $_POST['foreign']; }
}
```

```python
META = {"callback_source_file": "/var/www/html/wp-content/plugins/demo/inc/demo.php", "callback_start_line": 3}
ALLOWED = ["alpha", "beta", "plan"]

def test_reads_only_the_registered_callback_body(self):
    # Hai hàm cùng tên run: lấy nhầm thân hàm là lỗi của PHUZZ cũ với WPForms process().
    sites = [(s["name"], s["source"], s["line"]) for s in static_read_sites(self.source)]
    self.assertEqual(sites, [
        ("mode", "POST", 4), ("early", "POST", 6), ("terms", "POST", 8), ("plan", "POST", 10),
        ("page", "GET", 10), ("opt", "POST", 11), ("any", "REQUEST", 11), ("plan", "POST", 14)])

def test_branch_value_is_the_nearest_allowlist_literal_above_the_read(self):
    for lines, expected in (([8], ["alpha"]), ([11], ["beta"]), ([4], []),
                            ([10, 14], ["beta", "alpha"]),  # đọc ở hai nhánh; $_POST['plan'] không phải nhánh 'plan'
                            ([6], [])):                     # dòng gần nhất là chính allowlist
        with self.subTest(lines=lines):
            self.assertEqual(branch_values(self.source, lines, ALLOWED), expected)

def test_three_states_ignore_other_callbacks_events(self):
    # trace: Demo::run isset POST terms, đọc GET any; Other::run đọc POST opt; một event POST plan attributed=False
    # config: body_params có mode
    self.assertEqual(touched, {("POST", "terms"), ("GET", "any")})
    self.assertEqual([r["name"] for r in states["confirmed"]], ["mode"])
    self.assertEqual([r["name"] for r in states["touched"]], ["terms", "any"])  # $_REQUEST khớp GET
    self.assertEqual([r["name"] for r in states["untouched"]], ["early", "plan", "page", "opt"])
    self.assertEqual(next(r for r in states["untouched"] if r["name"] == "plan")["lines"], [10, 14])

def test_nested_static_name_matches_by_root(self):
    # Trace/config ghi opt[id] hoặc path ["opt", "id"]: opt không còn là "chưa chạm".

def test_missing_source_is_none_not_an_error(self):
    for meta in ({}, {**META, "callback_start_line": None}, {**META, "callback_start_line": 999},
                 {**META, "callback_source_file": "/var/www/html/wp-includes/ajax.php"},
                 {**META, "callback_source_file": "/var/www/html/wp-content/plugins/other/inc/demo.php"}):
        self.assertIsNone(load_callback_source(self.zip, "demo", meta))
```

- [ ] **Step 2: Chạy, xác nhận lỗi**

Run: `timeout 60 python -m unittest tests.test_online_linked_static_params`
Expected: ERROR, `No module named 'online_linked.static_params'`.

- [ ] **Step 3: Viết module theo Interfaces**

- `load_callback_source`: đọc thẳng `<slug>/<đường dẫn sau /wp-content/plugins/<slug>/>` bằng `zipfile`, không giải nén; decode UTF-8 `errors="replace"`. Thiếu file hoặc dòng không hợp lệ → `None`; ZIP hỏng vẫn ném lỗi.
- `static_read_sites`: gọi `_extract_from_lines([dòng], số dòng)` cho từng dòng tới cuối hàm. `extract()` chỉ trả lần đọc đầu của mỗi tên nên không dùng được cho param đọc ở hai nhánh. Không suy được dòng cuối thì dùng cửa sổ `DEFAULT_WINDOW_LINES`. Chỉ giữ `GET`, `POST`, `REQUEST`; bỏ `action`, dòng có `role == "security_nonce"` và tên chứa `_SECURITY_NAME_PARTS`.
- `touched_inputs`: đọc mọi `*.json` trong các thư mục tên `zend` dưới `trace_root` (dùng `filesystem_path`), chỉ lấy event có `attributed is True` và `root_callback` chuẩn hóa bằng callback.
- `classify_sites`: `POST` ↔ `body_params`, `GET` ↔ `query_params`, `REQUEST` ↔ cả hai. Phía trace, `REQUEST` khớp event `GET`, `POST` hoặc `REQUEST`.
- `branch_values`: với mỗi dòng đọc, đi ngược (tính cả dòng đó) tới `start_line`, xóa phần khớp `SUPERGLOBAL_PATTERN`, dừng ở dòng đầu tiên có giá trị `allowed` trong dấu nháy. Dòng chứa **đủ mọi** giá trị khi `allowed` có từ hai phần tử trở lên là chính allowlist → dòng đọc đó không có giá trị.

- [ ] **Step 4: Chạy lại** — cùng lệnh Step 2. Expected: `OK`.

- [ ] **Step 5: Đối chiếu code thật**

Chạy `static_read_sites` và `branch_values` trên `welcome-api.php:32` trong `../web/applications/wordpress/_plugins/cookie-notice.zip`, với 7 giá trị allowlist của guard dòng 45.
Expected: `subscriptionID` → `use_license`; `plan`, `method`, `cn_payment_identifier` → `payment`; `pass` → `register`, `login`; `pass2`, `language` → `register`.

- [ ] **Step 6: Checkpoint** — báo file đã đổi và kết quả test. Không commit.

---

### Task 2: Giữ mọi giá trị nhánh đã chứng minh

**Files:**
- Modify (từ `phuzz-main/code/fuzzer/`): `online_linked/coordination/probe_config.py`, `online_linked/export.py` (`_covers_version`)
- Test (từ `phuzz-main/code/fuzzer/`): `tests/test_online_linked_probe_config.py`, `tests/test_online_linked_export.py`

**Interfaces:**
- Produces, trong `probe_config.py`:
  - `static_branch_fields(evidence: Mapping, probe: Mapping | None = None) -> list[dict]`: `{"bucket", "name", "value"}`; kế thừa `evidence["static_branch_fields"]`, thêm field của probe khi `probe["static_branch"] is True`.
  - `branch_field_values(parent: Mapping, evidence_sources: Sequence[Mapping]) -> list[dict]`: `{"bucket", "name", "values"}`, giá trị mới nhất đứng đầu, không trùng. Kết quả này được lưu ở `version["branch_values"]`.
  - `publish_branch_values(config: dict, branches: Sequence[Mapping]) -> None`: dòng có field đó nhận `seeds = values` và bỏ `value`; field không có trong config thì bỏ qua.

- [ ] **Step 1: Viết test lỗi**

```python
def test_branch_values_keep_the_earlier_proven_value(self):
    # Đổi request sang payment mà mất register thì terms/email không còn được fuzz.
    retry = {"numeric_retry_fields": [{"bucket": "body_params", "name": "request", "value": "register"}]}
    probe = {"name": "request", "source": "POST", "location": "form", "probe_value": "payment", "static_branch": True}
    evidence = {"static_branch_fields": static_branch_fields({}, probe)}
    first = branch_field_values(retry, [evidence])
    self.assertEqual(first, [{"bucket": "body_params", "name": "request", "values": ["payment", "register"]}])
    later = {"static_branch_fields": [{"bucket": "body_params", "name": "request", "value": "use_license"}]}
    self.assertEqual(branch_field_values({"branch_values": first}, [later])[0]["values"],
                     ["use_license", "payment", "register"])
    self.assertEqual(branch_field_values({"branch_values": first}, [{}]), first)  # con cháu vẫn giữ
    self.assertEqual(branch_field_values(retry, [{}]), [])  # không có STATIC_BRANCH thì không đổi gì

def test_numeric_and_function_guard_probes_are_not_branch_fields(self):
    self.assertEqual(static_branch_fields({}, {"name": "id", "source": "POST", "location": "form", "probe_value": "1"}), [])

def test_publish_branch_values_writes_seeds_only(self):
    # fuzzer.py ưu tiên "value" hơn "seeds": để sót "value" thì các nhánh khác không bao giờ được gửi.
    config = {"body_params": {"data": [{"name": "request", "value": "payment"}, {"name": "terms", "value": "fuzz"}]}}
    publish_branch_values(config, [{"bucket": "body_params", "name": "request", "values": ["payment", "register"]}])
    self.assertEqual(config["body_params"]["data"],
                     [{"name": "request", "seeds": ["payment", "register"]}, {"name": "terms", "value": "fuzz"}])
```

Trong `test_online_linked_export.py`, cạnh test `numeric_retry_fields` (dòng ~482), gọi trực tiếp `_covers_version` với version mới có `branch_values` = `["payment", "register"]` và dòng `{"name": "request", "seeds": ["payment", "register"]}`:

| Dòng `request` của version cũ | Kết quả | Lý do |
| --- | --- | --- |
| `{"value": "fuzz"}` | `True` | bản trước khi qua guard |
| `{"value": "register"}` | `True` | giá trị cũ nằm trong `seeds` mới |
| `{"seeds": ["register"]}` | `True` | tập con |
| `{"value": "other"}` | `False` | mất một giá trị đã publish |
| `{"value": "register"}`, version mới không có `branch_values` | `False` | quy tắc cũ giữ nguyên |

- [ ] **Step 2: Chạy, xác nhận lỗi**

Run: `timeout 110 python -m unittest tests.test_online_linked_probe_config tests.test_online_linked_export`
Expected: lỗi import ba hàm mới; ba dòng `True` trong bảng trên sai.

- [ ] **Step 3: Viết ba hàm và thêm quy tắc vào `_covers_version`**

Giá trị khởi đầu của một field chưa có trong `parent["branch_values"]` lấy từ `parent["numeric_retry_fields"]` cùng field, nếu có. `_covers_version` chỉ áp quy tắc mới cho field có trong `newer["branch_values"]`; phần còn lại của dòng (ngoài `value`, `seeds`) vẫn phải giống nhau.

- [ ] **Step 4: Chạy lại** — cùng lệnh Step 2. Expected: `OK`.
- [ ] **Step 5: Checkpoint** — không commit.

---

### Task 3: Stage `STATIC_BRANCH`

**Files:**
- Modify (từ `phuzz-main/code/fuzzer/`): `online_linked/coordination/gate_replay.py`, `online_linked/coordination/gate_runner.py`, `online_linked/coordination/probe_runner.py`, `online_linked/coordinator.py`
- Test (từ `phuzz-main/code/fuzzer/`): `tests/test_online_linked_coordinator.py`

**Interfaces:**
- Consumes: mọi hàm của Task 1 và Task 2.
- Produces:
  - `OnlineLinkedCoordinator(..., static_params_zip: Path | None = None)`, lưu ở `self.static_params_zip`.
  - `gate_replay.static_branch_candidates(known_parameters, config, evidence, source: CallbackSource, untouched: Sequence[Mapping], tried: set[tuple[str, str, str]]) -> list[dict]`; `tried` là `(SOURCE, tên, giá trị)`. Candidate giống candidate của `function_guard_retry_candidates`, với `expected_result=True`, `guard_ambiguous=False`, thêm `static_branch=True`.
  - `GateRunner.static_branch_probes(current, evidence, raw_report) -> tuple[dict | None, list[dict]]`
  - Lý do từ chối mới: `STATIC_BRANCH_NO_NEW_PARAMETER`. Field mới của version: `branch_values`.

- [ ] **Step 1: Mở rộng bộ giả lập `_guard_chain_campaign`**

  - Tùy chọn `branches: {giá trị: tên}` của `function_guards`: gửi giá trị đó thì đọc các tên đó, và chỉ các tên đó. `reveals` giữ nguyên.
  - Tham số `static_source: str | None = None`: ghi chuỗi PHP vào ZIP tạm tại `fixture/cb.php`, đặt `raw["source_file"]` (`/var/www/html/wp-content/plugins/fixture/cb.php`) và `raw["start_line"]` để exporter ghi thành `callback_source_file`, `callback_start_line` trong metadata, gán `coordinator.static_params_zip`.

- [ ] **Step 2: Viết test lỗi**

`BRANCH_PHP` là hàm `fixture_callback`: đọc `mode`, kiểm `in_array` với `alpha`, `beta`, `gamma`, rồi mỗi nhánh đọc param riêng: `alpha` → `terms`, `email`; `beta` → `plan`, `method`; `gamma` → `license`. Các test dùng `function_guards={"mode": (("alpha", "beta", "gamma"), (), {"branches": {...}})}`, `guards=("mode",)`, `evidence_origin="v0_gate"`, `deadline=100.0` trừ khi ghi khác.

```python
def test_static_branch_opens_every_branch_and_keeps_proven_values(self):
    # Run thật luôn có deadline: mỗi probe được nhận tạo một version chỉ đổi giá trị, trước khi param mới được gửi.
    active = coordinator._version(coordinator._active_version)
    self.assertEqual({p["name"] for p in active["known_parameters"]},
                     {"mode", "terms", "email", "plan", "method", "license"})
    row = next(r for r in config["body_params"]["data"] if r["name"] == "mode")
    self.assertEqual(row, {"name": "mode", "seeds": ["gamma", "beta", "alpha"]})
    self.assertIn("mode", config["body_params"]["fuzz"])
    # Replay chỉ gửi một giá trị, đúng giá trị nó chứng minh.
    self.assertEqual(replay_body["mode"], "gamma")
    self.assertEqual([e for e in coordinator.state["events"] if e.get("reason") == "NO_SEMANTIC_PROGRESS"], [])
    self.assertEqual(log.count("worker_start"), 1)

def test_static_branch_also_works_without_deadline(self):
    # deadline=None: cùng known_parameters và cùng seeds như trên.

def test_static_name_is_never_admitted_without_a_zend_read(self):
    # static_source khai thêm $_POST['ghost'] ở nhánh beta, bộ giả lập không bao giờ đọc nó.
    self.assertNotIn("ghost", json.dumps([v["known_parameters"] for v in versions]))
    self.assertTrue(all("ghost" not in send["body"] for send in sends))

def test_branch_without_new_parameter_is_rejected_once(self):
    # branches = {"alpha": ("terms",)}; code tĩnh nói beta đọc plan nhưng trace không có gì mới.
    self.assertEqual(self._probe_values(sends, "mode").count("beta"), 1)
    self.assertIn("STATIC_BRANCH_NO_NEW_PARAMETER", rejected)
    self.assertNotIn("branch_values", active)

def test_no_static_probe_when_nothing_is_untouched_or_option_is_off(self):
    # (a) static_source chỉ đọc mode, terms, email; (b) static_source=None; (c) ZIP không có file callback
    self.assertNotIn("STATIC_BRANCH", reasons)
    self.assertFalse([v for v in versions if "branch_values" in v])
    # (b) và (c) cho ra đúng danh sách request như nhau.

def test_static_branch_skips_worker_poll_chains(self):
    # evidence_origin=None. Replay cuối phải đọc mọi field mới của cả chuỗi, mà nhánh mới không đọc terms/email.
    self.assertNotIn("STATIC_BRANCH", reasons)
    self.assertFalse([v for v in versions if v["status"] == "replay_failed"])
```

- [ ] **Step 3: Chạy, xác nhận lỗi**

Run: `timeout 110 python -m unittest tests.test_online_linked_coordinator -k static_branch -k static_name -k branch_without -k no_static_probe`
Expected: FAIL; các test `assertNotIn("STATIC_BRANCH", ...)` có thể đã qua từ đầu.

- [ ] **Step 4: `static_branch_candidates`**

Tách vòng lọc của `function_guard_retry_candidates` (event `FUNCTION_GUARD` có attribution, field đã biết, đang gửi, fuzzable, không nhạy cảm, đúng callback) thành generator nội bộ dùng chung; hành vi cũ không đổi. Hàm mới chỉ lấy `function == "in_array"` có link `provenance`, gộp các phần tử kiểu chuỗi trong `allowed_values`, rồi duyệt `untouched` theo thứ tự và gọi `branch_values`. Không lọc theo `flipped_guard_keys`: guard đã lật chính là trường hợp cần thử giá trị khác. Cắt ở `FUNCTION_GUARD_MAX_PER_ROUND`.

- [ ] **Step 5: Stage trong `gate_runner.py`**

Danh sách stage thành `["FUNCTION_GUARD", "NUMERIC_RETRY", "STATIC_BRANCH"]`. `static_branch_probes` trả `(None, [])` khi không có `static_params_zip`, khi `current` có `evidence_origin` là `worker_poll` hoặc thiếu, hoặc khi `load_callback_source` trả `None`. Vị trí và tên callback lấy từ metadata của config `current`. `touched` lấy từ `touched_inputs(self._host.run_dir, callback)`. `tried` lấy từ `state["probe_attempts"]` có `probe_value`, mọi trạng thái, nên vẫn đúng sau resume; probe bị hoãn không nằm trong danh sách này nên vẫn được thử ở vòng sau. Phần gắn giá trị vào probe dùng chung một helper với `function_guard_probes`. `zipfile.BadZipFile` phải rơi vào nhánh `STATIC_BRANCH_UNAVAILABLE`.

- [ ] **Step 6: Quy tắc chấp nhận trong `probe_runner.py`**

Probe có `static_branch is True`: chỉ nhận khi `reveals_unknown_parameter`, nếu không thì `STATIC_BRANCH_NO_NEW_PARAMETER`. Không đi qua `function_guard_progress`. Khi nhận, ghi `probe_evidence["static_branch_fields"]` cạnh `numeric_retry_fields`.

- [ ] **Step 7: Publish trong `_build_and_hand_off_child`**

Tính `branches = branch_field_values(parent, evidence_sources)`. Việc loại bản trùng so trên một bản sao của `child_config` đã qua `publish_branch_values`: thêm giá trị nhánh mới làm khóa request khác đi nên không bị coi là `NO_SEMANTIC_PROGRESS`, còn danh sách không đổi thì vẫn bị loại như cũ. `replay_config` giữ một `value`. Config publish gọi `publish_branch_values` **sau** bước thay placeholder. `child["branch_values"]` chỉ ghi khi không rỗng.

- [ ] **Step 8: Chạy lại test mới rồi toàn bộ**

Run: lệnh Step 3, sau đó
`timeout 600 python -m unittest tests.test_online_linked_coordinator tests.test_online_linked_gate_replay tests.test_online_linked_probe_config tests.test_online_linked_probe_results tests.test_online_linked_export tests.test_online_linked_static_params`
Expected: `OK` cả hai, không test cũ nào phải sửa assertion.

- [ ] **Step 9: Checkpoint** — không commit.

---

### Task 4: Bật/tắt, resume và báo cáo

**Files:**
- Modify (từ `phuzz-main/code/fuzzer/`): `online_linked/static_params.py`, `online_linked/coordination/campaign.py`
- Modify (từ `phuzz-main/code/`): `scripts/wordpress/read-phuzz-env.ps1`, `scripts/wordpress/run-wordpress-phuzz.ps1`, `scripts/wordpress/invoke-online-linked.ps1`, `phuzz.ps1`, `phuzz.env`, `docs/guides/online-linked-flow.md`
- Test (từ `phuzz-main/code/fuzzer/`): `tests/test_online_linked_static_params.py`, `tests/test_online_linked_coordinator.py`, `tests/test_online_linked_package.py`

**Interfaces:**
- Consumes: hàm của Task 1; `static_params_zip` và `probe_attempts[].candidate.static_branch` của Task 3.
- Produces:
  - CLI `--static-params-zip <ZIP>`, mặc định rỗng là tắt; `resume_context["static_params_zip_hash"]` chỉ có khi bật.
  - `write_static_params_report(batch_state_path: Path, plugin_zip: Path) -> Path`, ghi `static-params.json` cạnh `batch-state.json`.
  - PowerShell `-OnlineStaticParams 0|1`, `phuzz.env` `ONLINE_STATIC_PARAMS=0`; `Invoke-OnlineLinked` nhận `-OnlineStaticParamsZip <đường dẫn>`, rỗng là tắt.

- [ ] **Step 1: Viết test lỗi**

Báo cáo, từ một thư mục batch tạm có `batch-state.json`, `final-config-summary.json`, một `state.json`, trace và ZIP của Task 1:

```python
self.assertEqual(report["schema_version"], 1)
row = report["callbacks"][0]
self.assertEqual((row["hook_name"], row["callback"], row["file"], row["selected_version"]),
                 ("wp_ajax_demo", "Demo::run", "inc/demo.php", "v2"))
self.assertEqual([p["name"] for p in row["confirmed"]], ["mode"])
self.assertEqual([p["name"] for p in row["touched"]], ["terms"])
plan = next(p for p in row["untouched"] if p["name"] == "plan")
self.assertEqual(plan["lines"], [10, 14])
self.assertEqual(plan["values"], [
    {"field": "mode", "value": "beta", "status": "rejected", "reason": "STATIC_BRANCH_NO_NEW_PARAMETER"},
    {"field": "mode", "value": "alpha", "status": "not_sent", "reason": ""}])
early = next(p for p in row["untouched"] if p["name"] == "early")
self.assertEqual((early["values"], early["reason"]), ([], "NO_ALLOWLIST_VALUE"))
```

Thêm:
- Candidate không có version được chọn: vẫn có dòng, `selected_version` là `None`, `confirmed` rỗng, vị trí callback lấy từ config của version mới nhất.
- ZIP thiếu file callback: dòng có `reason: "SOURCE_NOT_FOUND"` và ba nhóm rỗng.
- Batch tắt tùy chọn: không có `static-params.json`, `resume_context` không có khóa `static_params_zip_hash`.
- Checkpoint không có khóa đó: resume khi tắt thì chạy; resume kèm `--static-params-zip` bị từ chối bằng đúng lỗi context hiện có. Bật rồi đổi nội dung ZIP cũng bị từ chối.
- `--static-params-zip` trỏ tới file không tồn tại: `ValueError` nêu đường dẫn, trước khi tạo thư mục batch.
- Báo cáo lỗi (ZIP bị xóa giữa chừng): in `STATIC_PARAMS_REPORT_FAILED` ra stderr, mã thoát và final config không đổi.
- Launcher, theo mẫu `test_launcher_keeps_runtime_artifacts_only_when_asked`: không truyền thì không có `--static-params-zip`; `-OnlineStaticParamsZip 'x.zip'` thì phần tử ngay sau cờ là `x.zip`.

- [ ] **Step 2: Chạy, xác nhận lỗi**

Run: `timeout 110 python -m unittest tests.test_online_linked_static_params tests.test_online_linked_package`
Expected: FAIL ở các test mới.

- [ ] **Step 3: CLI, resume và coordinator** trong `campaign.py`

Hash ZIP bằng SHA-256 như `input_hash`. Chỉ thêm khóa vào `context` khi bật, để run cũ vẫn resume được.

- [ ] **Step 4: `write_static_params_report`**, gọi ngay sau `export_online_linked_batch` thành công, bọc lỗi như `TIMELINE_RENDER_FAILED`

`values` tính từ allowlist của mọi trace thuộc callback, ghép trạng thái từ `probe_attempts`. `reason` của param chưa chạm là `NO_ALLOWLIST_VALUE` khi `values` rỗng, ngược lại rỗng. Mỗi dòng callback kèm `terminal_reason` của candidate và `evidence_origin` của version cuối, để phân biệt hết giờ với chuỗi `worker_poll`. Chỉ ghi hook `wp_ajax_*`.

- [ ] **Step 5: PowerShell, `phuzz.env`, hướng dẫn**

Theo đúng các chỗ của `OnlineKeepRuntimeArtifacts` (`read-phuzz-env.ps1:102`, `run-wordpress-phuzz.ps1:35,60,1012`, `invoke-online-linked.ps1:41,76`, `phuzz.ps1:34,76,165,220`, `phuzz.env:31`). `run-wordpress-phuzz.ps1` truyền `$requiredPlugin` khi bật, chuỗi rỗng khi tắt. Hướng dẫn: một dòng trong bảng tùy chọn và một đoạn ngắn về ba trạng thái, `static-params.json` và giới hạn (không hàm con, không `worker_poll`).

- [ ] **Step 6: Chạy lại toàn bộ**

Run: `timeout 600 python -m unittest tests.test_online_linked_coordinator tests.test_online_linked_gate_replay tests.test_online_linked_probe_config tests.test_online_linked_probe_results tests.test_online_linked_export tests.test_online_linked_static_params tests.test_online_linked_package tests.test_phuzz_wrapper_contract tests.test_phuzz_plugin_batch`
Expected: `OK`. Ghi rõ số test bị skip nếu có.

- [ ] **Step 7: Checkpoint** — không commit.

---

### Task 5: Chạy thật và ghi kết quả

**Files:**
- Modify (từ gốc repo): `docs/reports/2026-12-17-static-param-gap.md` (thêm mục kết quả), `plugin-test-checklist.md`

- [ ] **Step 1: Cookie Notice, tắt rồi bật**

Chạy từ `phuzz-main/code`, mỗi lượt ở nền, cùng mọi tham số khác. Chạy đủ hook, không đặt `HOOKPHUZZ_ONLY_HOOK`, để kiểm cả hook không có param chưa chạm.

```powershell
.\phuzz.ps1 -PluginSlug cookie-notice -OnlineKeepRuntimeArtifacts 1 -OnlineStaticParams 0
.\phuzz.ps1 -PluginSlug cookie-notice -OnlineKeepRuntimeArtifacts 1 -OnlineStaticParams 1
```

Đạt khi, ở lượt bật:
- `wp_ajax_cn_api_request` có thêm `subscriptionID`, `plan`, `method`; với mỗi param, chỉ ra một file trace Zend của đúng callback.
- Vẫn còn `request`, `terms`, `email`, `cn_nonce`; `seeds` của `request` có `register`, `use_license`, `payment`.
- Hook không có param chưa chạm thì không có event `STATIC_BRANCH`.
- Mọi param có ở lượt tắt đều có ở lượt bật, trên từng hook. Thiếu param nào thì tìm nguyên nhân trước khi kết luận.

- [ ] **Step 2: Kiểm worker có gửi đủ các nhánh**

Trong request artifact của worker chạy version cuối, tìm ít nhất một request cho mỗi giá trị `register`, `use_license`, `payment`. Artifact còn lại nhờ `-OnlineKeepRuntimeArtifacts 1` ở Step 1. Không thấy đủ thì ghi là chưa đạt, không suy từ config.

- [ ] **Step 3: Happy Addons, tắt rồi bật**

Cùng hai lệnh với `-PluginSlug happy-elementor-addons`. Đạt khi không hook nào mất param so với lượt tắt.

- [ ] **Step 4: Ghi báo cáo**

Run ID, số probe và version tăng thêm, thời gian, param thêm/mất, so với dự kiến 3/57. Kết quả config và kết quả fuzz (finding) ghi riêng.

- [ ] **Step 5: Cập nhật `plugin-test-checklist.md`** theo [AGENTS.md](../../../AGENTS.md), trong cùng task, trước khi báo xong

- Phạm vi: config trong `final-configs` và `partial-configs` của hai lượt **bật**; config `partial` không bao giờ được ghi "Config xong = Có". Lượt tắt chỉ là mốc so sánh, ghi run ID của nó vào cột bằng chứng.
- Mỗi đường dẫn config một dòng. Run mới tạo đường dẫn mới nên là dòng mới. Dòng của run cũ (như `cookie-notice-20261006T144130Z`) giữ nguyên.
- Đường dẫn đã có dòng (ví dụ khi resume cùng run): cập nhật chính dòng đó, **giữ** bằng chứng cũ kèm ngày và nối thêm bằng chứng mới; không tạo dòng thứ hai.
- Điền đủ: plugin và phiên bản, hook, đường dẫn chính xác, việc đã xong, kiểm chứng và bằng chứng (run ID, file trace), verdict, ngày.
- "Config xong" và verdict:

| Tình huống | Config xong | Verdict |
| --- | :---: | --- |
| File config có thật và mọi kiểm chứng áp dụng cho hook đó ở Step 1–3 đều đạt | `Có` | kết quả, kèm giới hạn còn lại |
| Có file nhưng một kiểm chứng chưa đạt hoặc chưa chạy (thiếu param, worker chưa gửi đủ nhánh, hết giờ) | `Chưa` | `PARTIAL: <bước còn thiếu>` |
| Không kiểm tiếp được vì điều kiện ngoài (Docker, plugin phụ thuộc, dữ liệu mẫu) | `Chưa` | `BLOCKED: <điều kiện thiếu>` |
| Hook không sinh config | không thêm dòng | ghi trong báo cáo ở Step 4 |

- Tách riêng bốn loại kết quả: tạo config, bằng chứng runtime (Zend), replay/Pass 2, fuzzing. HTTP 200 hoặc callback đã đăng ký không phải là PASS.
- "Người dùng đã test": ghi `Chưa`. Chỉ đổi khi người dùng tự báo kết quả, kèm ngày.
- Kiểm cuối: diff của file chỉ có dòng thuộc task này và dòng thay đổi có từ trước; không dòng nào khác bị sửa.

- [ ] **Step 6: Checkpoint cuối** — liệt kê file đã đổi, kết quả từng kiểm chứng, phần chưa đạt. Chờ người dùng review; không commit.
