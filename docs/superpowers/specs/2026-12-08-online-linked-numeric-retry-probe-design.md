# Online-linked: numeric retry probe cho param AJAX đã gửi (approach A)

Ngày: 2026-12-08. Trạng thái: approach A đã được người dùng chọn; tài liệu này chỉ ghi thiết kế chi tiết.

## Vấn đề

Discovery online-linked chỉ probe param **chưa gửi**: field probe gửi giá trị `"probe"`, param mới trong config con nhận `"fuzz"` trừ khi `restore_request_values` chép được giá trị quan sát. Không pha nào thử giá trị số.

WPForms Lite 1.8.1.2, `wp_ajax_nopriv_wpforms_submit` (`includes/class-process.php:1017`):

```php
$form_id = isset( $_POST['wpforms']['id'] ) ? absint( $_POST['wpforms']['id'] ) : 0;
if ( empty( $form_id ) ) { wp_send_json_error(); }
if ( isset( $_POST['wpforms']['post_id'] ) ) { ... }
$this->listen();
```

Config v1 gửi `wpforms[id]=fuzz`, `absint` trả 0, callback dừng. `discover_replay_guards` không thấy guard chưa gửi nào nên dừng; `wpforms[post_id]` và mọi lượt đọc trong `listen()` không bao giờ được phát hiện. Provenance qua `absint()` mất trong extension C nên cmplog không gợi ý được (hướng C/Task 5 đã bị loại).

## Hành vi được duyệt

Trong `GateRunner.discover_replay_guards` (`online_linked/coordination/gate_runner.py`), khi một vòng **không có** probe unsent-guard nào:

1. Lấy mỗi param của version hiện tại thỏa tất cả:
   - nằm trong `known_parameters`, `fuzzable is True`, source `GET`/`POST`, location `query`/`form`;
   - là field fuzz trong config của version (`config_name_is_fuzzable`), tức không phải selector cố định như `action`;
   - tên không chứa `nonce`, `password`, `passwd`, `secret`, `token`, `auth`;
   - request replay của version **đã gửi** key đó, giá trị là scalar và **không** phải số (`int`/`float`, hoặc chuỗi khớp `^-?\d+(\.\d+)?$`);
   - **(thu hẹp, quyết định khi triển khai)** trace Zend của chính replay đó **đọc giá trị** field (operation `read`; theo `normalize_runtime_evidence`, row accepted không có `access_forms` nghĩa là đã đọc). Lý do: `isset()`/`empty()` cho cùng kết quả với `"fuzz"` và `"1"`, và field không được chạm trong request này thì không thể là chỗ dừng, nên bỏ chúng không mất gì với giá trị retry duy nhất `"1"`. Không thu hẹp thì mọi child replay AJAX pass đều gửi thêm một probe cho mỗi field, ăn vào `MAX_PROBE_ATTEMPTS = 64` dùng chung cả campaign (22 test coordinator cũ lộ đúng điều này). WPForms vẫn khớp: `absint( $_POST['wpforms']['id'] )` là một lượt `read`.
2. Gửi một probe cho mỗi param đó: chỉ param đó đổi thành `"1"`, mọi field khác giữ giá trị của request replay hiện tại.
3. Probe chỉ được nhận khi trace Zend tương quan của nó (cùng điều kiện correlation request/run/callback như probe hiện có) có ít nhất một param mà version hiện tại chưa biết: param `fuzzable` mới, hoặc guard chưa gửi (`candidate_status == "pending_probe"`). Không có param mới thì probe bị từ chối với lý do `NUMERIC_PROBE_NO_NEW_PARAMETER`, không tạo version.
4. Probe được nhận đi tiếp qua đường pending-probe/child hiện có: guard chưa gửi mà nó lộ ra được xếp làm probe kế tiếp (evidence là request có `"1"`), admission và child replay như cũ, vòng discovery tiếp tục từ descendant.

Chỉ một giá trị retry (`"1"`). Chỉ AJAX (vòng lặp này vốn chỉ chạy cho AJAX). Không đổi extension C, cmplog, CLI.

## Thiết kế

Dùng lại máy probe hiện có; chỉ thêm 3 điểm nhỏ:

| Chỗ | Thay đổi |
|---|---|
| `bridge_cli._materialize_ajax_runtime_probes` | Candidate có `probe_value` thì seed mang giá trị đó thay cho `"probe"`; `probe_value` được chép sang probe row và `probe_request`. Candidate không có `probe_value`: hành vi cũ, không đổi. |
| `gate_replay.numeric_retry_candidates` (mới, hàm thuần) | Chọn param theo mục 1 từ version hiện tại, config của nó và request replay; trả candidate có `probe_value: "1"`. |
| `GateRunner.discover_replay_guards` | Không có unsent probe → dựng numeric candidate, materialize bằng `_materialize_ajax_runtime_probes(raw_report hiện tại, ...)`, gọi `_run_pending_probe` như nhánh unsent. Không có candidate → dừng như cũ. |
| `ProbeRunner.run_pending_probe_once` | (a) Sau `restore_request_values`, nếu probe có `probe_value` thì đặt lại đúng giá trị đó cho field được probe (restore vừa ghi đè bằng giá trị quan sát, ví dụ `"fuzz"`). (b) Sau khi khớp trace, probe có `probe_value` mà không lộ param chưa biết → `NUMERIC_PROBE_NO_NEW_PARAMETER`. |

Giới hạn sẵn có vẫn áp dụng: `MAX_PROBE_ATTEMPTS` (dedupe theo `probe_context_key`: cùng version + cùng request + cùng tên thì không gửi lại), version cap, deadline và `probe_deadline` của `run_pending_probe`.

## Giá trị `"1"` đi tới pha fuzz bằng đường nào

`restore_request_values` chép giá trị từ request evidence. Child được dựng từ evidence của chính probe số (hoặc probe guard kế tiếp, vốn được restore từ request có `"1"`), nên **replay config** của descendant mang `wpforms[id]=1`.

**Xung đột cần người dùng biết:** config fuzz được publish (`versions/vN.json`, và config final export) đi qua `_replace_fuzzable_values_with_placeholder`, nên mọi field fuzz đều thành `"fuzz"`, kể cả `wpforms[id]`. Worker online nhận `"1"` qua priority seed (`HOOKPHUZZ_PRIORITY_SEED` dựng từ replay config: "the replay supplies the branch-opening values", `fuzzer.py`), nên pha fuzz online bắt đầu từ request có `"1"`. Một lần chạy fuzz độc lập từ config final export vẫn bắt đầu từ `"fuzz"`. Thiết kế này **không** đổi quy ước placeholder (nằm ngoài approach A); nếu muốn config publish giữ `"1"`, đó là quyết định riêng.

## Chi phí

Mỗi vòng discovery không có unsent guard thêm tối đa một probe cho mỗi param fuzz chưa mang giá trị số. Version không có param như vậy (hoặc chỉ có nonce/selector) không gửi thêm gì. Probe bị dedupe khi resume.

## Kiểm chứng

- Unit: hàm chọn candidate (giá trị số, selector cố định, tên bảo mật, cookie, key chưa gửi, nested `a[b]`).
- Coordinator (harness PHP giả như `_guard_chain_campaign`): guard số kiểu WPForms tạo descendant có `form_id=1` trong replay config và có field sau guard; trace không có gì mới thì không tạo version.
- Runtime WPForms: probe số cho `wpforms[id]` được nhận, Zend có lượt đọc sau guard `empty($form_id)`, replay config descendant mang `wpforms[id]=1`. Không có form fixture nên callback dừng ở "invalid form"; điều này là bình thường.

## Kết quả runtime và việc còn mở (2026-12-08)

Run `wpforms-lite-20261208T102204Z`, campaign `3726cd8d268874f5`: probe `wpforms[id]=1` được nhận; so với replay `fuzz`, trace có thêm `isset($_POST['wpforms']['post_id'])` và các lượt đọc trong `WPForms_Process::listen`. v2/v3 replay config mang `wpforms[id]=1`; v3 thêm `wpforms[post_id]`. Retry `wpforms[post_id]=1` bị từ chối `NUMERIC_PROBE_NO_NEW_PARAMETER`.

Còn mở, cần người dùng quyết định:

1. **`"1"` chưa tới pha fuzz trong run này.** Worker v3 chạy từ `v3-config.json` (`wpforms[id]=fuzz`, do `_replace_fuzzable_values_with_placeholder`) và **không** có priority seed: `priority_seed()` chỉ cấp khi replay dùng `parameter_replay_v1`, còn chuỗi này (khởi đầu từ method probe của v0) dùng `callback_baseline_v1`. Muốn pha fuzz bắt đầu từ số thì phải chọn: giữ giá trị retry trong config publish, hoặc cấp priority seed cho chuỗi này.
2. **Kiểm tra "param mới" nên so với trace replay hiện tại, không chỉ `known_parameters`.** Ở v1, `wpforms` (đọc cả mảng) đã có trong trace replay `fuzz` nhưng chưa được admit, nên probe số tính nó là "mới". Lần này vẫn đúng vì `wpforms[post_id]` mới thật, nhưng ở plugin khác thì một retry chỉ đổi giá trị cũng có thể qua cổng.
3. `wpforms` (đọc cả mảng) vào `known_parameters` nhưng không có dòng data trong config (materializer không đặt được key cha cạnh key con); chỉ ghi nhận, chưa xử lý.

## Quyết định 2026-12-08: giữ giá trị retry trong config publish (option 1)

Người dùng chọn option 1 cho mục còn mở số 1: config fuzz publish giữ `"1"` cho field được mở bằng numeric retry; mọi field fuzz khác vẫn là `"fuzz"`. Lý do: config final export là sản phẩm được dùng lại; priority seed chỉ áp cho lượt đầu của worker online và chỉ dưới `parameter_replay_v1`.

Thiết kế:

- **Dấu provenance** `numeric_retry_fields = [{"bucket", "name", "value"}]`:
  - probe số được nhận ghi dấu của mình vào evidence của nó; mọi probe kế tiếp kế thừa dấu từ evidence nó được restore;
  - child nhận dấu từ version cha, `base_evidence` và evidence theo từng param, và chỉ giữ dấu khi row trong child config sau restore đúng là field fuzz đó với đúng giá trị đó;
  - dấu nằm trên **version record** (`state.json`), không nằm trong metadata config, vì `_covers_version` so hash mọi khóa ngoài bucket (gồm metadata) giữa hai version.
- `_replace_fuzzable_values_with_placeholder` nhận tập field cần giữ; không có dấu thì hành vi như cũ.
- Export `_covers_version`: version mới vẫn "phủ" version cũ khi row khác duy nhất ở giá trị của một field có dấu trên version mới, và row mới mang đúng giá trị đã đánh dấu. Không có dấu thì so sánh như cũ.

Đã kiểm: `config_request_key` (chống trùng) chuẩn hoá giá trị field fuzz nên không đổi; benchmark chỉ đọc giá trị `action`/`rest_route`, không field nào trong đó được retry.

Kiểm chứng option 1 (2026-12-08, chỉ unit test, chưa chạy runtime): toàn bộ suite fuzzer `Ran 1143`, `FAILED (failures=13, errors=11, skipped=8)` — đúng các module baseline (timeline, response_handling, plugin_zip_directory, online_linked_long_paths, config_comparison). Chưa chạy lại WPForms nên chưa có bằng chứng runtime rằng config publish giữ `wpforms[id]=1`.
