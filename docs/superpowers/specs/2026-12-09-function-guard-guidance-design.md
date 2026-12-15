# Guidance cho guard qua hàm nội bộ PHP (contains / allowlist / regex)

Ngày: 2026-12-09. Trạng thái: người dùng cho triển khai (2026-12-09). Gộp Task 5, 6, 7.

## Mục đích

Nhiều callback chặn input bằng hàm PHP nội bộ chứ không bằng phép so sánh `==`/`===`:

| Plugin | Guard | Dạng |
| --- | --- | --- |
| BackWPup | `strstr($_GET['logfile'], 'backwpup_log_') === false` (`inc/class-page-jobs.php:753`) | contains |
| Instagram Feed | `strpos` trên `feed_id` (chưa có zip trong repo, chưa đọc code) | contains |
| Cookie Law Info | `in_array($action, $allowed_actions)` với `$action = sanitize_text_field(wp_unslash($_POST['cli_policy_generator_action']))` (`legacy/admin/modules/cli-policy-generator/classes/class-policy-generator-ajax.php:28-30`) | allowlist, qua sanitize |
| All-in-One WP Security | `in_array($subaction, $allowed_commands)` (`wp-security-core.php:297`), `in_array($subaction, array('dismissdashnotice', ...))` (`:308`) | allowlist, mảng biến và mảng hằng |
| WPvivid | `preg_match('/wpvivid-.*_.*_.*\.zip$/', $_POST['file_name'])` (`includes/class-wpvivid-backup-uploader.php:195`) | regex phải khớp |
| WP Fastest Cache | `path` phải **không** khớp regex chặn (chưa có zip, chưa đọc code) | regex phủ định |

Hiện tại công cụ không thấy các guard này: extension Zend chỉ quan sát hàm viết bằng PHP, cmplog chỉ xử lý `empty`/`isset`/bool/null và so sánh bằng. Giá trị fuzz như `"fuzz"` không bao giờ thỏa các guard trên, nên callback dừng trước phần code đáng fuzz.

Người dùng đã chọn: giá trị gợi ý dùng ở **cả pha fuzz lẫn discovery/replay**, và config publish phải mang giá trị đó (như `numeric_retry_fields` của WPForms). Cách bắt: **mở rộng observer C** (Cách 1).

## Mục tiêu

1. Extension ghi lại lời gọi `strpos`, `stripos`, `strstr`, `stristr`, `str_contains`, `str_starts_with`, `str_ends_with`, `in_array`, `preg_match` (và opcode `ZEND_IN_ARRAY`) trong callback đích, khi một đối số liên kết được về một input của request, kèm kết quả lời gọi.
2. Python sinh giá trị **đảo kết quả** của guard đó (không chứa → chứa, không thuộc → thuộc, khớp ↔ không khớp), không chứa chuỗi riêng của plugin nào.
3. Pha fuzz nhận giá trị qua cmplog như các hint hiện có.
4. Discovery/replay thử giá trị đó như numeric retry; giữ khi lộ param mới **hoặc** chính guard đó đổi kết quả; config publish mang giá trị.
5. Có fixture tổng quát (không phụ thuộc plugin thật) phủ cả ba dạng, hai chiều.

## Không làm

- Không đảo ngược hàm biến đổi (`absint`, `basename`, `trim`, `sanitize_*`): chỉ liên kết khi giá trị đối số **bằng đúng** giá trị input.
- Không hỗ trợ regex PCRE tổng quát: chỉ tập con ở mục "Regex". Pattern ngoài tập con ghi `unsupported`, không sinh giá trị.
- Không xử lý guard tồn tại file (`is_readable`, `file_exists`), `strlen`, `count`, `method_exists`.
- Không đổi quy ước placeholder `"fuzz"` cho field không có guard.
- Không coi việc thiếu guidance là nguyên nhân mất finding khi chưa có bằng chứng runtime (áp dụng cho cả ba dạng).

## Phản mục tiêu (hỏng dù "chạy được")

- Hard-code chuỗi plugin (`backwpup_log_`, tên action Cookie Law Info) vào code hoặc test của tool.
- Ghi đè nonce/password/secret/token/auth hoặc field cố định như `action`.
- Liên kết đối số về input bằng đoán: hai input cùng giá trị thì bỏ qua, không chọn một.
- Đốt hết `MAX_PROBE_ATTEMPTS = 64` của campaign vào các giá trị allowlist.
- Làm chậm đáng kể mọi request WordPress khi không có callback đích đang chạy.
- Báo "vượt guard" chỉ dựa trên HTTP 200.

## Ràng buộc

- Container Zend: PHP 8.2.10 (`Dockerfile.zend`). Observer của PHP 8.2 gọi `zend_observer_fcall_begin(call)` cả trong nhánh `DO_ICALL` (đã kiểm trong `zend_vm_execute.h` của `code-web-1`), nên hàm nội bộ quan sát được. Không có frameless call (8.4).
- `in_array` với mảng hằng được compiler đổi thành opcode `ZEND_IN_ARRAY`, không phải lời gọi hàm (AIOS `:308`); phải bắt thêm opcode này.
- Kết quả `observer_init` được cache theo hàm cho cả request. Hàm nội bộ thường được gọi lần đầu **ngoài** callback (lúc WordPress bootstrap), nên init phải bật handler theo **tên hàm** bất kể context, còn handler tự trả về ngay khi không có context callback.
- Giữ cấu trúc artifact `comparison_events` hiện có; event mới thêm field, không đổi field cũ.
- Giới hạn sẵn có: `HOOKPHUZZ_CMPLOG_MAX_EVENTS = 1024`, `MAX_PROBE_ATTEMPTS = 64`, dedupe `probe_context_key`, version cap, deadline.

## Các cách đã cân nhắc

| Cách | Đánh đổi | Kết luận |
| --- | --- | --- |
| **1. Mở rộng observer C** + handler `ZEND_IN_ARRAY` | Phải sửa C, build lại image web; overhead mỗi lời gọi hàm trong danh sách (trả về sớm khi ngoài callback). Có provenance Zend, cùng artifact/`request_id` | **Chọn** |
| 2. Bọc hàm bằng `uopz` ở PHP (như `07_pathtraversal.php`) | Không đụng C, nhưng `in_array`/`strpos` chạy hàng nghìn lần mỗi request qua closure PHP; chỉ so giá trị; bỏ sót `ZEND_IN_ARRAY`; dữ liệu ngoài artifact Zend | Loại |
| 3. Phân tích tĩnh mã plugin | Không có bằng chứng runtime, trái yêu cầu task | Loại |

Phạm vi dùng giá trị: A (chỉ fuzz) bị loại vì config publish vẫn mang `"fuzz"`; **B (fuzz + discovery/replay)** được chọn.

## Thiết kế

### 1. Bắt guard trong extension (`zend_discovery/extension/hookphuzz_opcode.c`)

**Hàm theo dõi** (danh sách cố định trong C, so tên không phân biệt hoa thường):

| Hàm | Đối số liên kết với input | Đối số so sánh |
| --- | --- | --- |
| `strpos`, `stripos`, `strstr`, `stristr`, `str_contains`, `str_starts_with`, `str_ends_with` | haystack (arg 1) | needle (arg 2), phải là chuỗi hằng hoặc chuỗi không liên kết input |
| `in_array` / `ZEND_IN_ARRAY` | needle (arg 1) | haystack (arg 2): tối đa 32 phần tử scalar; cờ `strict` |
| `preg_match` | subject (arg 2) | pattern (arg 1) |

Chỉ ghi khi đúng một đối số liên kết input; đối số so sánh liên kết input thì bỏ.

**Liên kết đối số về input**, theo thứ tự:

1. `provenance`: đối số mang provenance Zend (như các handler hiện có). Cơ chế đưa provenance từ biến của caller sang slot đối số của lời gọi là việc của builder; yêu cầu: đúng với lời gọi lồng nhau và với OPcache bật/tắt.
2. `value_match`: đối số là chuỗi **bằng đúng** giá trị của key GET/POST của request hiện tại (kể cả key lồng `a[b]`). Đây là đường xử lý `sanitize_text_field(wp_unslash(...))` khi giá trị không đổi (Cookie Law Info). Khớp một key → `link: "value_match"`, path theo key đó. Khớp nhiều key (thường gặp trong discovery vì mọi field fuzz đều là `"fuzz"`) → `link: "value_match_ambiguous"`, event ghi `candidate_paths` (tối đa 4 key) thay cho `path`. **Quyết định của tôi:** pha fuzz bỏ qua event mơ hồ; discovery thử từng key (tính vào trần probe ở mục 5) và chỉ nhận key nào làm guard đảo đúng chiều, nên không có bước đoán nào không được kiểm. Không đổi quy ước placeholder `"fuzz"`.

Field nhạy cảm bị loại như `hookphuzz_sensitive_path` hiện tại.

**Event** thêm vào `comparison_events`, `opcode: "FUNCTION_GUARD"`:

```json
{
  "request_id": "...", "callback": "Root::cb", "opcode": "FUNCTION_GUARD",
  "function": "strstr", "source": "GET", "path": ["logfile"],
  "runtime_value": "fuzz", "comparison_value": "backwpup_log_",
  "allowed_values": null, "strict": null,
  "result": false, "link": "provenance", "line": 753,
  "callback_context": {"attributed": true, "current_function": "...", "depth": 1}
}
```

- `comparison_value`: needle (contains) hoặc pattern (regex); `null` với `in_array`.
- `allowed_values`: danh sách scalar giữ kiểu PHP (int vẫn là int; Python chuỗi hoá khi sinh ứng viên) với `in_array`, kèm `"allowed_values_truncated": true` nếu cắt ở 32.
- `result`: kết quả thật lấy ở end handler, chuẩn hóa: contains → `true`/`false`; `in_array` → `true`/`false`; `preg_match` → `1`/`0`/`false` (lỗi pattern). Với `ZEND_IN_ARRAY`, handler tự tính bằng tra hashtable của op2 trước khi dispatch.
- Dedupe theo (function, callback, path, line, runtime_value, comparison_value, result). Dùng chung trần 1024 event.

### 2. Sinh giá trị (Python, module mới `fuzz_guidance/cmplog/function_guards.py`, hàm thuần)

`function_guard_candidates(event) -> list[{value, flips_to, reason}]`, tối đa 3 giá trị mỗi event:

- **contains**, kết quả `false` → `needle + runtime_value` (thỏa contains, `strpos === 0`, `str_starts_with`); thêm `runtime_value + needle` cho `str_ends_with`. Kết quả khác `false` → `runtime_value` bỏ mọi lần xuất hiện của needle (không phân biệt hoa thường với `stri*`); rỗng thì `"x"`.
- **in_array**, `false` → tối đa 3 phần tử đầu của `allowed_values` (đúng thứ tự trong mảng, đúng kiểu chuỗi). `true` → `runtime_value + "_x"` nếu không nằm trong danh sách.
- **preg_match**: xem mục Regex. `0` → một chuỗi khớp; `1` → một chuỗi không khớp.

Mọi giá trị khác `runtime_value`; giá trị không phải scalar hoặc dài quá 256 ký tự bị bỏ.

### 3. Regex (tập con)

Parser trong Python chấp nhận: delimiter `/ # ~ !`, cờ `i` (cờ khác → `unsupported`); ký tự literal và escape `\. \- \/ \\`; lớp `\d \w \s`; lớp ký tự `[...]` không lồng (có `^` phủ định); `.`; nhóm `( )` và `(?: )` không lồng quá 2 mức; `|`; định lượng `* + ? {n} {n,} {n,m}` (không lazy/possessive); anchor `^ $`. Mọi cấu trúc khác (lookaround, backreference, `\b`, unicode property, nhóm có tên...) → `unsupported`.

- Sinh chuỗi khớp: lấy nhánh đầu của mỗi `|`, số lần lặp nhỏ nhất (`+` → 1, `*` → 0), ký tự đại diện cho lớp (`\d` → `1`, `\w`/`.` → `a`, lớp `[...]` → ký tự hợp lệ đầu tiên); không có `^` thì thêm tiền tố rỗng.
- Sinh chuỗi không khớp: thử lần lượt `""`, `"x"`, `runtime_value` bỏ ký tự cuối.
- Mọi ứng viên được kiểm lại bằng `re` của Python (pattern đã dịch) trước khi dùng; kiểm không đúng chiều → bỏ ứng viên.

### 4. Pha fuzz (`fuzz_guidance/cmplog/hints.py`)

`normalize_comparison_events` nhận thêm `FUNCTION_GUARD`: mỗi ứng viên thành một hint (`candidate_value` = value, `reason` = `function_guard:<function>`). Mọi điều kiện cũ giữ nguyên: param phải là field fuzz đang có, giá trị hiện tại bằng `runtime_value`, placement GET/POST/JSON, loại field nhạy cảm. `apply_cmplog_hint` và vòng `ff_mutate` trong `fuzzer.py` không đổi.

### 5. Discovery/replay (`online_linked/coordination/`)

Trong `GateRunner.discover_replay_guards`, thứ tự mỗi vòng trở thành:

1. probe unsent guard (như cũ);
2. method transition cho child 4xx (như cũ);
3. **function-guard retry (mới)**;
4. numeric retry (như cũ).

- `gate_replay.function_guard_retry_candidates(...)` (hàm thuần): đọc `comparison_events` `FUNCTION_GUARD` của trace replay hiện tại, chỉ lấy event `attributed`, đúng callback, param là field fuzz đang được gửi (cùng bộ lọc nhạy cảm/cố định như `numeric_retry_candidates`). Mỗi ứng viên thành candidate có `probe_value`, kèm `guard_key = (function, callback, path, line)` và `expected_result`.
- Trần chi phí (quyết định của tôi): tối đa 2 ứng viên mỗi guard, 6 probe function-guard mỗi vòng.
- `ProbeRunner`: probe có `guard_key` phải có trace tương quan (cùng điều kiện request/run/callback như hiện tại), và được nhận khi trace đó **hoặc** lộ param chưa biết (như numeric retry), **hoặc** thỏa cả ba: (i) event cùng `guard_key` có `result` bằng `expected_result`; (ii) không mất lượt đọc input nào mà trace replay trước đó đã có; (iii) có thêm ít nhất một event attributed (đọc input, so sánh hoặc function guard) mà trace trước không có. Không thỏa → `FUNCTION_GUARD_PROBE_NOT_FLIPPED`, không tạo version.
- **Chiều đúng của guard (quyết định của tôi):** công cụ không biết nhánh nào của guard cho đi tiếp, nên điều kiện (ii)+(iii) chính là phép thử "đi xa hơn". Thêm: mỗi `guard_key` chỉ được đảo **một lần** trong một chuỗi version (lưu tập `flipped_guard_keys` trong state của version, kế thừa sang version con), nên không có vòng đảo qua đảo lại. Với guard "phải không khớp" mà `"fuzz"` đã qua sẵn, probe đảo sẽ làm callback dừng sớm hơn, vi phạm (ii)/(iii) và bị từ chối.
- Numeric retry không ghi đè field đã mang giá trị function-guard trong version hiện tại.
- Giá trị đi vào config publish bằng đường `numeric_retry_fields` hiện có (`probe_config.apply_probe_value`, `published_numeric_retry_fields`, `export.py`). Quyết định của tôi: dùng lại đúng key này để không đụng export; đổi tên thành tên tổng quát là việc dọn dẹp riêng.
- Event mới: `REPLAY_GUARD_DISCOVERY PENDING reason=FUNCTION_GUARD`.

### 6. Fixture

- **Plugin fixture tổng quát** (mẫu như `hookphuzz-online-discovery-fixture.zip`), mỗi callback AJAX một guard rồi mới đọc một param "phía sau":
  - contains: `strpos(...) === false`, `str_starts_with`, `stristr`;
  - allowlist: `in_array` mảng biến qua `sanitize_text_field(wp_unslash())`, `in_array` mảng hằng (để ra `ZEND_IN_ARRAY`), `in_array(..., true)`;
  - regex: phải khớp, phải không khớp, pattern ngoài tập con (kỳ vọng `unsupported`).
- **BackWPup**: file `backwpup_log_<x>.html` đọc được trong thư mục log (`backwpup_cfg_logfolder`).
- **WPvivid**: file backup tên khớp pattern nếu callback đọc file sau guard; nonce kiểm riêng.

## Kiểm chứng

Tách bốn tầng; mỗi tầng một kết luận riêng trong checklist:

1. **Unit Python** (`tests/test_cmplog.py`, test mới cho `function_guards.py` và `gate_replay`): mỗi dạng hai chiều; ứng viên đảo đúng kết quả; regex ngoài tập con trả `unsupported`; liên kết mơ hồ không sinh hint; nonce/field cố định không bị đụng. Test phải hỏng nếu bỏ điều kiện "đúng chiều".
2. **Runtime extension** (`tests/test_cmplog_extension.py`, opt-in, OPcache bật như `code-web-1`): event đúng `function`, `path`, `result`, `link`; `ZEND_IN_ARRAY` được bắt; hàm gọi lần đầu ngoài callback vẫn được bắt khi gọi trong callback; không event nào ngoài callback.
3. **Fixture plugin**: discovery vượt từng guard, config publish mang giá trị đúng; fuzz phase dùng hint `function_guard:*`.
4. **Plugin thật**: Cookie Law Info và AIOS (allowlist), WPvivid (regex khớp). BackWPup `BLOCKED`; Instagram Feed và WP Fastest Cache để sau (chưa có zip). Config generation, replay và finding ghi riêng.

## Thứ tự triển khai

1. Bắt hàm nội bộ trong C + liên kết đối số + event (chung cho cả ba dạng).
2. contains và allowlist (Python + discovery).
3. regex (cuối cùng).

## Để lại cho builder

- Cơ chế chuyển provenance sang slot đối số (hook `SEND_*` hay dò ngược opline) và cách đọc superglobal cho `value_match`.
- Đọc đối số ở begin hay end handler (đối số còn sống ở end của lời gọi nội bộ trong 8.2: builder xác minh).
- Một probe chỉ đổi giá trị (không thêm param) có đi qua đường tạo version hiện tại không; nếu version con bị coi là trùng cha, builder phải làm cho nó được nhận khi `guard_key` đã đảo.
- Đo overhead trên một request WordPress không có callback đích trước và sau thay đổi. **Ngưỡng (quyết định của tôi):** begin/end handler phải kiểm `context_count == 0` đầu tiên và trả về ngay; trung vị độ trễ của 50 request trang chủ không có callback đích tăng không quá 5%. Vượt ngưỡng thì chưa xong tầng C.

## Quyết định sau builder check

Người dùng yêu cầu triển khai ngay (2026-12-09); hai câu hỏi mở theo đề xuất:

1. **BackWPup**: `ajax_working` kiểm `is_readable($log_folder . basename(trim($_GET['logfile'])))` **trước** `strstr` (`inc/class-page-jobs.php:744-753`, nối bằng `||`). Với `"fuzz"`, `strstr` không bao giờ chạy nên không có event; guard tồn tại file nằm ngoài phạm vi. BackWPup bỏ khỏi tiêu chí nghiệm thu, checklist ghi `BLOCKED: is_readable trước strstr`; dạng contains được phủ bằng fixture tổng quát.
2. **Instagram Feed và WP Fastest Cache**: repo chưa có zip; để sau, không tải khi chưa được đồng ý.
3. **OPcache**: chỉ kiểm runtime với OPcache bật, đúng cấu hình của `code-web-1` (người dùng yêu cầu chạy nhanh).
